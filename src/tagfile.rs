//! deb822 stanza parsing — a port of the tag-file reader used for
//! Packages/Translation/status/Release/.sources files.
//!
//! The upstream reader works on a streaming buffer; this port reads the
//! whole (decompressed) file into memory, which is observably identical:
//! stanza boundaries, field lookup (case-insensitive, last-one-wins) and
//! the EOF "double newline" fixup all produce the same sections.
//!
//! Field lookup note: upstream splits known field names into a perfect
//! hash (alpha) table and everything else into a case-insensitive beta
//! hash; both resolve to "last matching tag in the stanza". A single
//! reverse scan reproduces that exactly.

use std::rc::Rc;

#[inline]
fn is_space(b: u8) -> bool {
    // isspace_ascii: 9..=13 or ' '
    (9..=13).contains(&b) || b == b' '
}

#[inline]
fn to_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

#[inline]
fn name_eq(field: &[u8], name: &[u8]) -> bool {
    field.len() == name.len()
        && field
            .iter()
            .zip(name.iter())
            .all(|(&a, &b)| to_lower(a) == to_lower(b))
}

/// One indexed field inside a stanza. Offsets are relative to the
/// stanza start within the file data.
#[derive(Debug, Clone, Copy)]
struct TagData {
    start_tag: usize,
    end_tag: usize,
    start_value: usize,
}

/// A parsed stanza: the indexed fields plus its byte range in the file.
#[derive(Clone)]
pub struct TagSection {
    data: Rc<Vec<u8>>,
    /// Absolute offset of the stanza start in `data`.
    pub offset: usize,
    /// `pkgTagSection::size()` after `Trim()` — the record length
    /// excluding the run of trailing newlines beyond the first.
    pub size: usize,
    tags: Vec<TagData>,
}

/// Result of scanning one record: tags plus (advance, size) lengths.
struct Scanned {
    tags: Vec<TagData>,
    /// Bytes consumed by `Step` — through `TrimRecord`, i.e. past all
    /// trailing newlines of the record separator.
    advance: usize,
    /// `Section.size()` after `Trim()` — ends just past the first
    /// trailing newline.
    size: usize,
}

impl TagSection {
    /// Number of fields (`pkgTagSection::Count()`).
    pub fn count(&self) -> usize {
        self.tags.len()
    }

    /// Locate the LAST field whose name matches `name`
    /// case-insensitively; returns `(value_start, value_end)` absolute
    /// offsets with trailing whitespace stripped
    /// (`pkgTagSection::FindInternal`). `raw` selects `FindRaw` spacing.
    fn find_pos(&self, name: &str, raw: bool) -> Option<(usize, usize)> {
        let name = name.as_bytes();
        for (i, t) in self.tags.iter().enumerate().rev() {
            let nstart = self.offset + t.start_tag;
            let nend = self.offset + t.end_tag;
            let field = &self.data[nstart..nend];
            if !name_eq(field, name) {
                continue;
            }
            let vstart = if raw {
                // ':' lies between EndTag and StartValue
                let rel = self.offset + t.end_tag;
                let hi = self.offset + t.start_value;
                let colon = self.data[rel..hi].iter().position(|&c| c == b':')? + rel;
                colon + 1
            } else {
                self.offset + t.start_value
            };
            // value end = next tag's StartTag, or the record end
            // (sentinel StartTag == the blank-line position; trimmed
            // size keeps only one trailing newline, but trailing-space
            // trim makes either equivalent for values).
            let vend = self
                .tags
                .get(i + 1)
                .map(|n| self.offset + n.start_tag)
                .unwrap_or_else(|| self.offset + self.size);
            let mut e = vend;
            while e > vstart && is_space(self.data[e - 1]) {
                e -= 1;
            }
            return Some((vstart, e));
        }
        None
    }

    /// `pkgTagSection::Find(Tag)` → value as string slice.
    pub fn find(&self, name: &str) -> Option<&str> {
        let (s, e) = self.find_pos(name, false)?;
        std::str::from_utf8(&self.data[s..e]).ok()
    }

    /// `pkgTagSection::Find(Tag,Start,Stop)` → raw value bytes
    /// (lossy-free; dependency parsing operates on raw bytes).
    pub fn find_slice(&self, name: &str) -> Option<&[u8]> {
        let (s, e) = self.find_pos(name, false)?;
        Some(&self.data[s..e])
    }

    /// `pkgTagSection::GetSection` raw bytes — the stanza text through
    /// its single trimmed trailing newline (`debSrcRecordParser::AsStr`).
    pub fn raw(&self) -> &[u8] {
        &self.data[self.offset..self.offset + self.size]
    }

    /// `pkgTagSection::FindS`.
    pub fn find_s(&self, name: &str) -> String {
        self.find(name).unwrap_or("").to_string()
    }

    /// `pkgTagSection::Exists`.
    pub fn exists(&self, name: &str) -> bool {
        self.find_pos(name, false).is_some()
    }

    /// `pkgTagSection::FindRaw` — value begins right after the ':'
    /// (leading spaces kept), trailing whitespace stripped.
    pub fn find_raw(&self, name: &str) -> Option<&str> {
        let (s, e) = self.find_pos(name, true)?;
        std::str::from_utf8(&self.data[s..e]).ok()
    }

    /// `pkgTagSection::FindI` — strtol semantics.
    pub fn find_i(&self, name: &str, default: i64) -> i64 {
        let Some((s, e)) = self.find_pos(name, false) else {
            return default;
        };
        if e - s >= 300 {
            return default;
        }
        parse_strtol(&self.data[s..e], default)
    }

    /// `pkgTagSection::FindULL` — strtoull semantics.
    pub fn find_ull(&self, name: &str, default: u64) -> u64 {
        let Some((s, e)) = self.find_pos(name, false) else {
            return default;
        };
        if e - s >= 100 {
            return default;
        }
        parse_strtoull(&self.data[s..e], default)
    }

    /// `pkgTagSection::FindB` — StringToBool on the value.
    pub fn find_b(&self, name: &str, default: bool) -> bool {
        match self.find(name) {
            Some(v) => crate::config::string_to_bool(v, default),
            None => default,
        }
    }

    /// `pkgTagSection::FindFlag` — set/clear `flag` bit in `flags`.
    pub fn find_flag(&self, name: &str, flags: &mut u8, flag: u8) {
        if let Some(v) = self.find(name) {
            if let Some(b) = crate::config::string_to_bool_opt(v) {
                if b {
                    *flags |= flag;
                } else {
                    *flags &= !flag;
                }
            }
        }
    }
}

/// strtol base-10 on raw bytes; returns `default` when no digits.
/// On overflow upstream reports a pending error and returns the
/// truncated `int` — callers here treat it as saturating i64.
fn parse_strtol(data: &[u8], default: i64) -> i64 {
    let mut i = 0;
    while i < data.len() && is_space(data[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < data.len() && (data[i] == b'-' || data[i] == b'+') {
        neg = data[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut val: i128 = 0;
    while i < data.len() && data[i].is_ascii_digit() {
        val = val * 10 + (data[i] - b'0') as i128;
        if val > i64::MAX as i128 + 1 {
            val = i64::MAX as i128 + 1;
        }
        i += 1;
    }
    if i == start {
        return default;
    }
    if neg {
        val = -val;
    }
    val.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// strtoull base-10 on raw bytes; '-' negates (mod 2^64).
fn parse_strtoull(data: &[u8], default: u64) -> u64 {
    let mut i = 0;
    while i < data.len() && is_space(data[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < data.len() && (data[i] == b'-' || data[i] == b'+') {
        neg = data[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut val: u128 = 0;
    while i < data.len() && data[i].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add((data[i] - b'0') as u128);
        if val > u64::MAX as u128 {
            val = u64::MAX as u128;
        }
        i += 1;
    }
    if i == start {
        return default;
    }
    if neg {
        val.wrapping_neg() as u64
    } else {
        val as u64
    }
}

/// Streaming-equivalent tag file over an in-memory buffer.
pub struct TagFile {
    data: Rc<Vec<u8>>,
    /// Offset of the next unscanned byte.
    pos: usize,
    /// Offset of `pos` in the logical stream.
    offset: usize,
}

impl TagFile {
    /// STRICT mode: raw bytes.
    pub fn new(data: Vec<u8>) -> Self {
        Self::with_comments(data, false)
    }

    /// `pkgTagFile` with SUPPORT_COMMENTS: lines whose first byte is '#'
    /// are removed before parsing.
    pub fn with_comments(data: Vec<u8>, comments: bool) -> Self {
        let mut v = if comments {
            strip_comment_lines(&data)
        } else {
            data
        };
        // EOF fixup: if the trailing run of '\n'/'\r' (within the last
        // 5 bytes) contains fewer than two '\n', append that many.
        let mut line_count = 0usize;
        let mut i = v.len();
        while i > 0 && v.len() - i < 5 && (v[i - 1] == b'\n' || v[i - 1] == b'\r') {
            if v[i - 1] == b'\n' {
                line_count += 1;
            }
            i -= 1;
        }
        if line_count < 2 && v.len() >= 4 {
            v.resize(v.len() + (2 - line_count), b'\n');
        }
        Self {
            data: Rc::new(v),
            pos: 0,
            offset: 0,
        }
    }

    /// Current stream offset (`pkgTagFile::Offset`).
    pub fn tell(&self) -> usize {
        self.offset
    }

    /// `pkgTagFile::Jump(Offset)` for seekable streams — resets the scan
    /// position. Callers must only use this when the underlying fd is
    /// seekable (upstream `Seek` fails on decompressor pipes and the
    /// jump is silently ignored, leaving the cursor in place).
    pub fn jump(&mut self, offset: usize) {
        self.pos = offset;
        self.offset = offset;
    }

    /// `pkgTagFile::Step` — advance to the next stanza.
    /// Returns `None` at EOF or on a malformed record.
    pub fn step(&mut self) -> Option<TagSection> {
        let sc = scan_stanza(&self.data, self.pos)?;
        let start = self.pos;
        self.pos += sc.advance;
        self.offset += sc.advance;
        Some(TagSection {
            data: Rc::clone(&self.data),
            offset: start,
            size: sc.size,
            tags: sc.tags,
        })
    }
}

/// Remove lines starting with '#' (a comment line includes its
/// terminating newline; the newline preceding it is kept).
fn strip_comment_lines(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    let n = data.len();
    while i < n {
        let mut eol = i;
        while eol < n && data[eol] != b'\n' {
            eol += 1;
        }
        let line_end = if eol < n { eol + 1 } else { eol };
        if data[i] != b'#' {
            out.extend_from_slice(&data[i..line_end]);
        }
        i = line_end;
    }
    out
}

/// Scan one stanza starting at `start`. Mirrors
/// `pkgTagSection::Scan(..., Restart=true)` plus the `TrimRecord`/`Trim`
/// bookkeeping that produces `Step`'s advance length and
/// `Section.size()`.
fn scan_stanza(data: &[u8], start: usize) -> Option<Scanned> {
    let n = data.len();
    let section = start;
    let mut stop = start;
    let mut tags: Vec<TagData> = Vec::new();
    let mut pending: Option<TagData> = None;

    macro_rules! flush {
        () => {
            if let Some(t) = pending.take() {
                if t.start_value != usize::MAX {
                    tags.push(t);
                }
            }
        };
    }

    while stop < n {
        // new field?
        if !is_space(data[stop]) {
            flush!();
            // find ':' — memchr over the rest of the buffer
            let colon = memchr(b':', &data[stop..n])? + stop;
            // EndTag: walk back over whitespace before the colon —
            // lands just past the last name char (the colon itself
            // when unspaced).
            let mut etag = colon;
            while etag > stop && is_space(data[etag - 1]) {
                etag -= 1;
            }
            // StartValue: colon+1, skip isspace; stop early on '\n'
            // not followed by ' '
            let mut vs = colon + 1;
            while vs < n && is_space(data[vs]) {
                if data[vs] == b'\n' && (vs + 1 >= n || data[vs + 1] != b' ') {
                    break;
                }
                vs += 1;
            }
            if vs >= n {
                return None;
            }
            pending = Some(TagData {
                start_tag: stop - section,
                end_tag: etag - section,
                start_value: vs - section,
            });
        }
        // find end of line
        stop = memchr(b'\n', &data[stop..n])? + stop;
        // skip '\r's after the newline
        while stop + 1 < n && data[stop + 1] == b'\r' {
            stop += 1;
        }
        // blank line → end of record
        if stop + 1 < n && data[stop + 1] == b'\n' {
            flush!();
            // sentinel: record end marker for value trimming — empty
            // name region so field lookups skip it.
            tags.push(TagData {
                start_tag: stop - section,
                end_tag: stop - section,
                start_value: usize::MAX,
            });
            // TrimRecord(false): advance past all '\n'/'\r'
            let mut next = stop;
            while next < n && (data[next] == b'\n' || data[next] == b'\r') {
                next += 1;
            }
            // Trim(): back up so exactly one trailing newline remains
            let mut trimmed = next;
            while trimmed > section + 2
                && (data[trimmed - 2] == b'\n' || data[trimmed - 2] == b'\r')
            {
                trimmed -= 1;
            }
            return Some(Scanned {
                tags,
                advance: next - section,
                size: trimmed - section,
            });
        }
        stop += 1;
    }
    None
}

#[inline]
fn memchr(needle: u8, hay: &[u8]) -> Option<usize> {
    hay.iter().position(|&b| b == needle)
}
