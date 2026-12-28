// SPDX-License-Identifier: GPL-3.0-or-later
//! `pkgSrcRecords` — live source-index scanning for `apt-cache showsrc`.
//!
//! Ports `srcrecords.cc` + `debsrcrecords.cc`: the source list's index
//! files are opened (decompressed) and scanned stanza by stanza. A record
//! matches when its `Package` field equals the query, or — unless
//! `SrcOnly` — when the query appears in the comma-separated `Binary`
//! field. Iteration is cursor-based: `Find` continues where the previous
//! match stopped, and `Restart` rewinds every parser via `Jump(0)`.
//! apt's in-process decompressors (and the generic reopen path used for
//! external compressor binaries) keep the underlying file seekable, so
//! `Seek(0)` succeeds for every index opened by path.

use std::io::Write;

use sha1::Digest;

use crate::config::Config;
use crate::err;
use crate::genfile::{self, IndexKind};
use crate::gensrc::SourceList;
use crate::tagfile::{TagFile, TagSection};

#[inline]
fn is_space(b: u8) -> bool {
    // isspace_ascii
    (9..=13).contains(&b) || b == b' '
}

/// `debSrcRecordParser` — one open `Sources` index file.
pub struct SrcParser {
    tags: TagFile,
    sect: Option<TagSection>,
    /// `iOffset` — `Tags.Offset()` captured before the last `Step`.
    offset: usize,
    /// `FileFd::Failed` — sticky once a read-side error has been
    /// queued; every later `Read` returns false without re-queueing,
    /// so the parser can never produce records again (not even after
    /// `Restart`/`Jump`).
    failed: bool,
    /// Read-side error text, queued when the scan first runs dry —
    /// upstream surfaces it inside `pkgTagFile::Fill` at that moment.
    deferred: Option<String>,
    /// `Parser::Index().Describe()` — the owning index file's
    /// description (`Target.Description` for target files).
    describe: String,
}

impl SrcParser {
    fn new(data: Vec<u8>, deferred: Option<String>, describe: String) -> Self {
        Self {
            tags: TagFile::new(data),
            sect: None,
            offset: 0,
            failed: false,
            deferred,
            describe,
        }
    }

    /// `debSrcRecordParser::Step` — `iOffset = Tags.Offset()` then
    /// `Tags.Step(Sect)`. Hitting end-of-data with a pending deferred
    /// error queues it exactly once, like upstream's failed `Fill`.
    fn step(&mut self) -> bool {
        if self.failed {
            return false;
        }
        self.offset = self.tags.tell();
        match self.tags.step() {
            Some(s) => {
                self.sect = Some(s);
                true
            }
            None => {
                if let Some(msg) = self.deferred.take() {
                    err::error(msg);
                    self.failed = true;
                }
                false
            }
        }
    }

    /// `Restart` → `Jump(0)`; upstream ignores `Seek`/`Fill` failure on
    /// a failed fd, leaving a dead parser dead.
    fn restart(&mut self) {
        if !self.failed {
            self.tags.jump(0);
        }
    }

    /// `Offset()`.
    fn offset(&self) -> usize {
        self.offset
    }

    /// `Package()` — index-backed parsers always return the `Package`
    /// field (`iIndex != nullptr`), never the `Source` fallback.
    fn package(&self) -> &str {
        self.sect
            .as_ref()
            .and_then(|s| s.find("Package"))
            .unwrap_or("")
    }

    /// `Binaries()` — the `Binary` field split on commas with
    /// whitespace trimmed around each entry.
    fn binaries(&self) -> Vec<String> {
        let Some(s) = &self.sect else {
            return Vec::new();
        };
        let Some(raw) = s.find_slice("Binary") else {
            return Vec::new();
        };
        let mut i = 0;
        while i < raw.len() && is_space(raw[i]) {
            i += 1;
        }
        if i >= raw.len() {
            return Vec::new();
        }
        raw[i..]
            .split(|&b| b == b',')
            .map(|seg| {
                let mut e = seg.len();
                while e > 0 && is_space(seg[e - 1]) {
                    e -= 1;
                }
                let mut st = 0;
                while st < e && is_space(seg[st]) {
                    st += 1;
                }
                String::from_utf8_lossy(&seg[st..e]).into_owned()
            })
            .collect()
    }

    /// `Parser::Version()` — the stanza's `Version` field.
    fn version(&self) -> &str {
        self.sect
            .as_ref()
            .and_then(|s| s.find("Version"))
            .unwrap_or("")
    }

    /// `Parser::Index().Describe()`.
    fn describe(&self) -> &str {
        &self.describe
    }

    /// `AsStr()` — the raw stanza bytes through the trimmed newline.
    fn as_str(&self) -> &[u8] {
        self.sect.as_ref().map(|s| s.raw()).unwrap_or(&[])
    }
}

/// `pkgSrcRecords` — the ordered parser list plus the `Current` cursor.
pub struct SrcRecords {
    parsers: Vec<SrcParser>,
    current: usize,
}

/// Outcome of opening one index file.
struct Opened {
    /// Parser content plus a read-side error deferred to iteration.
    data: Vec<u8>,
    deferred: Option<String>,
}

impl SrcRecords {
    /// `pkgSrcRecords::pkgSrcRecords` — for every `SrcList` entry, every
    /// index file gets a `CreateSrcParser`; only `Sources`-kind indexes
    /// produce parsers (`debSourcesIndex`). Returns `None` when a
    /// ctor-time error is pending (open/first-fill failures or no
    /// source indexes at all).
    pub fn build(list: &SourceList, cfg: &Config) -> Option<Self> {
        Self::build_impl(list, cfg, false)
    }

    /// Lenient ctor for `apt-cache madison`: upstream's
    /// `pkgSrcRecords` ctor `return`s early on the first index error,
    /// keeping the parsers gathered so far, and the caller discards the
    /// pending error — so partial results are still scanned.
    pub fn build_lenient(list: &SourceList, cfg: &Config) -> Self {
        Self::build_impl(list, cfg, true).unwrap_or(Self {
            parsers: Vec::new(),
            current: 0,
        })
    }

    fn build_impl(list: &SourceList, cfg: &Config, lenient: bool) -> Option<Self> {
        let mut parsers = Vec::new();
        let mut aborted = false;
        for ri in &list.items {
            for idx in ri.get_index_files(cfg) {
                if idx.kind() != IndexKind::Sources {
                    continue;
                }
                let name = idx.index_file_name(cfg);
                // `FileExists` — stat(), so directories and links count.
                if !crate::genutil::file_exists(&name) {
                    continue;
                }
                err::push_to_stack();
                match open_index(&name, cfg) {
                    Some(opened) => {
                        parsers.push(SrcParser::new(
                            opened.data,
                            opened.deferred,
                            idx.progress_description(cfg),
                        ));
                    }
                    None => {
                        // Fatal open/read error already queued.
                        err::merge_with_stack();
                        if lenient {
                            aborted = true;
                            break;
                        }
                        return None;
                    }
                }
                let new_error = err::pending_error();
                err::merge_with_stack();
                if new_error {
                    if lenient {
                        aborted = true;
                        break;
                    }
                    return None;
                }
            }
            if aborted {
                break;
            }
        }
        // Upstream's early `return` skips the empty-files check.
        if !aborted && parsers.is_empty() {
            err::error("You must put some 'deb-src' URIs in your sources.list".to_string());
            if !lenient {
                return None;
            }
        }
        // The ctor ends with `Restart()` — a no-op for fresh parsers
        // (`Offset() == 0` for all of them).
        Some(Self {
            parsers,
            current: 0,
        })
    }

    /// `pkgSrcRecords::Restart` — called before each argument's `Find`
    /// loop by `ShowSrcPackage`.
    pub fn restart(&mut self) {
        self.current = 0;
        for p in &mut self.parsers {
            if p.offset() != 0 {
                p.restart();
            }
        }
    }

    /// `pkgSrcRecords::Step` — advance to the next record, possibly
    /// switching files. Returns the parser index.
    fn step(&mut self) -> Option<usize> {
        while self.current < self.parsers.len() {
            if self.parsers[self.current].step() {
                return Some(self.current);
            }
            self.current += 1;
        }
        None
    }

    /// `pkgSrcRecords::Find(Package, SrcOnly)` — continues the cursor;
    /// matches `Package()` or, when `!SrcOnly`, a `Binaries()` entry.
    pub fn find(&mut self, name: &str, src_only: bool) -> Option<usize> {
        loop {
            let cur = self.step()?;
            let p = &self.parsers[cur];
            if p.package() == name {
                return Some(cur);
            }
            if src_only {
                continue;
            }
            if p.binaries().iter().any(|b| b.as_str() == name) {
                return Some(cur);
            }
        }
    }

    /// `Parser::Package()` of parser `i`.
    pub fn package(&self, i: usize) -> &str {
        self.parsers[i].package()
    }

    /// `Parser::Version()` of parser `i`.
    pub fn version(&self, i: usize) -> &str {
        self.parsers[i].version()
    }

    /// `Parser::Index().Describe()` of parser `i`.
    pub fn describe(&self, i: usize) -> &str {
        self.parsers[i].describe()
    }

    /// `Parser::AsStr()` of parser `i`.
    pub fn as_str(&self, i: usize) -> &[u8] {
        self.parsers[i].as_str()
    }
}

/// `pkgTagFile::Init(&Fd, 102400)` requests `Size + 4 = 102404` buffer
/// bytes; the first `FillBuffer` asks for `102404 - 1 = 102403`. A read
/// error surfacing before that many decompressed bytes have been
/// delivered fails inside the parser ctor (`PendingError` → the whole
/// `showsrc` aborts); later errors are deferred to iteration.
const INIT_READ_BYTES: usize = 102403;

/// Open one `Sources` index file the way `debSrcRecordParser`'s
/// `FileFd::Open(File, ReadOnly, FileFd::Extension)` does: plain read,
/// then decompression selected by file extension. `None` means a
/// ctor-time (`PendingError`) failure — the error is already queued.
fn open_index(path: &str, cfg: &Config) -> Option<Opened> {
    // `open(2)` then read — directories open fine upstream and fail on
    // the first `read(2)` inside `pkgTagFile::Fill`.
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            let errno = e.raw_os_error().unwrap_or(0);
            err::error(format!(
                "Could not open file {path} - open ({errno}: {})",
                os_error_string(&e)
            ));
            return None;
        }
    };
    let mut raw = Vec::new();
    if let Err(e) = std::io::Read::read_to_end(&mut f, &mut raw) {
        // `FileFdErrno("read", "Read error")` — fires inside the ctor's
        // first `Fill`, so it is always fatal here.
        let errno = e.raw_os_error().unwrap_or(0);
        err::error(format!(
            "Read error - read ({errno}: {})",
            os_error_string(&e)
        ));
        return None;
    }
    // Extension selection identical to `FileFd::Open(..., Extension)`.
    let mut ext = String::new();
    if let Some(found) = path.rfind('.') {
        ext = path[found..].to_string();
        if ext == ".new" || ext == ".bak" {
            if let Some(found2) = path[..found].rfind('.') {
                ext = path[found2..found].to_string();
            } else {
                ext.clear();
            }
        }
    }
    let comps = genfile::compressors(cfg);
    let comp = comps
        .iter()
        .find(|c| c.extension == ext)
        .or_else(|| comps.iter().find(|c| c.name == "."));
    let Some(comp) = comp else {
        err::error(format!(
            "Can't find a match for specified compressor mode for file {path}"
        ));
        return None;
    };
    if comp.name == "." {
        return Some(Opened {
            data: raw,
            deferred: None,
        });
    }
    match decompress_named(&comp.name, &raw, path, cfg) {
        Ok(out) => {
            if let Some(msg) = out.failure {
                if out.data.len() < INIT_READ_BYTES {
                    // First `Fill` fails inside the ctor → fatal.
                    err::error(msg);
                    return None;
                }
                return Some(Opened {
                    data: out.data,
                    deferred: Some(msg),
                });
            }
            Some(Opened {
                data: out.data,
                deferred: None,
            })
        }
        Err(msg) => {
            // External-compressor spawn failure — an open-time error.
            err::error(msg);
            None
        }
    }
}

/// Decompressed output plus an optional read-side failure message in
/// upstream `FileFdError`/`FileFdErrno` format (no severity prefix).
struct DecompOut {
    data: Vec<u8>,
    failure: Option<String>,
}

/// `strerror(errno)` text without the ` (os error N)` suffix that
/// Rust's `io::Error` Display appends.
fn os_error_string(e: &std::io::Error) -> String {
    let s = e.to_string();
    if let Some(pos) = s.rfind(" (os error ") {
        s[..pos].to_string()
    } else {
        s
    }
}

/// `FileFd::Failed`-style read of a decompressor: keep every byte
/// produced before the failure (upstream delivers them through
/// `Read` before the failing call). `fmt` returns `None` for errors
/// the backend treats as a clean end-of-stream.
fn pump<R: std::io::Read>(mut r: R, fmt: impl Fn(&std::io::Error) -> Option<String>) -> DecompOut {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return DecompOut {
                    data,
                    failure: fmt(&e),
                };
            }
        }
    }
    DecompOut {
        data,
        failure: None,
    }
}

/// Whether a decompressor error means "clean end of stream" — only
/// zlib's `gzread` swallows truncation this way (it returns 0 with
/// `gzerror` set but `InternalReadError` is never reached).
fn is_clean_eof(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::UnexpectedEof
        || err.to_string().contains("unexpected end of file")
}

/// Decompress `raw` with the named in-process compressor, mirroring
/// the `InternalUnbufferedRead`/`InternalReadError` pairs in
/// `contrib/fileutl.cc`. `Err` is reserved for open-time failures
/// (external compressor spawn); read-side failures come back inside
/// `DecompOut::failure`.
fn decompress_named(name: &str, raw: &[u8], path: &str, cfg: &Config) -> Result<DecompOut, String> {
    match name {
        "gzip" => {
            // zlib `gzread` reads non-gzip files transparently —
            // anything without the 1f 8b magic comes back as raw bytes.
            if raw.len() < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
                return Ok(DecompOut {
                    data: raw.to_vec(),
                    failure: None,
                });
            }
            Ok(pump(flate2::read::GzDecoder::new(raw), |e| {
                if is_clean_eof(e) {
                    None
                } else {
                    Some(format!("gzread: Read error (1: {})", e))
                }
            }))
        }
        "xz" => Ok(pump(xz2::read::XzDecoder::new(raw), |e| {
            // `lzma_read: Read error (<lzma_ret>)` — LZMA_BUF_ERROR on
            // truncation, LZMA_DATA_ERROR on corrupt payloads.
            let code = if is_clean_eof(e) { 11 } else { 10 };
            Some(format!("lzma_read: Read error ({code})"))
        })),
        "lzma" => {
            // `.lzma` alone stream — upstream `lzma_auto_decoder`
            // accepts it transparently; decompress eagerly since
            // lzma_rs exposes a one-shot API.
            let mut data = Vec::new();
            let failure =
                match lzma_rs::lzma_decompress(&mut std::io::BufReader::new(raw), &mut data) {
                    Ok(()) => None,
                    Err(e) => {
                        let s = e.to_string();
                        let code = if s.contains("unexpected end of file") {
                            11
                        } else {
                            10
                        };
                        Some(format!("lzma_read: Read error ({code})"))
                    }
                };
            Ok(DecompOut { data, failure })
        }
        "bzip2" => Ok(pump(bzip2::read::BzDecoder::new(raw), |e| {
            let msg = e.to_string();
            let (code, text) = if msg.contains("magic") {
                (-5, "data error (magic)")
            } else if is_clean_eof(e) {
                (-7, "unexpected end of file")
            } else {
                (-4, "data error")
            };
            Some(format!("BZ2_bzread: {path} Read error ({code}: {text})"))
        })),
        "lz4" => Ok(pump(lz4_flex::frame::FrameDecoder::new(raw), |e| {
            Some(format!("LZ4F: {path} Read error (-1: {e})"))
        })),
        "zstd" => match zstd::stream::read::Decoder::new(raw) {
            Ok(decoder) => Ok(pump(decoder, |e| {
                Some(format!("ZSTD: {path} Read error (-70: {e})"))
            })),
            Err(e) => Ok(DecompOut {
                data: Vec::new(),
                failure: Some(format!("ZSTD: {path} Read error (-70: {e})")),
            }),
        },
        // Custom APT::Compressor entries pipe through Dir::Bin::<name>.
        _ => decompress_external(name, raw, path, cfg),
    }
}

/// External `Dir::Bin::<compressor>` pipeline (`FileFd::Open` with a
/// custom compressor config entry).
fn decompress_external(
    name: &str,
    raw: &[u8],
    path: &str,
    cfg: &Config,
) -> Result<DecompOut, String> {
    let binary = cfg.find(&format!("Dir::Bin::{name}"), name);
    let mut child = std::process::Command::new(&binary)
        .arg("-d")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| {
            format!(
                "Could not open file {path} - open ({}: {})",
                e.raw_os_error().unwrap_or(0),
                os_error_string(&e)
            )
        })?;
    {
        use std::io::Write as _;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(raw);
        }
    }
    let mut out = Vec::new();
    let status = {
        use std::io::Read as _;
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_end(&mut out);
        }
        child.wait()
    };
    match status {
        Ok(s) if s.success() => Ok(DecompOut {
            data: out,
            failure: None,
        }),
        _ => Ok(DecompOut {
            data: out,
            failure: Some(format!("Problem opening {path}: decompressor failed")),
        }),
    }
}

/// `Sha1FromString` — lowercase hex SHA1 of the record bytes.
pub fn sha1_hex(data: &[u8]) -> String {
    format!("{:x}", sha1::Sha1::digest(data))
}

/// Flush stdout after record writes (mirrors `std::endl` per record).
pub fn flush_stdout() {
    let _ = std::io::stdout().flush();
}

/// Write one `AsStr` record plus the trailing newline `std::endl`
/// appends (the stanza already ends in a single `\n`, so records are
/// separated by a blank line).
pub fn write_record(out: &mut impl Write, data: &[u8]) {
    let _ = out.write_all(data);
    let _ = out.write_all(b"\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tagfile::TagFile;

    const STANZA: &str = "Package: bash\n\
Version: 5.3-2ubuntu1\n\
Binary: bash, bash-doc, bash-completion\n\
Directory: pool/main/b/bash\n\
Files:\n\
 d41d8cd98f00b204e9800998ecf8427e 12345 main/bash_5.3-2ubuntu1.dsc\n\n\
Package: coreutils\n\
Version: 9.5-1\n\
Binary: coreutils\n\
Directory: pool/main/c/coreutils\n\n";

    fn parser_for(text: &str) -> SrcParser {
        SrcParser::new(text.as_bytes().to_vec(), None, String::new())
    }

    #[test]
    fn step_and_package_match() {
        // Arrange
        let mut p = parser_for(STANZA);
        // Act + Assert
        assert!(p.step());
        assert_eq!(p.package(), "bash");
        assert_eq!(p.binaries(), vec!["bash", "bash-doc", "bash-completion"]);
        assert!(p.step());
        assert_eq!(p.package(), "coreutils");
        assert!(!p.step());
    }

    #[test]
    fn as_str_is_trimmed_stanza() {
        // Arrange
        let mut p = parser_for(STANZA);
        // Act
        p.step();
        let raw = p.as_str();
        // Assert: ends with exactly one newline, starts at Package:
        assert!(raw.starts_with(b"Package: bash"));
        assert!(raw.ends_with(b".dsc\n"));
        assert!(!raw.ends_with(b"\n\n"));
    }

    #[test]
    fn restart_rewinds_seekable_parser() {
        // Arrange
        let mut p = parser_for(STANZA);
        p.step();
        // Act
        p.restart();
        // Assert
        assert!(p.step());
        assert_eq!(p.package(), "bash");
    }

    #[test]
    fn deferred_error_emitted_once_at_eof_and_poisons_parser() {
        // Arrange: read-side failure queued upstream when `Fill` runs
        // dry — the parser yields its records first, then dies for
        // good (the `FileFd::Fail` flag survives `Restart`).
        err::reset();
        let mut p = SrcParser::new(
            STANZA.as_bytes().to_vec(),
            Some("gzread: Read error (1: test)".to_string()),
            String::new(),
        );
        // Act + Assert: both records still parse.
        assert!(p.step());
        assert!(p.step());
        // EOF emits the queued error exactly once.
        assert!(!p.step());
        assert!(err::pending_error());
        assert!(!p.step());
        // A restart cannot revive a failed fd.
        p.restart();
        assert!(!p.step());
        err::reset();
    }

    #[test]
    fn records_find_by_package_and_binary() {
        // Arrange
        let mut recs = SrcRecords {
            parsers: vec![parser_for(STANZA)],
            current: 0,
        };
        // Act + Assert: package-name hit
        assert!(recs.find("coreutils", false).is_some());
        recs.restart();
        // binary-name hit
        let i = recs.find("bash-doc", false).unwrap();
        assert_eq!(recs.package(i), "bash");
        recs.restart();
        // src_only disables binary matching
        assert!(recs.find("bash-doc", true).is_none());
    }

    #[test]
    fn single_record_parser_offset_stays_zero() {
        // Arrange: upstream `Offset()` is the offset of the last record
        // stepped to — a lone record sits at offset 0, so `Restart`
        // skips it and the cursor is never rewound.
        let one = "Package: solo\nVersion: 1\n\n";
        let mut p = SrcParser::new(one.as_bytes().to_vec(), None, String::new());
        assert!(p.step());
        assert_eq!(p.offset(), 0);
        // Act + Assert: pkgSrcRecords::Restart skips Offset()==0
        // parsers, so the cursor stays at EOF.
        if p.offset() != 0 {
            p.restart();
        }
        assert!(!p.step());
    }

    #[test]
    fn tagfile_raw_roundtrip() {
        // Arrange + Act
        let mut tf = TagFile::new(STANZA.as_bytes().to_vec());
        let s = tf.step().unwrap();
        // Assert
        assert_eq!(s.raw(), &STANZA.as_bytes()[..s.raw().len()]);
        assert!(s.raw().ends_with(b"\n"));
    }
}
