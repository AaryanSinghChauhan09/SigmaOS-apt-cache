//! `.changes` volatile-file expansion — a port of
//! `pkgSourceList::AddVolatileFile`'s `changes` branch,
//! `debSrcRecordParser::Files` and `HashStringList::VerifyFile`.
//!
//! A `.changes` file lists the `.deb`s it ships plus per-file
//! checksums in `Checksums-Sha512:`/`Checksums-Sha256:`/`Checksums-Sha1:`
//! (3 tokens: `hash size path`) and `Files:` (5 tokens:
//! `hash size ignored ignored path`, because the parser runs with a
//! null index). Each listed file is registered as a volatile `.deb`
//! and then hash-verified; the first mismatch aborts the expansion.

use crate::config::Config;
use crate::err;
use std::io::Read;
use std::os::fd::AsRawFd;

/// `HashString::SupportedHashesInfo` order — SHA512, SHA256, SHA1,
/// then the legacy `Files` (MD5Sum) field. The bool marks the
/// `iIndex == nullptr` 5-token `Files` record layout.
const HASH_FIELDS: [(&str, &str, &str, bool); 4] = [
    ("checksums-sha512", "Checksums-Sha512", "SHA512", false),
    ("checksums-sha256", "Checksums-Sha256", "SHA256", false),
    ("checksums-sha1", "Checksums-Sha1", "SHA1", false),
    ("files", "Files", "MD5Sum", true),
];

/// One `pkgSrcRecords::File` — a path with every hash stanza that
/// mentioned it plus the size recorded at first sight.
pub struct ChangesEntry {
    /// `file.Path` after the `Directory:` prefix is applied.
    pub path: String,
    /// `(algo, hex-as-written)` pairs in stanza order.
    pub hashes: Vec<(String, String)>,
    /// `Checksum-FileSize` payload — `std::to_string(size)` of the
    /// stanza that created the entry.
    pub size: Option<String>,
}

impl ChangesEntry {
    /// The `HashStringList` view: listed hashes plus the
    /// `Checksum-FileSize` entry `F.Hashes.FileSize()` appends.
    fn pairs(&self) -> Vec<(&str, &str)> {
        let mut v: Vec<(&str, &str)> = self
            .hashes
            .iter()
            .map(|(a, h)| (a.as_str(), h.as_str()))
            .collect();
        if let Some(s) = &self.size {
            v.push(("Checksum-FileSize", s.as_str()));
        }
        v
    }
}

pub struct ChangesFile {
    pub entries: Vec<ChangesEntry>,
    /// `debSrcRecordParser::Package()` — `Package` else `Source`.
    pub package: String,
}

/// First deb822 stanza's fields: `(lowercased name, unfolded value)`.
/// Only the first record is read, like `Step()` once upstream.
fn stanza_fields(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        let b = line.as_bytes();
        if b.first() == Some(&b' ') || b.first() == Some(&b'\t') {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if let Some(c) = line.find(':') {
            let name = line[..c].trim().to_ascii_lowercase();
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                out.push((name, line[c + 1..].trim().to_string()));
            }
        }
    }
    out
}

fn field_value<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    // pkgTagSection::Find — last duplicate field wins.
    fields
        .iter()
        .rev()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Stream position over a field value mimicking `istringstream >>`:
/// whitespace-separated tokens, where the `size` slot additionally
/// consumes only the leading digits of its token (`>> ull` leaves
/// the remainder in the stream).
struct Tokens<'a> {
    s: &'a str,
}

impl<'a> Tokens<'a> {
    fn new(s: &'a str) -> Self {
        Self { s }
    }

    /// Whether any non-whitespace input remains — `ss.good()` at the
    /// top of the `Files()` loop (eofbit alone still exits cleanly).
    fn has_more(&self) -> bool {
        !self.s.trim_start().is_empty()
    }

    /// `operator>>(std::string)` — next whitespace-delimited token.
    fn string(&mut self) -> Option<String> {
        let t = self.s.trim_start();
        if t.is_empty() {
            self.s = t;
            return None;
        }
        let end = t.find(char::is_whitespace).unwrap_or(t.len());
        let tok = t[..end].to_string();
        self.s = &t[end..];
        Some(tok)
    }

    /// `operator>>(unsigned long long)` — optional sign then digits;
    /// digits are consumed, the rest of the token stays in the
    /// stream. Returns the parsed value and its canonical decimal
    /// rendering (what `F.FileSize`/`FileSize()` compares against).
    fn ull(&mut self) -> Option<(u64, String)> {
        let t = self.s.trim_start();
        let (neg, rest) = match t.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, t),
        };
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            // No digits: extraction fails and consumes nothing more
            // than the skipped whitespace already did.
            return None;
        }
        let raw = &rest[..digits];
        let val: u64 = raw.parse().unwrap_or(u64::MAX);
        let val = if neg { val.wrapping_neg() } else { val };
        self.s = &rest[digits..];
        Some((val, val.to_string()))
    }
}

/// `debSrcRecordParser::Files` — merges every checksum stanza into a
/// path-keyed list. On a record parse error the upstream message is
/// queued and None returned (the partial list is discarded by the
/// caller, matching `fileslst.empty()`/`== false` handling).
pub fn parse_files(text: &str) -> Option<ChangesFile> {
    let fields = stanza_fields(text);
    let package = field_value(&fields, "package")
        .or_else(|| field_value(&fields, "source"))
        .unwrap_or("")
        .to_string();
    let mut base = field_value(&fields, "directory").unwrap_or("").to_string();
    if !base.is_empty() && !base.ends_with('/') {
        base.push('/');
    }
    let mut entries: Vec<ChangesEntry> = Vec::new();
    for (field, chksumsname, algo, five_token) in HASH_FIELDS {
        let Some(value) = field_value(&fields, field) else {
            continue;
        };
        let mut ts = Tokens::new(value);
        while ts.has_more() {
            let width = if five_token { 5 } else { 3 };
            // Slot layout: [hash, size, (ignore, ignore,)? path].
            let mut hash = String::new();
            let mut size_str = String::new();
            let mut path = String::new();
            let mut failed = false;
            for slot in 0..width {
                if slot == 0 {
                    match ts.string() {
                        Some(t) => hash = t,
                        None => {
                            failed = true;
                            break;
                        }
                    }
                } else if slot == 1 {
                    match ts.ull() {
                        Some((_, canon)) => size_str = canon,
                        None => {
                            failed = true;
                            break;
                        }
                    }
                } else if slot == width - 1 {
                    match ts.string() {
                        Some(t) => path = t,
                        None => {
                            failed = true;
                            break;
                        }
                    }
                } else if ts.string().is_none() {
                    failed = true;
                    break;
                }
            }
            if failed || hash.is_empty() || path.is_empty() {
                err::error(format!(
                    "Error parsing file record in {chksumsname} of source package {package}"
                ));
                return None;
            }
            let path = format!("{base}{path}");
            if let Some(e) = entries.iter_mut().find(|e| e.path == path) {
                // `HashStringList::push_back`: a repeated algo with an
                // identical value is a silent no-op; a different value
                // is the "two different hashes" error.
                match e.hashes.iter().find(|(a, _)| a == algo) {
                    Some((_, old)) if *old == hash => {}
                    Some(_) => {
                        err::error(format!(
                            "Error parsing checksum in {chksumsname} of source package {package}"
                        ));
                        return None;
                    }
                    None => e.hashes.push((algo.to_string(), hash)),
                }
            } else {
                entries.push(ChangesEntry {
                    path,
                    hashes: vec![(algo.to_string(), hash)],
                    size: Some(size_str),
                });
            }
        }
    }
    Some(ChangesFile { entries, package })
}

fn errno_string(e: &std::io::Error) -> (i32, String) {
    let code = e.raw_os_error().unwrap_or(0);
    let s = e.to_string();
    let msg = match s.rfind(" (os error ") {
        Some(p) => s[..p].to_string(),
        None => s,
    };
    (code, msg)
}

fn hash_hex(algo: &str, data: &[u8]) -> Option<String> {
    use sha2::Digest;
    let out = match algo {
        "MD5Sum" => md5::Md5::digest(data).to_vec(),
        "SHA1" => sha1::Sha1::digest(data).to_vec(),
        "SHA256" => sha2::Sha256::digest(data).to_vec(),
        "SHA512" => sha2::Sha512::digest(data).to_vec(),
        _ => return None,
    };
    Some(out.iter().map(|b| format!("{b:02x}")).collect())
}

/// `HashString::usable` — MD5Sum/SHA1/Checksum-FileSize never count
/// unless `Acquire::ForceHash` names them or an `Untrusted` config
/// clears the way for the rest.
fn hash_usable(algo: &str, cfg: &Config) -> bool {
    if algo == "Checksum-FileSize" || algo == "MD5Sum" || algo == "SHA1" {
        return false;
    }
    !cfg.find_b(&format!("APT::Hashes::{algo}::Untrusted"), false)
}

/// `HashStringList::usable`.
fn list_usable(entry: &ChangesEntry, cfg: &Config) -> bool {
    let forced = cfg.find("Acquire::ForceHash", "");
    if !forced.is_empty() {
        return entry
            .pairs()
            .iter()
            .any(|(a, _)| a.eq_ignore_ascii_case(&forced));
    }
    entry.pairs().iter().any(|(a, _)| hash_usable(a, cfg))
}

/// Canonical algo name for a `find()`/`ForceHash` type string
/// (upstream compares types with `strcasecmp`).
fn canon_algo(t: &str) -> Option<&'static str> {
    match t.to_ascii_lowercase().as_str() {
        "sha512" => Some("SHA512"),
        "sha256" => Some("SHA256"),
        "sha1" => Some("SHA1"),
        "md5sum" => Some("MD5Sum"),
        "checksum-filesize" => Some("Checksum-FileSize"),
        _ => None,
    }
}

/// `HashStringList::operator==` — with `Acquire::ForceHash` only the
/// forced type is compared; otherwise every listed type present on
/// both sides must match (at least one comparison required).
fn lists_equal(entry: &ChangesEntry, data: &[u8], actual_size: u64, cfg: &Config) -> bool {
    let forced = cfg.find("Acquire::ForceHash", "");
    let computed = |algo: &str| -> Option<String> {
        if algo == "Checksum-FileSize" {
            return Some(actual_size.to_string());
        }
        hash_hex(algo, data)
    };
    if !forced.is_empty() {
        // Both sides must carry the forced type and agree on it.
        let Some(fa) = canon_algo(&forced) else {
            return false;
        };
        let Some(expected) = entry
            .pairs()
            .iter()
            .find(|(a, _)| a.eq_ignore_ascii_case(fa))
            .map(|(_, v)| *v)
        else {
            return false;
        };
        return computed(fa).as_deref() == Some(expected);
    }
    let mut matches = 0;
    for (algo, expected) in entry.pairs() {
        let Some(got) = computed(algo) else {
            continue; // hsl lacks this algo — skipped upstream
        };
        if expected != got.as_str() {
            return false;
        }
        matches += 1;
    }
    matches > 0
}

/// `HashStringList::VerifyFile` — `usable()` first (a list with no
/// trustworthy hash fails before the file is even opened), then the
/// FileFd open/fstat errors, the size check, and the digest compare.
/// Returns false on any mismatch; the caller reports
/// "does not match". Queues the upstream FileFd errors itself.
pub fn verify_file(fs_path: &str, entry: &ChangesEntry, cfg: &Config) -> bool {
    if !list_usable(entry, cfg) {
        return false;
    }
    let mut f = match std::fs::File::open(fs_path) {
        Ok(f) => f,
        Err(e) => {
            let (code, msg) = errno_string(&e);
            err::error(format!(
                "Could not open file {fs_path} - open ({code}: {msg})"
            ));
            err::error(
                "Unable to determine file size for fd -1 - fstat (9: Bad file descriptor)"
                    .to_string(),
            );
            return false;
        }
    };
    let actual_size = match f.metadata() {
        Ok(m) => m.len(),
        Err(e) => {
            let (code, msg) = errno_string(&e);
            err::error(format!(
                "Unable to determine file size for fd {} - fstat ({code}: {msg})",
                f.as_raw_fd()
            ));
            return false;
        }
    };
    if let Some(sz) = &entry.size {
        if *sz != actual_size.to_string() {
            return false;
        }
    }
    let mut data = Vec::new();
    if let Err(e) = f.read_to_end(&mut data) {
        let (code, msg) = errno_string(&e);
        err::error(format!("Read error - read ({code}: {msg})"));
        return false;
    }
    lists_equal(entry, &data, actual_size, cfg)
}
