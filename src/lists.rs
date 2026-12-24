// SPDX-License-Identifier: GPL-3.0-or-later
//! APT package-list loading: parse `Packages` index files from an apt
//! lists directory (`/var/lib/apt/lists` by default), including
//! `.gz`/`.xz`/`.zst` compressed variants, into `PackageRecord`s.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::{PackageCache, PackageRecord};

/// File suffixes treated as package-list indexes, longest first.
const INDEX_SUFFIXES: &[&str] = &["Packages.gz", "Packages.xz", "Packages.zst", "Packages"];

/// Errors loading package lists.
#[derive(Debug)]
pub enum ListsError {
    /// The lists directory could not be read.
    Io(std::io::Error),
    /// A compressed index could not be decompressed.
    Decompress(String),
    /// No `Packages` index files were found.
    Empty,
}

impl std::fmt::Display for ListsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read lists directory: {e}"),
            Self::Decompress(e) => write!(f, "cannot decompress index: {e}"),
            Self::Empty => write!(f, "no Packages index files found"),
        }
    }
}

impl std::error::Error for ListsError {}

impl From<std::io::Error> for ListsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Collect index file paths under `dir` whose names end in a `Packages`
/// suffix. Sorted for deterministic load order.
pub fn index_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if INDEX_SUFFIXES.iter().any(|s| name.ends_with(s)) {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

/// Decompress an index file by extension. Plain files pass through.
pub fn decompress(path: &Path) -> Result<Vec<u8>, ListsError> {
    let raw = fs::read(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut reader: Box<dyn Read> = if name.ends_with(".gz") {
        Box::new(flate2::read::GzDecoder::new(&raw[..]))
    } else if name.ends_with(".xz") {
        Box::new(xz2::read::XzDecoder::new(&raw[..]))
    } else if name.ends_with(".zst") {
        Box::new(
            zstd::stream::read::Decoder::new(&raw[..])
                .map_err(|e| ListsError::Decompress(format!("{}: {e}", path.display())))?,
        )
    } else {
        Box::new(&raw[..])
    };
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| ListsError::Decompress(format!("{}: {e}", path.display())))?;
    Ok(buf)
}

/// Parse one deb822 stanza body into a `PackageRecord`. Returns `None`
/// when the stanza lacks `Package` or `Version` fields.
fn record_from_stanza(stanza: &str) -> Option<PackageRecord> {
    let mut fields: Vec<(String, String)> = Vec::new();
    // index of the field a continuation extends — last-added, since
    // duplicate field names are legal in deb822
    let mut cur_idx: Option<usize> = None;
    for line in stanza.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = cur_idx {
                fields[i].1.push('\n');
                fields[i].1.push_str(line.trim());
            }
            continue;
        }
        // a malformed line invalidates only itself, not the stanza
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        fields.push((key.trim().to_string(), value.trim().to_string()));
        cur_idx = Some(fields.len() - 1);
    }
    let get = |k: &str| {
        fields
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    };
    let name = get("Package")?;
    let version = get("Version")?;
    let description = get("Description")?;
    // Short description is the first line of the Description field.
    let short = description.lines().next().unwrap_or("").trim();
    let mut rec = PackageRecord::new(name, version, short).ok()?;
    rec.source = get("Source").map(|s| {
        // Source may be "name (version)" — keep the bare name.
        s.split('(').next().unwrap_or(s).trim().to_string()
    });
    rec.filename = get("Filename").map(String::from);
    rec.size = get("Size").and_then(|s| s.parse::<u64>().ok());
    rec.sha256 = get("SHA256").map(String::from);
    rec.depends = get("Depends")
        .map(|d| {
            d.split(',')
                .map(|alt| alt.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Some(rec)
}

/// Parse `Packages` index text into records (one per stanza).
pub fn parse_packages(text: &str) -> Vec<PackageRecord> {
    text.split("\n\n").filter_map(record_from_stanza).collect()
}

/// Parse the single deb822 stanza beginning at byte `offset` of
/// already-decompressed index content.
pub fn stanza_at_bytes(bytes: &[u8], offset: u64) -> Option<PackageRecord> {
    let start = offset as usize;
    if start >= bytes.len() {
        return None;
    }
    let end = bytes[start..]
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|i| start + i + 2)
        .unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[start..end]);
    record_from_stanza(&text)
}

/// Parse the single deb822 stanza beginning at byte `offset` of an
/// (optionally compressed) index file. Returns `None` when the offset
/// is past EOF or the stanza lacks `Package`/`Version` fields.
pub fn stanza_at(path: &Path, offset: u64) -> Result<Option<PackageRecord>, ListsError> {
    Ok(stanza_at_bytes(&decompress(path)?, offset))
}

/// Load every `Packages` index under `dir` into a `PackageCache`.
/// Returns `ListsError::Empty` when no index files exist.
pub fn load_dir(dir: &Path) -> Result<PackageCache, ListsError> {
    let files = index_files(dir)?;
    if files.is_empty() {
        return Err(ListsError::Empty);
    }
    let mut cache = PackageCache::new();
    let mut records = Vec::new();
    for path in files {
        let bytes = decompress(&path)?;
        let text = String::from_utf8_lossy(&bytes);
        records.extend(parse_packages(&text));
    }
    cache.load(records);
    Ok(cache)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STANZA: &str = "Package: bash\n\
Version: 5.2.15-1\n\
Architecture: amd64\n\
Maintainer: Someone <s@example.com>\n\
Description: GNU Bourne Again shell\n Bash is an sh-compatible command language interpreter.\n Bash runs most Bourne shell scripts.\n\
Depends: libc6 (>= 2.38), libtinfo6\n\
Filename: pool/main/b/bash/bash_5.2.15-1_amd64.deb\n\
Size: 123456\n\
SHA256: deadbeef\n\
\n\
Package: vim\n\
Version: 2:9.0-1\n\
Description: Vi IMproved\n\
\n";

    #[test]
    fn parses_stanzas() {
        let recs = parse_packages(STANZA);
        assert_eq!(recs.len(), 2);
        let bash = &recs[0];
        assert_eq!(bash.name, "bash");
        assert_eq!(bash.version, "5.2.15-1");
        assert_eq!(bash.description, "GNU Bourne Again shell");
        assert_eq!(
            bash.filename.as_deref(),
            Some("pool/main/b/bash/bash_5.2.15-1_amd64.deb")
        );
        assert_eq!(bash.size, Some(123456));
        assert_eq!(bash.sha256.as_deref(), Some("deadbeef"));
        assert_eq!(bash.depends.len(), 2);
        assert_eq!(bash.depends[0], "libc6 (>= 2.38)");
    }

    #[test]
    fn load_dir_reads_plain_and_gz() {
        let dir = std::env::temp_dir().join(format!("aptlists-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("dists_main_Packages"), STANZA).unwrap();
        // gzip-compressed variant
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        use std::io::Write;
        enc.write_all(STANZA.as_bytes()).unwrap();
        fs::write(
            dir.join("other_dists_main_Packages.gz"),
            enc.finish().unwrap(),
        )
        .unwrap();
        let cache = load_dir(&dir).unwrap();
        assert_eq!(cache.len(), 4); // 2 stanzas x 2 files (dupes expected)
        assert!(cache.show("vim").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_dir_empty_fails() {
        let dir = std::env::temp_dir().join(format!("aptlists-empty-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(matches!(load_dir(&dir), Err(ListsError::Empty)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_line_does_not_drop_stanza() {
        // one bad line must not invalidate the whole record
        let recs =
            parse_packages("Package: ok\nVersion: 1.0\nthis is not a field\nDescription: fine\n\n");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "ok");
    }

    #[test]
    fn duplicate_fields_first_match_and_continuation_safe() {
        // duplicate fields: lookup keeps first-match semantics; the
        // continuation must bind to the last field without corrupting
        // the first or panicking
        let stanza = "Package: p\nVersion: 1\n\
                      Description: first\nDescription: second\n extended line\n\n";
        let recs = parse_packages(stanza);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].description, "first");
    }

    #[test]
    fn depends_continuation_lines_join() {
        let stanza = "Package: p\nVersion: 1\nDescription: d\n\
                      Depends: libc6 (>= 2.38),\n libtinfo6\n\n";
        let recs = parse_packages(stanza);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].depends, vec!["libc6 (>= 2.38)", "libtinfo6"]);
    }

    #[test]
    fn missing_fields_skipped() {
        let recs = parse_packages("Package: x\n\nPackage: y\nVersion: 1\nDescription: d\n\n");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "y");
    }

    #[test]
    fn stanza_at_bytes_reads_single_record() {
        // Arrange: two stanzas; offset of the second is computed, not hardcoded.
        let first = "Package: one\nVersion: 1.0\nDescription: first\n\n";
        let second = "Package: two\nVersion: 2.0\nDescription: second\nFilename: pool/t.deb\n\n";
        let mut data = String::from(first);
        let off = data.len() as u64;
        data.push_str(second);
        // Act
        let rec = stanza_at_bytes(data.as_bytes(), off).unwrap();
        // Assert
        assert_eq!(rec.name, "two");
        assert_eq!(rec.version, "2.0");
        assert_eq!(rec.filename.as_deref(), Some("pool/t.deb"));
    }

    #[test]
    fn stanza_at_bytes_eof_and_garbage_fail_soft() {
        // Arrange
        let data = b"Package: p\nVersion: 1\nDescription: d\n";
        // Act + Assert: past-EOF offset → None; mid-file offset at a
        // non-stanza boundary → None (no Package/Version fields).
        assert!(stanza_at_bytes(data, data.len() as u64 + 1).is_none());
        assert!(stanza_at_bytes(data, 3).is_none());
    }
}
