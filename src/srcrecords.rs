// SPDX-License-Identifier: GPL-3.0-or-later
//! `Sources` index loading for `apt-cache showsrc`.
//!
//! Ports the read side of apt-pkg `pkgSrcRecords`: deb822 `Sources`
//! stanzas are matched by `Package:` name or by entries in the
//! comma-separated `Binary:` field (apt's `Find(name, SrcOnly=false)`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::lists::{decompress, ListsError};

/// Suffixes treated as source-index files, longest first.
const SRC_SUFFIXES: &[&str] = &["Sources.xz", "Sources.gz", "Sources.zst", "Sources"];

/// A parsed `Sources` stanza: the raw text (for display) plus the
/// fields apt's matcher needs.
#[derive(Debug)]
pub struct SourceRecord {
    /// Raw stanza text as it appears in the index.
    pub stanza: String,
    /// `Package:` field — the source package name.
    pub package: String,
    /// `Version:` field.
    pub version: String,
    /// `Binary:` field split on commas (binary package names this
    /// source builds).
    pub binaries: Vec<String>,
}

/// Errors loading source indexes.
#[derive(Debug)]
pub enum SrcError {
    Io(std::io::Error),
    Decompress(String),
    /// No `Sources` index files were found.
    Empty,
}

impl std::fmt::Display for SrcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read lists directory: {e}"),
            Self::Decompress(e) => write!(f, "cannot decompress index: {e}"),
            Self::Empty => write!(f, "no Sources index files found"),
        }
    }
}

impl std::error::Error for SrcError {}

impl From<std::io::Error> for SrcError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ListsError> for SrcError {
    fn from(e: ListsError) -> Self {
        match e {
            ListsError::Io(e) => Self::Io(e),
            ListsError::Decompress(e) => Self::Decompress(e),
            ListsError::Empty => Self::Empty,
        }
    }
}

/// Collect `Sources` index paths under `dir`, sorted for deterministic
/// order (apt iterates indexes in source-list order).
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
        if SRC_SUFFIXES.iter().any(|s| name.ends_with(s)) {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

/// Parse one deb822 stanza into a `SourceRecord`. Returns `None` when
/// the stanza lacks `Package` or `Version`.
fn record_from_stanza(stanza: &str) -> Option<SourceRecord> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut cur: Option<usize> = None;
    for line in stanza.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = cur {
                fields[i].1.push('\n');
                fields[i].1.push_str(line.trim());
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        fields.push((key.trim().to_string(), value.trim().to_string()));
        cur = Some(fields.len() - 1);
    }
    let get = |k: &str| {
        fields
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    };
    let package = get("Package")?.to_string();
    let version = get("Version")?.to_string();
    // apt's Binaries() splits the Binary field on commas.
    let binaries = get("Binary")
        .map(|b| {
            b.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Some(SourceRecord {
        stanza: stanza.trim_end().to_string(),
        package,
        version,
        binaries,
    })
}

/// Parse `Sources` index text into records (one per stanza).
pub fn parse_sources(text: &str) -> Vec<SourceRecord> {
    text.split("\n\n").filter_map(record_from_stanza).collect()
}

/// `pkgSrcRecords::Find(name, SrcOnly)` over an iterator of records:
/// returns records whose `Package` equals `name`, or — when `src_only`
/// is false — whose `Binary` list contains `name`.
pub fn find<'a>(records: &'a [SourceRecord], name: &str, src_only: bool) -> Vec<&'a SourceRecord> {
    records
        .iter()
        .filter(|r| r.package == name || (!src_only && r.binaries.iter().any(|b| b == name)))
        .collect()
}

/// Load every `Sources` index under `dir` into records, deduplicated
/// by stanza content (apt dedupes identical records by SHA1 of AsStr).
pub fn load_dir(dir: &Path) -> Result<Vec<SourceRecord>, SrcError> {
    let files = index_files(dir)?;
    if files.is_empty() {
        return Err(SrcError::Empty);
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for path in files {
        let bytes = decompress(&path)?;
        let text = String::from_utf8_lossy(&bytes);
        for rec in parse_sources(&text) {
            if seen.insert(rec.stanza.clone()) {
                out.push(rec);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn parses_stanzas_and_fields() {
        // Arrange + Act
        let recs = parse_sources(STANZA);
        // Assert
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].package, "bash");
        assert_eq!(recs[0].version, "5.3-2ubuntu1");
        assert_eq!(
            recs[0].binaries,
            vec!["bash", "bash-doc", "bash-completion"]
        );
        assert!(recs[0].stanza.starts_with("Package: bash"));
    }

    #[test]
    fn find_matches_package_and_binary() {
        // Arrange
        let recs = parse_sources(STANZA);
        // Act + Assert
        // source name hit
        assert_eq!(find(&recs, "coreutils", false).len(), 1);
        // binary-name hit (bash-doc is a binary of source "bash")
        let hits = find(&recs, "bash-doc", false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].package, "bash");
        // src_only disables binary matching
        assert!(find(&recs, "bash-doc", true).is_empty());
        // unknown name
        assert!(find(&recs, "nonexistent", false).is_empty());
    }

    #[test]
    fn load_dir_reads_plain_and_gz() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("srclists-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x_dists_main_source_Sources"), STANZA).unwrap();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        use std::io::Write;
        enc.write_all(STANZA.as_bytes()).unwrap();
        fs::write(
            dir.join("y_dists_main_source_Sources.gz"),
            enc.finish().unwrap(),
        )
        .unwrap();
        // Act
        let recs = load_dir(&dir).unwrap();
        // Assert: 2 stanzas x 2 files, deduped by content -> 2 records
        assert_eq!(recs.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_dir_empty_fails() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("srclists-empty-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // Act + Assert
        assert!(matches!(load_dir(&dir), Err(SrcError::Empty)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_package_or_version_skipped() {
        // Arrange + Act
        let recs = parse_sources("Package: x\n\nVersion: 1\nPackage: y\nVersion: 2\nBinary: y\n\n");
        // Assert
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].package, "y");
    }
}
