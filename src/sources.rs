// SPDX-License-Identifier: GPL-3.0-or-later
//! apt sources.list / deb822 `.sources` parsing and the
//! `pkgIndexFile::Describe` origin strings used by `apt-cache policy`
//! and `apt-cache madison`.
//!
//! Ports the filename derivation from apt-pkg `URItoFileName` +
//! `IndexTarget::Option(FILENAME)` and the `$(SITE) $(RELEASE)/
//! $(COMPONENT) $(ARCHITECTURE) Packages` description template.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// One `deb`/`deb-src` source entry (a single URI × suite × components).
#[derive(Debug, Clone)]
pub struct SourceEntry {
    /// Source URI verbatim from the sources file (no trailing slash
    /// normalization — apt's SITE option uses the entry URI).
    pub uri: String,
    /// Suite/dist — `dists/<dist>/` path component, or a flat-archive
    /// path ending in `/`.
    pub dist: String,
    /// Suite components (`main`, `restricted`, ...).
    pub components: Vec<String>,
    /// Architectures from the entry; empty means native-only.
    pub archs: Vec<String>,
    /// `deb-src` entries produce `Sources` indexes, not `Packages`.
    pub is_src: bool,
}

/// Errors reading sources files.
#[derive(Debug)]
pub enum SourcesError {
    Io(std::io::Error),
}

impl std::fmt::Display for SourcesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read sources: {e}"),
        }
    }
}

impl std::error::Error for SourcesError {}

impl From<std::io::Error> for SourcesError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Parse one-line `deb`/`deb-src` sources.list format:
/// `deb [ options ] uri suite [component1] [component2] [...]`
/// Comment lines (`#`) and blank lines are skipped; `deb-src` entries
/// are kept (flagged) for completeness even though policy only
/// describes `Packages` indexes.
pub fn parse_sources_list(text: &str) -> Vec<SourceEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.split_whitespace();
        let Some(kind) = it.next() else { continue };
        let is_src = match kind {
            "deb" => false,
            "deb-src" => true,
            _ => continue,
        };
        // Skip one-line options `[ ... ]` — may contain spaces.
        let mut fields: Vec<&str> = it.collect();
        if fields.first().is_some_and(|f| f.starts_with('[')) {
            // options may span multiple tokens until ']'
            while !fields.is_empty() && !fields[0].contains(']') {
                fields.remove(0);
            }
            if !fields.is_empty() {
                fields.remove(0); // the token containing ']'
            }
        }
        if fields.len() < 2 {
            continue;
        }
        let uri = fields[0].to_string();
        let dist = fields[1].to_string();
        let components: Vec<String> = fields[2..].iter().map(|s| s.to_string()).collect();
        out.push(SourceEntry {
            uri,
            dist,
            components,
            archs: Vec::new(),
            is_src,
        });
    }
    out
}

/// Parse a deb822 `.sources` file. Only `Types: deb` stanzas produce
/// `Packages` index entries; `URIs`/`Suites`/`Components` are
/// space-separated and may repeat across lines via continuation.
fn fields_of(stanza: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut cur: Option<usize> = None;
    for line in stanza.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = cur {
                fields[i].1.push(' ');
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
    fields
}

/// Collect all values of a (possibly repeated) field.
fn field_values<'a>(fields: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    fields
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(key))
        .flat_map(|(_, v)| v.split_whitespace())
        .collect()
}

pub fn parse_sources_deb822(text: &str) -> Vec<SourceEntry> {
    let mut out = Vec::new();
    for stanza in text.split("\n\n") {
        if stanza.lines().all(|l| {
            let t = l.trim_start();
            t.is_empty() || t.starts_with('#')
        }) {
            continue;
        }
        let fields = fields_of(stanza);
        let types = field_values(&fields, "Types");
        // Mixed deb+deb-src stanzas still emit Packages indexes; the
        // src side is irrelevant to policy/madison.
        if !types.iter().any(|t| t.eq_ignore_ascii_case("deb")) {
            continue;
        }
        let is_src = false;
        let uris = field_values(&fields, "URIs");
        let suites = field_values(&fields, "Suites");
        let components = field_values(&fields, "Components")
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        let archs = field_values(&fields, "Architectures")
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        for uri in uris {
            for suite in &suites {
                out.push(SourceEntry {
                    uri: uri.to_string(),
                    dist: suite.to_string(),
                    components: components.clone(),
                    archs: archs.clone(),
                    is_src,
                });
            }
        }
    }
    out
}

/// Load sources from `etc/sources.list` and `etc/sources.list.d/*`
/// (sorted), mirroring Dir::Etc::sourcelist + sourceparts.
pub fn load_sources(etc: &Path) -> Result<Vec<SourceEntry>, SourcesError> {
    let mut entries = Vec::new();
    let main = etc.join("sources.list");
    if main.is_file() {
        entries.extend(parse_sources_list(&fs::read_to_string(&main)?));
    }
    let parts = etc.join("sources.list.d");
    if parts.is_dir() {
        let mut files: Vec<PathBuf> = fs::read_dir(&parts)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .map(|e| e == "list" || e == "sources")
                        .unwrap_or(false)
            })
            .collect();
        files.sort();
        for f in files {
            let text = fs::read_to_string(&f)?;
            if f.extension().is_some_and(|e| e == "sources") {
                entries.extend(parse_sources_deb822(&text));
            } else {
                entries.extend(parse_sources_list(&text));
            }
        }
    }
    Ok(entries)
}

// --- URI → lists filename (URItoFileName port) -------------------------

/// Percent-encode bytes outside the printable set plus apt's unsafe
/// characters — apt-pkg `QuoteString` with the URItoFileName bad-list.
fn quote_string(s: &str) -> String {
    const BAD: &str = "\\|{}[]<>\"^~_=!@#$%^&*";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if BAD.contains(b as char) || b <= 0x20 || b >= 0x7f || b == b'%' {
            out.push_str(&format!("%{:02x}", b));
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Split a URI into (host[:port], path). Scheme and any
/// userinfo are discarded, matching `URItoFileName` which clears
/// Access/User/Password before serializing.
fn uri_host_path(uri: &str) -> (String, String) {
    let rest = uri.split_once("://").map(|(_, r)| r).unwrap_or(uri);
    // Strip userinfo.
    let rest = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // Drop an explicit default-ish port? apt keeps Port in the host
    // serialization; keep it verbatim.
    (authority.to_string(), path.to_string())
}

/// apt-pkg `URItoFileName`: host+path, unsafe chars percent-encoded,
/// `/` flattened to `_`.
pub fn uri_to_file_name(uri: &str) -> String {
    let (host, path) = uri_host_path(uri);
    let joined = format!("{host}{path}");
    quote_string(&joined).replace('/', "_")
}

// --- index target expansion ---------------------------------------------

/// `constructMetaIndexURI`: non-flat dists get `dists/<dist>/`;
/// dist ending in `/` is a flat archive appended verbatim.
fn index_uri(base: &str, dist: &str, metakey: &str) -> String {
    // pkgSourceList::Type::FixupURI guarantees a trailing slash.
    let base = if base.ends_with('/') {
        base.to_string()
    } else {
        format!("{base}/")
    };
    if dist == "/" {
        format!("{base}{metakey}")
    } else if dist.ends_with('/') {
        format!("{base}{}{}", dist, metakey)
    } else {
        format!("{base}dists/{dist}/{metakey}")
    }
}

/// Build the pkgcache FileName → Describe map for all `deb` entries.
/// Keys are the lists-relative filename (e.g.
/// `ftp.example.com_ubuntu_dists_resolute_main_binary-amd64_Packages`);
/// values are `apt-cache policy`-style origin strings
/// (`<uri> <dist>/<component> <arch> Packages`).
///
/// `archs` supplies the configured architectures (native + foreign,
/// from `APT::Architectures`/dpkg) for entries without an explicit
/// `Architectures` field; `all` is always tried as well since apt
/// emits `binary-all` indexes for `implicit:all`.
pub fn origin_map(entries: &[SourceEntry], archs: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for e in entries {
        if e.is_src || e.components.is_empty() {
            continue;
        }
        let site = e.uri.trim_end_matches('/');
        for comp in &e.components {
            let mut entry_archs: Vec<String> = if e.archs.is_empty() {
                let mut a = archs.to_vec();
                a.push("all".to_string());
                a
            } else {
                e.archs.clone()
            };
            entry_archs.sort();
            entry_archs.dedup();
            for arch in &entry_archs {
                let metakey = if e.dist.ends_with('/') {
                    // flatMetaKey: "Packages" — describe is
                    // "$(RELEASE) Packages" with no component/arch.
                    "Packages".to_string()
                } else {
                    format!("{comp}/binary-{arch}/Packages")
                };
                let uri = index_uri(&e.uri, &e.dist, &metakey);
                let fname = uri_to_file_name(&uri);
                let desc = if e.dist.ends_with('/') {
                    format!("{site} {} Packages", e.dist.trim_end_matches('/'))
                } else {
                    format!("{site} {}/{} {} Packages", e.dist, comp, arch)
                };
                map.insert(fname, desc);
            }
        }
    }
    map
}

/// Look up a pkgcache `FileName` (absolute lists path, possibly with a
/// compression suffix) in the origin map. Returns the Describe string.
pub fn describe(map: &HashMap<String, String>, file_name: &str) -> Option<String> {
    let base = Path::new(file_name)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())?;
    if let Some(d) = map.get(&base) {
        return Some(d.clone());
    }
    // pkgcache may record the compressed variant (.gz/.xz/.zst/.lz4).
    for ext in [".gz", ".xz", ".zst", ".lz4"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            if let Some(d) = map.get(stripped) {
                return Some(d.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_deb_lines() {
        // Arrange
        let text = "# comment\ndeb http://ftp.example.com/ubuntu resolute main restricted\n\
                    deb-src http://src.example.com/ubuntu resolute main\n\
                    deb [arch=amd64 signed-by=/k.gpg] https://m.example.com/debian bookworm contrib\n";
        // Act
        let entries = parse_sources_list(text);
        // Assert
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].uri, "http://ftp.example.com/ubuntu");
        assert_eq!(entries[0].dist, "resolute");
        assert_eq!(entries[0].components, vec!["main", "restricted"]);
        assert!(!entries[0].is_src);
        assert!(entries[1].is_src);
        assert_eq!(entries[2].uri, "https://m.example.com/debian");
        assert_eq!(entries[2].components, vec!["contrib"]);
    }

    #[test]
    fn parses_deb822_sources() {
        // Arrange
        let text = "Types: deb\nURIs: https://dl.example.com/linux/app/deb/\nSuites: stable\n\
                    Components: main\nArchitectures: amd64\n\
                    X-Repolib-Name: App\n\n\
                    Types: deb-src\nURIs: https://src.example.com/debian\nSuites: trixie\nComponents: main\n";
        // Act
        let entries = parse_sources_deb822(text);
        // Assert: only the `deb` stanza yields a Packages entry;
        // deb-src produces Sources indexes, not Packages.
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].uri, "https://dl.example.com/linux/app/deb/");
        assert_eq!(entries[0].archs, vec!["amd64"]);
        assert!(!entries[0].is_src);
    }

    #[test]
    fn uri_to_file_name_flattens() {
        // Arrange + Act
        let name = uri_to_file_name(
            "http://ftp.iitm.ac.in/ubuntu/dists/resolute-updates/main/binary-amd64/Packages",
        );
        // Assert — matches real /var/lib/apt/lists filenames
        assert_eq!(
            name,
            "ftp.iitm.ac.in_ubuntu_dists_resolute-updates_main_binary-amd64_Packages"
        );
    }

    #[test]
    fn origin_map_describes_packages_index() {
        // Arrange
        let entries = vec![SourceEntry {
            uri: "http://ftp.example.com/ubuntu".to_string(),
            dist: "resolute".to_string(),
            components: vec!["main".to_string()],
            archs: vec![],
            is_src: false,
        }];
        // Act
        let map = origin_map(&entries, &["amd64".to_string()]);
        // Assert
        let d = describe(
            &map,
            "/var/lib/apt/lists/ftp.example.com_ubuntu_dists_resolute_main_binary-amd64_Packages",
        )
        .unwrap();
        assert_eq!(
            d,
            "http://ftp.example.com/ubuntu resolute/main amd64 Packages"
        );
    }

    #[test]
    fn describe_strips_compression_suffix() {
        // Arrange
        let mut map = HashMap::new();
        map.insert(
            "h_dists_x_main_binary-amd64_Packages".to_string(),
            "desc".to_string(),
        );
        // Act + Assert
        assert_eq!(
            describe(
                &map,
                "/var/lib/apt/lists/h_dists_x_main_binary-amd64_Packages.xz"
            ),
            Some("desc".to_string())
        );
        assert_eq!(describe(&map, "/var/lib/apt/lists/other"), None);
    }

    #[test]
    fn flat_archive_uses_flat_metakey() {
        // Arrange
        let entries = vec![SourceEntry {
            uri: "http://flat.example.com/".to_string(),
            dist: "dists/".to_string(),
            components: vec!["main".to_string()],
            archs: vec![],
            is_src: false,
        }];
        // Act
        let map = origin_map(&entries, &["amd64".to_string()]);
        // Assert: flat archive -> <uri><dist>Packages filename
        assert!(map.contains_key("flat.example.com_dists_Packages"));
    }
}
