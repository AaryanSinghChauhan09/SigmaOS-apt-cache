#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-apt-cache — apt-cache-style package metadata query, Debian-inspired.
//!
//! Models the read side of APT: an in-memory cache of package records that
//! supports `search` (substring match on name/description) and `show`
//! (exact record lookup). Fail-fast on unknown packages.

use std::fmt;

/// pkgcache.bin on-disk cache decoder (apt-pkg/pkgcache.cc port).
pub mod cache;
/// `.changes` volatile-file expansion (`AddVolatileFile` changes branch).
pub mod changes;
/// apt `Configuration` tree + `ReadConfigFile` parser port.
pub mod config;
/// `.deb` volatile-record reader (`debDebFile`/`GetContent` port).
pub mod deb;
/// Builtin apt configuration operation tables (apt 3.2.2 init ops).
pub mod defaults;
/// Read-only `pkgDepCache` port (dependency state for pattern matchers).
pub mod depcache;
/// POSIX ERE engine (regcomp/regexec subset) for pattern selectors.
pub mod ere;
/// `contrib/error.cc` — the `GlobalError` message queue.
pub mod err;
pub mod gen;
pub mod gencache;
pub mod gendep;
pub mod genfile;
pub mod gensrc;
pub mod genutil;
/// APT package-list index loading (`Packages` files, incl. compressed).
pub mod lists;
pub mod mmap;
/// `cachefilter-patterns` — the `?`/`~` pattern DSL (`ParsePattern`).
pub mod patterns;
/// apt-pkg helper ports: fnmatch, arch specs, language/variant lists.
pub mod preferences;
pub mod progress;
pub mod sources;
pub mod srcrecords;
pub mod tagfile;
pub mod util;

pub use lists::{load_dir, parse_packages, ListsError};

/// Build a `PackageCache` from a decoded pkgcache.bin image.
///
/// Iterates every package version in the cache and hydrates each record
/// from the index stanza it was parsed from (the Version's VerFile →
/// PackageFile → file-offset chain). Index files are decompressed once
/// per path and cached for the duration of the load. When the
/// referenced file is unreadable or the stanza cannot be parsed, a
/// minimal record (name + version) is emitted so queries still work.
pub fn from_pkgcache(cache: &cache::Cache) -> PackageCache {
    let mut files: std::collections::HashMap<String, Option<Vec<u8>>> =
        std::collections::HashMap::new();
    let mut records = Vec::new();
    for pkg in cache.all_pkgs() {
        let Some(name) = cache.pkg_name(pkg).map(str::to_string) else {
            continue;
        };
        for ver in cache.pkg_versions(pkg) {
            let version = cache.ver_str(ver).unwrap_or("").to_string();
            if version.is_empty() {
                continue;
            }
            let rec = cache
                .ver_files(ver)
                .first()
                .and_then(|(pf, off)| {
                    let path = cache.pf_file_name(*pf)?;
                    let bytes = files
                        .entry(path.to_string())
                        .or_insert_with(|| lists::decompress(std::path::Path::new(path)).ok())
                        .as_ref()?;
                    lists::stanza_at_bytes(bytes, *off)
                })
                .or_else(|| PackageRecord::new(&name, &version, "").ok());
            if let Some(rec) = rec {
                records.push(rec);
            }
        }
    }
    let mut c = PackageCache::new();
    c.load(records);
    c
}

/// Errors querying the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheError {
    /// No package record with the requested name.
    NotFound(String),
    /// Empty package name or version supplied.
    EmptyField(&'static str),
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(n) => write!(f, "package not found: {n}"),
            Self::EmptyField(field) => write!(f, "empty field: {field}"),
        }
    }
}

impl std::error::Error for CacheError {}

/// A single binary package record, mirroring apt-cache `show` output fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRecord {
    /// Binary package name.
    pub name: String,
    /// Candidate version.
    pub version: String,
    /// Short description.
    pub description: String,
    /// Source package name, if different.
    pub source: Option<String>,
    /// Pool-relative path of the `.deb`, if known.
    pub filename: Option<String>,
    /// Compressed `.deb` size in bytes, if known.
    pub size: Option<u64>,
    /// SHA-256 of the `.deb`, if known.
    pub sha256: Option<String>,
    /// Raw dependency clauses (unparsed), if declared.
    pub depends: Vec<String>,
}

impl PackageRecord {
    /// Create a record; fails fast on empty required fields.
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        description: impl Into<String>,
    ) -> Result<Self, CacheError> {
        let (name, version) = (name.into(), version.into());
        if name.trim().is_empty() {
            return Err(CacheError::EmptyField("name"));
        }
        if version.trim().is_empty() {
            return Err(CacheError::EmptyField("version"));
        }
        Ok(Self {
            name,
            version,
            description: description.into(),
            source: None,
            filename: None,
            size: None,
            sha256: None,
            depends: Vec::new(),
        })
    }
}

/// In-memory package cache. Read-heavy, write-once-at-load (SRP, immutable queries).
#[derive(Debug, Default)]
pub struct PackageCache {
    packages: Vec<PackageRecord>,
}

impl PackageCache {
    /// Empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Load records (e.g. parsed from package lists).
    pub fn load(&mut self, records: Vec<PackageRecord>) {
        self.packages = records;
    }

    /// `apt-cache search <query>` — case-insensitive substring over name+description.
    pub fn search(&self, query: &str) -> Vec<&PackageRecord> {
        let q = query.to_lowercase();
        self.packages
            .iter()
            .filter(|p| {
                p.name.to_lowercase().contains(&q) || p.description.to_lowercase().contains(&q)
            })
            .collect()
    }

    /// `apt-cache show <pkg>` — exact name lookup, fail-fast if absent.
    pub fn show(&self, name: &str) -> Result<&PackageRecord, CacheError> {
        self.packages
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| CacheError::NotFound(name.to_string()))
    }

    /// All records for a package name (multi-arch indexes may list several).
    pub fn records(&self, name: &str) -> Vec<&PackageRecord> {
        self.packages.iter().filter(|p| p.name == name).collect()
    }

    /// Number of cached records.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// `apt-cache depends <pkg>` — parsed dependency names of the
    /// package's `Depends` field (version/arch/profile clauses stripped).
    pub fn depends_names(&self, name: &str) -> Vec<String> {
        self.show(name)
            .map(|r| r.depends.iter().flat_map(|d| parse_dep_names(d)).collect())
            .unwrap_or_default()
    }

    /// `apt-cache rdepends <pkg>` — packages whose `Depends` mention
    /// `name` (reverse dependency lookup).
    pub fn rdepends(&self, name: &str) -> Vec<&PackageRecord> {
        self.packages
            .iter()
            .filter(|p| {
                p.depends
                    .iter()
                    .flat_map(|d| parse_dep_names(d))
                    .any(|d| d == name)
            })
            .collect()
    }

    /// Dependency closure over `Depends`, like apt's install set.
    /// Returns package names in BFS order starting with `name`.
    /// A dependency edge is followed when the target name exists in
    /// the cache and, if a version relation is given, some cached
    /// version of the target satisfies it.
    pub fn dep_closure(&self, name: &str) -> Vec<String> {
        let mut order = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut queue = std::collections::VecDeque::new();
        seen.insert(name.to_string());
        queue.push_back(name.to_string());
        while let Some(pkg) = queue.pop_front() {
            order.push(pkg.clone());
            let Some(rec) = self.records(&pkg).into_iter().next() else {
                continue;
            };
            for clause in &rec.depends {
                for dep in parse_dep_clauses(clause) {
                    if !self.satisfies(&dep) {
                        continue;
                    }
                    if seen.insert(dep.name.clone()) {
                        queue.push_back(dep.name.clone());
                    }
                }
            }
        }
        order
    }

    /// Whether the cache holds a version of `dep.name` satisfying the
    /// clause's version relation (or the package exists at all when no
    /// relation is specified).
    fn satisfies(&self, dep: &DepClause) -> bool {
        let versions: Vec<&str> = self
            .records(&dep.name)
            .into_iter()
            .map(|r| r.version.as_str())
            .collect();
        if versions.is_empty() {
            return false;
        }
        match (&dep.rel, &dep.version) {
            (None, _) => true,
            (Some(rel), Some(ver)) => versions.iter().any(|v| {
                debian_version_cmp(v, ver)
                    .map(|o| rel.matches(o))
                    .unwrap_or(false)
            }),
            _ => true,
        }
    }
}

/// A parsed dependency clause: `name (rel version) [arch] <!profile>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepClause {
    /// Dependency package name (may contain `:any`/`-dev` etc.).
    pub name: String,
    /// Version relation, if specified.
    pub rel: Option<VersionRel>,
    /// Required version, if a relation is given.
    pub version: Option<String>,
    /// Architecture restriction from `[arch]`, if present.
    pub arch: Option<String>,
    /// Build-profile restriction from `<!profile>`, if present.
    pub profile: Option<String>,
}

/// Debian version relation operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionRel {
    /// `<<` strictly earlier.
    Earlier,
    /// `<=` earlier or equal.
    EarlierEq,
    /// `=` exactly equal.
    Equal,
    /// `>=` later or equal.
    LaterEq,
    /// `>>` strictly later.
    Later,
}

impl VersionRel {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "<<" => Some(Self::Earlier),
            "<=" => Some(Self::EarlierEq),
            "=" => Some(Self::Equal),
            ">=" => Some(Self::LaterEq),
            ">>" => Some(Self::Later),
            _ => None,
        }
    }

    /// Whether `ord` (candidate vs required, from `debian_version_cmp`)
    /// satisfies this relation.
    fn matches(self, ord: std::cmp::Ordering) -> bool {
        use std::cmp::Ordering::*;
        match self {
            Self::Earlier => ord == Less,
            Self::EarlierEq => ord != Greater,
            Self::Equal => ord == Equal,
            Self::LaterEq => ord != Less,
            Self::Later => ord == Greater,
        }
    }
}

/// Parses one Depends-field value (comma-separated clauses) into
/// [`DepClause`]s. Strips `[arch]` and `<!profile>` restrictions —
/// callers doing install-set math typically ignore them.
pub fn parse_dep_clauses(field: &str) -> Vec<DepClause> {
    field
        .split(',')
        .filter_map(|raw| {
            let s = raw.trim();
            if s.is_empty() {
                return None;
            }
            let mut rest = s;
            let mut arch = None;
            let mut profile = None;
            // Trailing "<!profile>" build-profile restriction.
            if let Some(stripped) = rest.strip_suffix('>') {
                if let Some(start) = stripped.rfind("<!") {
                    profile = Some(stripped[start + 2..].to_string());
                    rest = stripped[..start].trim_end();
                }
            }
            // Trailing "[arch]" architecture restriction.
            if let Some(end) = rest.rfind(']') {
                if let Some(start) = rest[..end].rfind('[') {
                    arch = Some(rest[start + 1..end].to_string());
                    rest = rest[..start].trim_end();
                }
            }
            // "name (rel version)" or bare "name".
            let (name, rel, version) = if let Some(open) = rest.find('(') {
                let name = rest[..open].trim().to_string();
                let inner = rest[open + 1..].trim_end_matches(')').trim();
                let mut it = inner.split_whitespace();
                let rel = it.next().and_then(VersionRel::parse);
                let version = it.next().map(str::to_string);
                (name, rel, version)
            } else {
                (rest.trim().to_string(), None, None)
            };
            if name.is_empty() {
                return None;
            }
            // Strip arch qualifier: "perl:any"/"libc6:amd64" → bare name
            // (real package names never contain ':').
            let name = name.split(':').next().unwrap_or("").to_string();
            Some(DepClause {
                name,
                rel,
                version,
                arch,
                profile,
            })
        })
        .collect()
}

/// Just the package names from a Depends-field value.
pub fn parse_dep_names(field: &str) -> Vec<String> {
    parse_dep_clauses(field)
        .into_iter()
        .map(|d| d.name)
        .collect()
}

/// Compares two Debian versions per Policy §5.6.12:
/// `[epoch:]upstream[-debian-revision]`. Returns `None` for strings
/// with no comparable content.
pub const PACKAGE_VERSION: &str = "3.2.2";

pub fn debian_version_cmp(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering::*;

    // dpkg verrevcmp: '~' sorts before everything, then ASCII, with
    // non-alphanumeric bytes sorting after alphanumerics.
    fn order(c: u8) -> i32 {
        match c {
            0 => 0,
            b'~' => -1,
            c if c.is_ascii_alphanumeric() => c as i32,
            c => c as i32 + 256,
        }
    }
    fn verrevcmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
        let (mut a, mut b) = (a, b);
        loop {
            let mut first_diff = 0i32;
            // Compare non-digit portions character by character.
            while a.first().is_some_and(|c| !c.is_ascii_digit())
                || b.first().is_some_and(|c| !c.is_ascii_digit())
            {
                let ac = order(*a.first().unwrap_or(&0));
                let bc = order(*b.first().unwrap_or(&0));
                if ac != bc {
                    return if ac < bc { Less } else { Greater };
                }
                if !a.is_empty() {
                    a = &a[1..];
                }
                if !b.is_empty() {
                    b = &b[1..];
                }
            }
            // Skip leading zeros in digit runs.
            while a.first() == Some(&b'0') {
                a = &a[1..];
            }
            while b.first() == Some(&b'0') {
                b = &b[1..];
            }
            // Compare digit runs: first differing digit decides.
            while a.first().is_some_and(u8::is_ascii_digit)
                && b.first().is_some_and(u8::is_ascii_digit)
            {
                if first_diff == 0 {
                    first_diff = *a.first().unwrap() as i32 - *b.first().unwrap() as i32;
                }
                a = &a[1..];
                b = &b[1..];
            }
            if a.first().is_some_and(u8::is_ascii_digit) {
                return Greater;
            }
            if b.first().is_some_and(u8::is_ascii_digit) {
                return Less;
            }
            if first_diff != 0 {
                return if first_diff < 0 { Less } else { Greater };
            }
            if a.is_empty() && b.is_empty() {
                return Equal;
            }
        }
    }

    fn split_epoch(v: &str) -> (u64, &str) {
        match v.split_once(':') {
            Some((e, rest)) => (e.parse().unwrap_or(0), rest),
            None => (0, v),
        }
    }
    // Debian revision follows the LAST '-' (upstream may contain '-').
    fn split_rev(v: &str) -> (&str, &str) {
        match v.rsplit_once('-') {
            Some((u, r)) if !u.is_empty() && !r.is_empty() => (u, r),
            _ => (v, ""),
        }
    }
    if a.is_empty() && b.is_empty() {
        return None;
    }
    let (ea, ra) = split_epoch(a);
    let (eb, rb) = split_epoch(b);
    Some(ea.cmp(&eb).then_with(|| {
        let (ua, da) = split_rev(ra);
        let (ub, db) = split_rev(rb);
        verrevcmp(ua.as_bytes(), ub.as_bytes())
            .then_with(|| verrevcmp(da.as_bytes(), db.as_bytes()))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache() -> PackageCache {
        let mut c = PackageCache::new();
        c.load(vec![
            PackageRecord::new("bash", "5.2.15-1", "GNU Bourne Again shell").unwrap(),
            PackageRecord::new("coreutils", "9.4-1", "GNU core utilities").unwrap(),
            PackageRecord::new("apt", "2.6.1", "commandline package manager").unwrap(),
        ]);
        c
    }

    #[test]
    fn search_matches_name() {
        let c = cache();
        let hits = c.search("bash");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "bash");
    }

    #[test]
    fn search_matches_description_case_insensitive() {
        assert_eq!(cache().search("SHELL").len(), 1);
    }

    #[test]
    fn show_returns_record() {
        assert_eq!(cache().show("apt").unwrap().version, "2.6.1");
    }

    #[test]
    fn show_missing_fails() {
        assert_eq!(
            cache().show("nonexistent"),
            Err(CacheError::NotFound("nonexistent".into()))
        );
    }

    #[test]
    fn empty_fields_rejected() {
        assert!(PackageRecord::new("", "1.0", "d").is_err());
        assert!(PackageRecord::new("n", "  ", "d").is_err());
    }

    #[test]
    fn arrange_dep_field_act_parse_assert_clauses() {
        let clauses = parse_dep_clauses(
            "libc6 (>= 2.34), libfoo [amd64], libbar (<< 2.0) [amd64] <!nocheck>, perl:any",
        );
        assert_eq!(clauses.len(), 4);
        assert_eq!(clauses[0].name, "libc6");
        assert_eq!(clauses[0].rel, Some(VersionRel::LaterEq));
        assert_eq!(clauses[0].version.as_deref(), Some("2.34"));
        assert_eq!(clauses[1].arch.as_deref(), Some("amd64"));
        assert_eq!(clauses[2].profile.as_deref(), Some("nocheck"));
        assert_eq!(clauses[3].name, "perl"); // :any arch qualifier stripped
    }

    #[test]
    fn arrange_versions_act_cmp_assert_policy_order() {
        use std::cmp::Ordering::*;
        assert_eq!(debian_version_cmp("1.0", "1.0"), Some(Equal));
        assert_eq!(debian_version_cmp("1.0", "1.1"), Some(Less));
        assert_eq!(debian_version_cmp("1:1.0", "2.0"), Some(Greater)); // epoch wins
        assert_eq!(debian_version_cmp("1.0~beta", "1.0"), Some(Less)); // ~ first
        assert_eq!(debian_version_cmp("1.0-1", "1.0-2"), Some(Less)); // revision
        assert_eq!(debian_version_cmp("2.10", "2.9"), Some(Greater)); // numeric, not lexical
        assert_eq!(debian_version_cmp("1.0+a", "1.0+b"), Some(Less));
    }

    #[test]
    fn arrange_dep_graph_act_closure_assert_bfs() {
        let mut c = PackageCache::new();
        let mk = |n: &str, v: &str, deps: &[&str]| {
            let mut r = PackageRecord::new(n, v, "d").unwrap();
            r.depends = deps.iter().map(|s| s.to_string()).collect();
            r
        };
        c.load(vec![
            mk("app", "1.0", &["liba (>= 2.0), libb"]),
            mk("liba", "2.5", &["libc"]),
            mk("liba-old", "1.0", &[]), // decoy name only
            mk("libb", "1.0", &[]),
            mk("libc", "3.0", &[]),
        ]);
        assert_eq!(c.dep_closure("app"), vec!["app", "liba", "libb", "libc"]);
        assert_eq!(c.depends_names("app"), vec!["liba", "libb"]);
        // rdepends: who depends on libc?
        assert_eq!(c.rdepends("libc").len(), 1);
        assert_eq!(c.rdepends("libc")[0].name, "liba");
    }

    #[test]
    fn arrange_dep_version_gate_act_closure_assert_skip() {
        let mut c = PackageCache::new();
        let mut app = PackageRecord::new("app", "1.0", "d").unwrap();
        app.depends = vec!["libx (>= 9.9)".into()];
        let libx = PackageRecord::new("libx", "1.0", "d").unwrap();
        c.load(vec![app, libx]);
        // libx 1.0 does not satisfy >= 9.9 → edge not followed.
        assert_eq!(c.dep_closure("app"), vec!["app"]);
    }
}
