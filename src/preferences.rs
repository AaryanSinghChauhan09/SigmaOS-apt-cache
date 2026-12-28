// SPDX-License-Identifier: GPL-3.0-or-later
//! apt_preferences(5) pin files and version-priority resolution.
//!
//! Ports the matching semantics of apt-pkg `policy.cc`/`versionmatch.cc`:
//! `Package:`/`Pin:`/`Pin-Priority:` records are applied in file order,
//! first match wins per version (or per index file for `Package: *`
//! default pins). Priority resolution mirrors `pkgPolicy::GetPriority`:
//! a version pin wins over file priorities unless every file is `never`;
//! otherwise the version takes the max of its files' priorities.

use std::fs;
use std::path::{Path, PathBuf};

use crate::cache::{flag, Cache};

/// pkgPolicy NEVER_PIN (std::numeric_limits<short>::min()).
pub const NEVER_PIN: i32 = i16::MIN as i32;

/// Pin match type — the leading word of the `Pin:` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinType {
    Version,
    SourceVersion,
    Release,
    Origin,
}

/// Which packages a pin record applies to.
#[derive(Debug, Clone)]
enum PkgSpec {
    /// `Package: *` — a default pin evaluated per index file.
    All,
    /// Exact group name, optionally `:arch` qualified.
    Name { name: String, arch: Option<String> },
    /// Glob/regex group-name pattern (`*?[` or `/.../ `), optionally `:arch`.
    Pattern { pat: String, arch: Option<String> },
    /// `src:name` — pins versions of the named source package.
    Source { name: String },
}

/// Parsed `release` pin conditions (pkgVersionMatch::Release).
#[derive(Debug, Clone, Default)]
struct ReleaseMatch {
    all: bool,
    /// `v=` or a bare digit-leading spec — matched on ReleaseFile.Version.
    ver: Option<(String, bool)>,
    /// `o=` — ReleaseFile.Origin (fnmatch).
    origin: Option<String>,
    /// `a=` — ReleaseFile.Archive (fnmatch).
    archive: Option<String>,
    /// `n=` — ReleaseFile.Codename (fnmatch).
    codename: Option<String>,
    /// `l=` — ReleaseFile.Label (fnmatch).
    label: Option<String>,
    /// Bare non-`=` spec — fnmatch on Archive OR Codename.
    simple: Option<String>,
    /// `c=` — PackageFile.Component (fnmatch).
    component: Option<String>,
    /// `b=` — PackageFile.Architecture (fnmatch).
    arch: Option<String>,
}

/// One pin: package selector + match expression + priority.
#[derive(Debug, Clone)]
pub struct Pin {
    spec: PkgSpec,
    ty: PinType,
    /// Raw `Pin:` data after the type word.
    data: String,
    priority: i32,
}

/// Ordered pin list parsed from preferences files.
#[derive(Debug, Default)]
pub struct Preferences {
    /// `Package: *` records — matched per index file (pkgPolicy::Defaults).
    file_pins: Vec<Pin>,
    /// Named/pattern records — matched per package version (VerPins).
    ver_pins: Vec<Pin>,
}

/// Errors parsing a preferences file. Mirrors apt's fail-fast behavior on
/// structurally invalid records.
#[derive(Debug)]
pub enum PrefError {
    Io(std::io::Error),
    /// Record without a `Package:` header.
    MissingPackage(String),
    /// `Pin-Priority` missing, zero, or non-numeric — upstream's
    /// "No priority (or zero) specified for pin".
    BadPriority(String),
    /// Priority parses but is outside the i16 pin range (or the
    /// integer itself overflowed i32, which also queues a
    /// "Cannot convert" error upstream).
    OutOfRangePriority {
        file: String,
        value: String,
        convert_error: bool,
    },
    /// `Pin-Priority: never` on a non-`*` Package record.
    NeverNotGlobal(String),
}

impl std::fmt::Display for PrefError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read preferences: {e}"),
            Self::MissingPackage(file) => {
                write!(f, "{file}: invalid record, no Package header")
            }
            Self::BadPriority(file) => {
                write!(f, "{file}: bad or out-of-range Pin-Priority")
            }
            Self::OutOfRangePriority { file, value, .. } => {
                write!(
                    f,
                    "{file}: Value {value} is outside the range of valid pin priorities"
                )
            }
            Self::NeverNotGlobal(file) => {
                write!(f, "{file}: 'Pin-Priority: never' requires 'Package: *'")
            }
        }
    }
}

impl std::error::Error for PrefError {}

impl From<std::io::Error> for PrefError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn parse_pin_type(word: &str) -> Option<PinType> {
    if word.eq_ignore_ascii_case("version") {
        Some(PinType::Version)
    } else if word.eq_ignore_ascii_case("source-version") {
        Some(PinType::SourceVersion)
    } else if word.eq_ignore_ascii_case("release") {
        Some(PinType::Release)
    } else if word.eq_ignore_ascii_case("origin") {
        Some(PinType::Origin)
    } else {
        None
    }
}

/// Split `name[:arch]` honoring the `src:` prefix (apt strips `src:`
/// before splitting the arch suffix).
fn parse_pkg_spec(raw: &str) -> PkgSpec {
    let (is_src, rest) = match raw.strip_prefix("src:") {
        Some(r) => (true, r),
        None => (false, raw),
    };
    let (name, arch) = match rest.rfind(':') {
        Some(i) if !rest[i + 1..].is_empty() => (&rest[..i], Some(rest[i + 1..].to_string())),
        _ => (rest, None),
    };
    if is_src {
        return PkgSpec::Source {
            name: name.to_string(),
        };
    }
    // apt expands `/regex/` and `*?[` patterns over all groups — a `*`
    // inside a multi-name Package field is such a pattern (only a
    // sole `Package: *` record becomes a Defaults pin; the caller
    // handles that case before reaching here).
    let is_pattern = (name.starts_with('/') && name.ends_with('/') && name.len() >= 2)
        || name.contains(['*', '?', '[']);
    if is_pattern {
        PkgSpec::Pattern {
            pat: name.to_string(),
            arch,
        }
    } else {
        PkgSpec::Name {
            name: name.to_string(),
            arch,
        }
    }
}

/// Parse the `Pin:` field value into (type, data). The first
/// whitespace-delimited word is the type; the remainder is data.
fn parse_pin_value(value: &str) -> Option<(PinType, String)> {
    let value = value.trim();
    let end = value.find(char::is_whitespace).unwrap_or(value.len());
    let ty = parse_pin_type(&value[..end])?;
    let data = value[end..].trim().to_string();
    Some((ty, data))
}

/// `strtol` base-10 prefix semantics (`pkgTagSection::FindI`):
/// optional sign, digits, trailing junk ignored; no digits yields the
/// Default (0); overflow clamps to LONG_MIN/LONG_MAX and flags.
fn strtol_prefix(v: &str) -> (i64, bool) {
    let b = v.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let digits = i;
    let mut mag: u128 = 0;
    let mut overflow = false;
    let limit = if neg {
        i64::MAX as u128 + 1
    } else {
        i64::MAX as u128
    };
    while i < b.len() && b[i].is_ascii_digit() {
        mag = mag
            .saturating_mul(10)
            .saturating_add(u128::from(b[i] - b'0'));
        if mag > limit {
            overflow = true;
        }
        i += 1;
    }
    if i == digits {
        return (0, false);
    }
    if overflow {
        return (if neg { i64::MIN } else { i64::MAX }, true);
    }
    let val = mag as i128;
    ((if neg { -val } else { val }) as i64, false)
}

/// Parse `Pin-Priority` with upstream `ReadPinFile` semantics:
/// `never` is a case-sensitive compare, valid only on `Package: *`
/// records; integers use `FindI`/strtol rules, must be nonzero and
/// fit i16 (a literal -32768 silently clamps to -32767).
fn parse_priority(value: &str, is_global: bool, file: &str) -> Result<i32, PrefError> {
    let v = value.trim();
    if v == "never" {
        return if is_global {
            Ok(NEVER_PIN)
        } else {
            Err(PrefError::NeverNotGlobal(file.to_string()))
        };
    }
    let (num, overflow) = strtol_prefix(v);
    // FindI errors (and yields its Default) when the value overflows
    // int; the policy layer then reports the priority out of range.
    if overflow || num < i64::from(i32::MIN) || num > i64::from(i32::MAX) {
        return Err(PrefError::OutOfRangePriority {
            file: file.to_string(),
            value: v.to_string(),
            convert_error: true,
        });
    }
    let mut p = num as i32;
    if p == NEVER_PIN {
        p = NEVER_PIN + 1;
    }
    if p < i16::MIN as i32 || p > i16::MAX as i32 {
        return Err(PrefError::OutOfRangePriority {
            file: file.to_string(),
            value: v.to_string(),
            convert_error: false,
        });
    }
    if p == 0 {
        return Err(PrefError::BadPriority(file.to_string()));
    }
    Ok(p)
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

/// The upstream `E:` messages a record error queues — `ReadPinFile`
/// reports them and ends the file.
fn pref_error_texts(e: &PrefError) -> Vec<String> {
    match e {
        PrefError::Io(e) => vec![format!("cannot read preferences: {e}")],
        PrefError::MissingPackage(file) => vec![format!(
            "Invalid record in the preferences file {file}, no Package header"
        )],
        PrefError::BadPriority(_) => {
            vec!["No priority (or zero) specified for pin".to_string()]
        }
        PrefError::OutOfRangePriority {
            file,
            value,
            convert_error,
        } => {
            let mut msgs = Vec::new();
            if *convert_error {
                msgs.push(format!("Cannot convert {value} to integer: out of range"));
            }
            msgs.push(format!(
                "{file}: Value {value} is outside the range of valid pin priorities (-32768 to 32767)"
            ));
            msgs
        }
        PrefError::NeverNotGlobal(file) => vec![format!(
            "{file}: The special 'Pin-Priority: never' can only be used for 'Package: *' records"
        )],
    }
}

/// Parse one deb822-style record body into zero or more pins.
fn record_pins(stanza: &str, file: &str) -> Result<Vec<Pin>, PrefError> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut cur: Option<usize> = None;
    for line in stanza.lines() {
        let t = line.trim_start();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = cur {
                fields[i].1.push(' ');
                fields[i].1.push_str(t);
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
            .find(|(key, _)| key.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    };
    let Some(package) = get("Package") else {
        // apt errors on any non-empty record lacking Package.
        return Err(PrefError::MissingPackage(file.to_string()));
    };
    let Some(pin_value) = get("Pin") else {
        return Ok(Vec::new());
    };
    // `Package: *` clears Name upstream, which forbids the
    // version/source-version pin types (they require a named package).
    let global = package.trim() == "*";
    let pin_value = pin_value.trim();
    let word_end = pin_value
        .find(char::is_whitespace)
        .unwrap_or(pin_value.len());
    let word = &pin_value[..word_end];
    let named_only =
        word.eq_ignore_ascii_case("version") || word.eq_ignore_ascii_case("source-version");
    let Some((ty, data)) = parse_pin_value(pin_value) else {
        // Unknown pin type: apt warns and skips the record.
        crate::err::warning(format!("Did not understand pin type {word}"));
        return Ok(Vec::new());
    };
    if named_only && global {
        crate::err::warning(format!("Did not understand pin type {word}"));
        return Ok(Vec::new());
    }
    let Some(prio_value) = get("Pin-Priority") else {
        return Err(PrefError::BadPriority(file.to_string()));
    };
    // Upstream validates Pin-Priority once per record, before
    // CreatePin runs for each package name; `never` is allowed only
    // when the whole Package field is `*`.
    let priority = parse_priority(prio_value, global, file)?;
    let names: Vec<&str> = package.split_whitespace().collect();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let spec = if global {
            PkgSpec::All
        } else {
            parse_pkg_spec(name)
        };
        out.push(Pin {
            spec,
            ty,
            data: data.clone(),
            priority,
        });
    }
    Ok(out)
}

impl Preferences {
    /// Parse preferences text (concatenated records).
    pub fn parse(text: &str, file: &str) -> Result<Self, PrefError> {
        let mut prefs = Preferences::default();
        for stanza in text.split("\n\n") {
            // A stanza with no fields at all is a comment/blank block.
            if stanza.lines().all(|l| {
                let t = l.trim_start();
                t.is_empty() || t.starts_with('#')
            }) {
                continue;
            }
            for pin in record_pins(stanza, file)? {
                if matches!(pin.spec, PkgSpec::All) {
                    prefs.file_pins.push(pin);
                } else {
                    prefs.ver_pins.push(pin);
                }
            }
        }
        Ok(prefs)
    }

    /// `ReadPinFile` — records are processed in order; the first
    /// malformed record queues its `E:` message(s) and ends the file
    /// early (pins from earlier records are kept).
    pub fn parse_partial(text: &str, file: &str) -> Self {
        let mut prefs = Preferences::default();
        for stanza in text.split("\n\n") {
            // A stanza with no fields at all is a comment/blank block.
            if stanza.lines().all(|l| {
                let t = l.trim_start();
                t.is_empty() || t.starts_with('#')
            }) {
                continue;
            }
            match record_pins(stanza, file) {
                Ok(pins) => {
                    for pin in pins {
                        if matches!(pin.spec, PkgSpec::All) {
                            prefs.file_pins.push(pin);
                        } else {
                            prefs.ver_pins.push(pin);
                        }
                    }
                }
                Err(e) => {
                    for msg in pref_error_texts(&e) {
                        crate::err::error(msg);
                    }
                    break;
                }
            }
        }
        prefs
    }

    /// `ReadPinFile` — a missing file is skipped silently, an
    /// unreadable one queues `W: Unable to read`, and record errors
    /// queue `E:` messages without failing the load.
    pub fn load_file(path: &Path) -> Self {
        if !path.is_file() {
            return Self::default();
        }
        match fs::read(path) {
            Ok(bytes) => Self::parse_partial(
                &String::from_utf8_lossy(&bytes),
                &path.display().to_string(),
            ),
            Err(e) => {
                crate::err::warning(format!(
                    "Unable to read {} - open ({}: {})",
                    path.display(),
                    e.raw_os_error().unwrap_or(0),
                    os_error_string(&e)
                ));
                Self::default()
            }
        }
    }

    /// `ReadPinDir` — every `*.pref` or extensionless regular file in
    /// `dir`, sorted by name; skipped entries and per-file errors are
    /// reported but never stop the scan.
    pub fn load_dir(dir: &Path) -> Self {
        let mut prefs = Self::default();
        if !dir.is_dir() {
            if dir != Path::new("/dev/null") {
                crate::err::warning(format!("Unable to read {}", dir.display()));
            }
            return prefs;
        }
        let mut files: Vec<PathBuf> = Vec::new();
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                crate::err::warning(format!(
                    "Unable to read {} - opendir ({}: {})",
                    dir.display(),
                    e.raw_os_error().unwrap_or(0),
                    os_error_string(&e)
                ));
                return prefs;
            }
        };
        for ent in entries.flatten() {
            let name = ent.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with('.') {
                continue;
            }
            let path = ent.path();
            // GetListOfFilesInDir(dir, "pref", sort, allow-no-ext):
            // accepts `.pref` and extensionless names only.
            let ext_ok = match name.rfind('.') {
                None => true,
                Some(i) => matches!(&name[i + 1..], "pref" | ""),
            };
            if path.is_dir() {
                // Directories are skipped silently unless their name
                // would otherwise be accepted.
                if ext_ok {
                    crate::err::notice(format!(
                        "Ignoring '{name}' in directory '{}' as it is not a regular file",
                        dir.display()
                    ));
                }
                continue;
            }
            if !path.is_file() {
                crate::err::notice(format!(
                    "Ignoring '{name}' in directory '{}' as it is not a regular file",
                    dir.display()
                ));
                continue;
            }
            if !ext_ok {
                crate::err::notice(format!(
                    "Ignoring file '{name}' in directory '{}' as it has an invalid filename extension",
                    dir.display()
                ));
                continue;
            }
            files.push(path);
        }
        files.sort();
        for f in files {
            prefs.merge(Self::load_file(&f));
        }
        prefs
    }

    /// `BuildPolicy`'s file selection: `Dir::Etc::Preferences` (via
    /// FindFile) followed by every file in `Dir::Etc::PreferencesParts`
    /// (via FindDir).
    pub fn load_system() -> Self {
        let cfg = crate::config::system_config();
        let file = cfg.find_file("Dir::Etc::Preferences", "");
        let mut prefs = Self::load_file(Path::new(&file));
        let dir = cfg.find_dir("Dir::Etc::PreferencesParts", "/dev/null");
        prefs.merge(Self::load_dir(Path::new(dir.trim_end_matches('/'))));
        prefs
    }

    /// `pkgPolicy::CreatePin(Release, "", data, 990)` — the
    /// `APT::Default-Release` override. The pin lands at the head of
    /// the defaults table: the policy constructor runs before the pin
    /// files are read, so it claims matching files first.
    pub fn prepend_default_release(&mut self, data: String) {
        self.file_pins.insert(
            0,
            Pin {
                spec: PkgSpec::All,
                ty: PinType::Release,
                data,
                priority: 990,
            },
        );
    }

    /// Append another preferences file's pins after the existing ones
    /// (file order matters: earlier pins claim versions/files first).
    pub fn merge(&mut self, other: Self) {
        self.file_pins.extend(other.file_pins);
        self.ver_pins.extend(other.ver_pins);
    }

    /// True when no pins are configured.
    pub fn is_empty(&self) -> bool {
        self.file_pins.is_empty() && self.ver_pins.is_empty()
    }

    /// pkgPolicy::GetPriority(pkgCache::PkgFileIterator) — the per-file
    /// pin after base flags and `Package: *` default pins.
    pub fn file_priority(&self, cache: &Cache, pf: u32) -> i32 {
        let mut p = if cache.pf_flags(pf) & flag::NOT_SOURCE != 0 {
            100
        } else {
            let rls = cache.pf_release(pf);
            if rls != 0 {
                let f = cache.rls_flags(rls);
                if f & 0b10 != 0 {
                    100 // ReleaseFileFlags::ButAutomaticUpgrades
                } else if f & 0b01 != 0 {
                    1 // ReleaseFileFlags::NotAutomatic
                } else {
                    500
                }
            } else {
                500
            }
        };
        let mut fixed = false;
        for pin in &self.file_pins {
            // (not fixed || never) && current != never && file matches
            if (fixed && pin.priority != NEVER_PIN) || p == NEVER_PIN || !file_match(cache, pin, pf)
            {
                continue;
            }
            p = pin.priority;
            fixed = true;
        }
        p
    }

    /// pkgPolicy::GetPriority(pkgCache::VerIterator) — version pin wins
    /// unless every file is `never`; otherwise max of file priorities.
    /// Status-file (NotSource) versions that are not the installed
    /// version contribute -1, matching apt's "bogus entries" rule.
    pub fn version_priority(&self, cache: &Cache, ver: u32) -> i32 {
        let pkg = cache.ver_parent_pkg(ver);
        if let Some(pin) = self.ver_pins.iter().find(|p| ver_pin_match(cache, p, ver)) {
            if pin.priority == NEVER_PIN {
                return NEVER_PIN;
            }
            let files = cache.ver_files(ver);
            if files
                .iter()
                .any(|(pf, _)| self.file_priority(cache, *pf) != NEVER_PIN)
            {
                return pin.priority;
            }
        }
        let mut best = i32::MIN;
        for (pf, _) in cache.ver_files(ver) {
            let contrib =
                if cache.pf_flags(pf) & flag::NOT_SOURCE != 0 && cache.pkg_cur_ver(pkg) != ver {
                    -1
                } else {
                    self.file_priority(cache, pf)
                };
            best = best.max(contrib);
        }
        if best == i32::MIN {
            0
        } else {
            best
        }
    }

    /// `pkgPolicy::GetPriority(ver, ConsiderFiles=false)` — the
    /// version-pin-only priority `apt-cache policy`'s "Pinned
    /// packages" section uses: first matching pin (never → NEVER_PIN),
    /// else 0 when no pin applies or every file is `never`.
    pub fn version_pin_priority(&self, cache: &Cache, ver: u32) -> i32 {
        if let Some(pin) = self.ver_pins.iter().find(|p| ver_pin_match(cache, p, ver)) {
            if pin.priority == NEVER_PIN {
                return NEVER_PIN;
            }
            if cache
                .ver_files(ver)
                .iter()
                .any(|(pf, _)| self.file_priority(cache, *pf) != NEVER_PIN)
            {
                return pin.priority;
            }
        }
        0
    }

    /// pkgPolicy::GetPriority for a volatile `.deb` record. Upstream
    /// merges the file into the cache as one PackageFile (component
    /// `local-deb`, architecture `""`, no ReleaseFile, `LocalSource`
    /// flag → base priority 500) carrying a single version, so pin
    /// evaluation reduces to: first matching version pin (version
    /// pins only — no source version, release pins see only the
    /// `local-deb` component) else the file priority after `Package: *`
    /// file pins.
    pub fn volatile_priority(&self, name: &str, version: &str, arch: &str, native: &str) -> i32 {
        let file_prio = self.volatile_file_priority();
        if let Some(pin) = self
            .ver_pins
            .iter()
            .find(|p| volatile_pin_match(p, name, version, arch, native))
        {
            if pin.priority == NEVER_PIN {
                return NEVER_PIN;
            }
            if file_prio != NEVER_PIN {
                return pin.priority;
            }
        }
        file_prio
    }

    /// Base 500 for the volatile PackageFile, then `Package: *` file
    /// pins in order (first match wins unless `never`).
    fn volatile_file_priority(&self) -> i32 {
        let mut p = 500i32;
        let mut fixed = false;
        for pin in &self.file_pins {
            if (fixed && pin.priority != NEVER_PIN) || p == NEVER_PIN {
                continue;
            }
            if !volatile_file_match(pin) {
                continue;
            }
            p = pin.priority;
            fixed = true;
        }
        p
    }
}

// --- volatile (.deb) matching -------------------------------------------

/// Package selector match for a volatile record — same rules as
/// `spec_matches_pkg` but keyed on the stanza's Package/Architecture
/// instead of a cache package.
fn volatile_spec_match(spec: &PkgSpec, name: &str, arch: &str, native: &str) -> bool {
    let arch_ok = |a: Option<&str>| -> bool {
        let Some(a) = a else { return true };
        if a.eq_ignore_ascii_case("any") {
            return true;
        }
        let want = if a.eq_ignore_ascii_case("native") {
            native
        } else {
            a
        };
        arch.eq_ignore_ascii_case(want)
    };
    match spec {
        PkgSpec::All => true,
        // src: selectors need a source record — volatile debs have none.
        PkgSpec::Source { .. } => false,
        PkgSpec::Name { name: n, arch: a } => n == name && arch_ok(a.as_deref()),
        PkgSpec::Pattern { pat, arch: a } => {
            expression_matches(pat, Some(name)) && arch_ok(a.as_deref())
        }
    }
}

/// `pkgVersionMatch::FileMatch(PkgFileIterator)` for the volatile
/// PackageFile: no ReleaseFile, Component `local-deb`, Architecture
/// `""`, Site empty.
fn volatile_file_match(pin: &Pin) -> bool {
    match matcher_for(pin) {
        Matcher::Release(rm) => volatile_release_match(&rm),
        // Origin pins need a ReleaseFile site — volatile files have none.
        _ => false,
    }
}

/// Release conditions against the volatile PackageFile (no
/// ReleaseFile): `a=`/bare specs and `c=` match Component `local-deb`,
/// `b=` matches the empty architecture, everything else fails.
fn volatile_release_match(rm: &ReleaseMatch) -> bool {
    if rm.all {
        return true;
    }
    // No ReleaseFile: an empty condition set matches vacuously
    // (upstream FileMatch(PkgFile) `else if` branch falls through).
    if rm.ver.is_some() || rm.origin.is_some() || rm.codename.is_some() || rm.label.is_some() {
        return false;
    }
    for pat in [&rm.archive, &rm.simple, &rm.component]
        .into_iter()
        .flatten()
    {
        if !expression_matches(pat, Some("local-deb")) {
            return false;
        }
    }
    if let Some(b) = &rm.arch {
        if !expression_matches(b, Some("")) {
            return false;
        }
    }
    true
}

/// Version-pin match for a volatile record.
fn volatile_pin_match(pin: &Pin, name: &str, version: &str, arch: &str, native: &str) -> bool {
    if !volatile_spec_match(&pin.spec, name, arch, native) {
        return false;
    }
    match matcher_for(pin) {
        Matcher::Version { pat, prefix } => version_string_match(&pat, prefix, Some(version)),
        Matcher::SourceVersion { .. } => false,
        Matcher::Release(rm) => volatile_release_match(&rm),
        // No ReleaseFile → Origin pins cannot match (upstream
        // FileMatch(PkgFile) `else return false`).
        Matcher::Origin(_) => false,
    }
}

// --- matching -----------------------------------------------------------

/// pkgVersionMatch::ExpressionMatches — `/re/` compiles a POSIX ERE
/// (REG_EXTENDED|REG_ICASE); anything else is fnmatch(FNM_CASEFOLD).
pub fn expression_matches(pattern: &str, text: Option<&str>) -> bool {
    let Some(text) = text else {
        return false;
    };
    if pattern.len() >= 2 && pattern.starts_with('/') && pattern.ends_with('/') {
        return crate::ere::expression_match(
            &pattern[1..pattern.len() - 1],
            text,
            crate::ere::EreOpts {
                icase: true,
                newline_anchors: false,
            },
        );
    }
    crate::util::fnmatch(pattern, text)
}

/// pkgVersionMatch::MatchVer — case-insensitive equality, or prefix when
/// `prefix` is set (trailing `*` was stripped by the caller).
fn match_ver(text: Option<&str>, pat: &str, prefix: bool) -> bool {
    let Some(text) = text else {
        return false;
    };
    if text.len() < pat.len() || (!prefix && text.len() != pat.len()) {
        return false;
    }
    text.get(..pat.len())
        .is_some_and(|h| h.eq_ignore_ascii_case(pat))
}

/// Version/SourceVersion match: MatchVer OR fnmatch on the pattern.
fn version_string_match(pattern: &str, prefix: bool, text: Option<&str>) -> bool {
    match_ver(text, pattern, prefix) || expression_matches(pattern, text)
}

/// Parse a `release` pin's data into conditions. `*` matches all;
/// data without `=` is a simple archive/codename (or `v=`-style version
/// when it starts with a digit); `k=v` fragments are comma-separated.
fn parse_release(data: &str) -> ReleaseMatch {
    let mut m = ReleaseMatch::default();
    // pkgVersionMatch returns early on empty data, leaving every
    // condition unset — distinct from `*` (MatchAll) and from any
    // parsed field. This is what makes `pkg/` match only versions
    // reachable through files without a ReleaseFile (dpkg status).
    if data.is_empty() {
        return m;
    }
    if data == "*" {
        m.all = true;
        return m;
    }
    if !data.contains('=') {
        if data.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let (pat, prefix) = strip_star(data);
            m.ver = Some((pat, prefix));
        } else {
            m.simple = Some(data.to_string());
        }
        return m;
    }
    for frag in data.split(',') {
        let frag = frag.trim();
        // apt compares the first two chars against "k=" and takes the
        // remainder as the value.
        if frag.len() < 3 {
            continue;
        }
        let (key, val) = frag.split_at(2);
        match key.to_ascii_lowercase().as_str() {
            "v=" => {
                let (pat, prefix) = strip_star(val);
                m.ver = Some((pat, prefix));
            }
            "o=" => m.origin = Some(val.to_string()),
            "a=" => m.archive = Some(val.to_string()),
            "n=" => m.codename = Some(val.to_string()),
            "l=" => m.label = Some(val.to_string()),
            "c=" => m.component = Some(val.to_string()),
            "b=" => m.arch = Some(val.to_string()),
            _ => {}
        }
    }
    m
}

/// Strip a single trailing `*` (apt's VerPrefixMatch marker).
fn strip_star(data: &str) -> (String, bool) {
    match data.strip_suffix('*') {
        Some(p) => (p.to_string(), true),
        None => (data.to_string(), false),
    }
}

/// Cached parse of a pin's `Pin:` data for matching.
enum Matcher {
    Version { pat: String, prefix: bool },
    SourceVersion { pat: String, prefix: bool },
    Release(ReleaseMatch),
    Origin(String),
}

fn matcher_for(pin: &Pin) -> Matcher {
    match pin.ty {
        PinType::Version | PinType::SourceVersion => {
            let (pat, prefix) = strip_star(&pin.data);
            if pin.ty == PinType::Version {
                Matcher::Version { pat, prefix }
            } else {
                Matcher::SourceVersion { pat, prefix }
            }
        }
        PinType::Release => Matcher::Release(parse_release(&pin.data)),
        PinType::Origin => {
            let d = pin.data.trim();
            let site = if d.len() >= 2 && d.starts_with('"') && d.ends_with('"') {
                &d[1..d.len() - 1]
            } else {
                d
            };
            Matcher::Origin(site.to_string())
        }
    }
}

/// `pkgVersionMatch(Type=Release)::FileMatch` on a PackageFile —
/// the matcher behind `apt-cache depends pkg/release` selectors.
/// Shares the pin release-condition semantics.
pub fn release_selector_match(cache: &Cache, pf: u32, data: &str) -> bool {
    let pin = Pin {
        spec: PkgSpec::All,
        ty: PinType::Release,
        data: data.to_string(),
        priority: 0,
    };
    file_match(cache, &pin, pf)
}

/// `release_selector_match` for a volatile `.deb` PackageFile (no
/// ReleaseFile, Component `local-deb`, Architecture `""`).
pub fn release_selector_match_volatile(data: &str) -> bool {
    let pin = Pin {
        spec: PkgSpec::All,
        ty: PinType::Release,
        data: data.to_string(),
        priority: 0,
    };
    match matcher_for(&pin) {
        Matcher::Release(rm) => volatile_release_match(&rm),
        _ => false,
    }
}

/// Does the pin's package selector apply to this package?
fn spec_matches_pkg(cache: &Cache, spec: &PkgSpec, ver: u32) -> bool {
    let pkg = cache.ver_parent_pkg(ver);
    let gname = cache.grp_name(cache.pkg_group(pkg)).unwrap_or("");
    match spec {
        PkgSpec::All => true,
        PkgSpec::Source { name } => {
            // src: pins key on the source package's group name.
            let sv = cache.ver_source_version(ver);
            if sv == 0 {
                return false;
            }
            let sgrp = cache.sv_group(sv);
            cache.grp_name(sgrp) == Some(name.as_str())
        }
        PkgSpec::Name { name, arch } => gname == name && arch_matches(cache, arch.as_deref(), pkg),
        PkgSpec::Pattern { pat, arch } => {
            expression_matches(pat, Some(gname)) && arch_matches(cache, arch.as_deref(), pkg)
        }
    }
}

/// PackageArchitectureMatchesSpecification subset: no qualifier or
/// `any` matches everything; `native` resolves to the cache arch;
/// otherwise exact (case-insensitive) match.
fn arch_matches(cache: &Cache, arch: Option<&str>, pkg: u32) -> bool {
    let Some(a) = arch else {
        return true;
    };
    if a.eq_ignore_ascii_case("any") {
        return true;
    }
    let want = if a.eq_ignore_ascii_case("native") {
        cache.native_arch()
    } else {
        a
    };
    cache
        .pkg_arch(pkg)
        .is_some_and(|p| p.eq_ignore_ascii_case(want))
}

/// pkgVersionMatch::FileMatch on a PackageFile (release conditions,
/// then component/architecture). Shared by version- and file-level pins.
fn file_match(cache: &Cache, pin: &Pin, pf: u32) -> bool {
    let m = matcher_for(pin);
    let rm = match &m {
        Matcher::Release(rm) => rm,
        Matcher::Origin(site) => {
            let rls = cache.pf_release(pf);
            return rls != 0 && expression_matches(site, cache.rls_site(rls));
        }
        // Version-type pins never match a bare file.
        _ => return false,
    };
    let rls = cache.pf_release(pf);
    if rm.all {
        return true;
    }
    let all_empty = rm.ver.is_none()
        && rm.origin.is_none()
        && rm.archive.is_none()
        && rm.codename.is_none()
        && rm.label.is_none()
        && rm.component.is_none()
        && rm.arch.is_none()
        && rm.simple.is_none();
    if rls != 0 {
        // FileMatch(RlsFile): an empty condition set matches nothing.
        if all_empty {
            return false;
        }
        if let Some((pat, prefix)) = &rm.ver {
            let v = cache.rls_version(rls);
            if !match_ver(v, pat, *prefix) && !expression_matches(pat, v) {
                return false;
            }
        }
        if let Some(o) = &rm.origin {
            if !expression_matches(o, cache.rls_origin(rls)) {
                return false;
            }
        }
        if let Some(a) = &rm.archive {
            if !expression_matches(a, cache.rls_archive(rls)) {
                return false;
            }
        }
        if let Some(n) = &rm.codename {
            if !expression_matches(n, cache.rls_codename(rls)) {
                return false;
            }
        }
        if let Some(l) = &rm.label {
            if !expression_matches(l, cache.rls_label(rls)) {
                return false;
            }
        }
        if let Some(s) = &rm.simple {
            let arch = cache.rls_archive(rls);
            let cod = cache.rls_codename(rls);
            if !expression_matches(s, arch) && !expression_matches(s, cod) {
                return false;
            }
        }
    } else {
        // No release file (e.g. dpkg status): versionmatch only lets
        // the archive (`a=`) and bare release spec match Component;
        // every other condition fails outright.
        if rm.ver.is_some() || rm.origin.is_some() || rm.codename.is_some() || rm.label.is_some() {
            return false;
        }
        if let Some(a) = &rm.archive {
            if !expression_matches(a, cache.pf_component(pf)) {
                return false;
            }
        }
        if let Some(s) = &rm.simple {
            if !expression_matches(s, cache.pf_component(pf)) {
                return false;
            }
        }
    }
    if let Some(c) = &rm.component {
        if !expression_matches(c, cache.pf_component(pf)) {
            return false;
        }
    }
    if let Some(b) = &rm.arch {
        if !expression_matches(b, cache.pf_arch(pf)) {
            return false;
        }
    }
    // With a ReleaseFile, all-empty already returned false above; with
    // none (dpkg status), upstream FileMatch(PkgFile) matches vacuously.
    true
}

/// Does a version-level pin apply to this version? First the package
/// selector, then the match expression (Version/SourceVersion on the
/// version strings; Release/Origin on any of the version's files).
fn ver_pin_match(cache: &Cache, pin: &Pin, ver: u32) -> bool {
    if !spec_matches_pkg(cache, &pin.spec, ver) {
        return false;
    }
    match matcher_for(pin) {
        Matcher::Version { pat, prefix } => version_string_match(&pat, prefix, cache.ver_str(ver)),
        Matcher::SourceVersion { pat, prefix } => {
            let sv = cache.ver_source_version(ver);
            let sver = if sv == 0 { None } else { cache.sv_ver_str(sv) };
            version_string_match(&pat, prefix, sver)
        }
        Matcher::Release(_) | Matcher::Origin(_) => cache
            .ver_files(ver)
            .iter()
            .any(|(pf, _)| file_match(cache, pin, *pf)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_record() {
        // Arrange
        let text = "Package: snapd\nPin: release a=*\nPin-Priority: -10\n\n";
        // Act
        let p = Preferences::parse(text, "t").unwrap();
        // Assert
        assert_eq!(p.ver_pins.len(), 1);
        assert_eq!(p.ver_pins[0].priority, -10);
    }

    #[test]
    fn package_star_is_file_pin() {
        // Arrange
        let text = "Package: *\nPin: origin \"linuxmint.com\"\nPin-Priority: 700\n\n";
        // Act
        let p = Preferences::parse(text, "t").unwrap();
        // Assert
        assert!(p.ver_pins.is_empty());
        assert_eq!(p.file_pins.len(), 1);
        assert_eq!(p.file_pins[0].priority, 700);
    }

    #[test]
    fn never_only_for_global() {
        // Arrange
        let bad = "Package: foo\nPin: release a=*\nPin-Priority: never\n\n";
        // Act + Assert
        assert!(matches!(
            Preferences::parse(bad, "t"),
            Err(PrefError::NeverNotGlobal(_))
        ));
        let ok = "Package: *\nPin: release a=*\nPin-Priority: never\n\n";
        assert!(Preferences::parse(ok, "t").is_ok());
    }

    #[test]
    fn zero_and_missing_priority_fail() {
        // Arrange
        let zero = "Package: x\nPin: version 1.0\nPin-Priority: 0\n\n";
        let missing = "Package: x\nPin: version 1.0\n\n";
        // Act + Assert
        assert!(matches!(
            Preferences::parse(zero, "t"),
            Err(PrefError::BadPriority(_))
        ));
        assert!(matches!(
            Preferences::parse(missing, "t"),
            Err(PrefError::BadPriority(_))
        ));
    }

    #[test]
    fn missing_package_fails() {
        // Arrange
        let text = "Pin: version 1.0\nPin-Priority: 100\n\n";
        // Act + Assert
        assert!(matches!(
            Preferences::parse(text, "t"),
            Err(PrefError::MissingPackage(_))
        ));
    }

    #[test]
    fn comments_and_continuation_lines() {
        // Arrange: comment lines, blank separators, wrapped Pin field.
        let text =
            "# comment\nPackage: p1 p2\nPin: release o=Debian,\n a=stable\nPin-Priority: 600\n\n";
        // Act
        let p = Preferences::parse(text, "t").unwrap();
        // Assert: two package names -> two pins
        assert_eq!(p.ver_pins.len(), 2);
        assert_eq!(p.ver_pins[0].priority, 600);
    }

    #[test]
    fn version_pin_strips_trailing_star() {
        // Arrange
        let text = "Package: bash\nPin: version 5.2*\nPin-Priority: 700\n\n";
        // Act
        let p = Preferences::parse(text, "t").unwrap();
        // Assert
        match &p.ver_pins[0] {
            Pin {
                ty: PinType::Version,
                data,
                ..
            } => assert_eq!(data, "5.2*"),
            _ => panic!("expected version pin"),
        }
    }

    #[test]
    fn release_fragments_keep_full_value() {
        // Arrange: `a=*` must yield archive="*", not an empty string —
        // the value starts right after the two-char "k=" key.
        let text = "Package: *\nPin: release a=*,o=linuxmint,c=upstream\nPin-Priority: 700\n\n";
        // Act
        let p = Preferences::parse(text, "t").unwrap();
        // Assert
        let Matcher::Release(rm) = matcher_for(&p.file_pins[0]) else {
            panic!("expected release matcher");
        };
        assert_eq!(rm.archive.as_deref(), Some("*"));
        assert_eq!(rm.origin.as_deref(), Some("linuxmint"));
        assert_eq!(rm.component.as_deref(), Some("upstream"));
    }

    #[test]
    fn arch_qualified_and_src_specs() {
        // Arrange
        let text = "Package: libc6:amd64 src:foo\nPin: version 2.3*\nPin-Priority: 100\n\n";
        // Act
        let p = Preferences::parse(text, "t").unwrap();
        // Assert
        assert!(matches!(
            p.ver_pins[0].spec,
            PkgSpec::Name {
                ref name,
                ref arch
            } if name == "libc6" && arch.as_deref() == Some("amd64")
        ));
        assert!(matches!(p.ver_pins[1].spec, PkgSpec::Source { .. }));
    }

    #[test]
    fn empty_release_data_leaves_all_conditions_unset() {
        // Arrange + Act: `pkg/` selectors reach pkgVersionMatch("")
        // which early-returns — no condition may be set (unlike `*`,
        // which sets MatchAll, or a bare spec, which sets `simple`).
        let rm = parse_release("");
        // Assert
        assert!(!rm.all);
        assert!(
            rm.ver.is_none()
                && rm.origin.is_none()
                && rm.archive.is_none()
                && rm.codename.is_none()
                && rm.label.is_none()
                && rm.simple.is_none()
                && rm.component.is_none()
                && rm.arch.is_none()
        );
    }

    #[test]
    fn volatile_release_match_empty_conditions_match_vacuously() {
        // Arrange: a PackageFile without a ReleaseFile (volatile .deb,
        // dpkg status) falls through upstream FileMatch(PkgFile) —
        // an empty condition set matches, `*` matches, real conditions
        // still apply against Component `local-deb`.
        let empty = parse_release("");
        let star = parse_release("*");
        let local = parse_release("local-deb");
        let foreign = parse_release("now");
        // Act + Assert
        assert!(volatile_release_match(&empty));
        assert!(volatile_release_match(&star));
        assert!(volatile_release_match(&local));
        assert!(!volatile_release_match(&foreign));
    }
}
