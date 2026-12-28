//! Source-list layer — ports of `apt-pkg/sourcelist.cc`,
//! `apt-pkg/metaindex.{h,cc}` and `apt-pkg/deb/debmetaindex.cc`.
//!
//! `SourceList` parses `Dir::Etc::sourcelist`, `Dir::Etc::sourceparts`
//! and `APT::Sources::With` into `ReleaseIndex` objects
//! (`debReleaseIndex`). Each release index loads its `InRelease`/
//! `Release` file, expands `Acquire::IndexTargets` templates into
//! `IndexTarget`s, and yields `IndexFile`s for the cache generator.

use std::collections::BTreeMap;

use crate::config::{self, Config};
use crate::err;
use crate::gen::Gen;
use crate::genfile::{self, IndexFile, IndexKind, IndexTarget, OptKey};
use crate::genutil::{self, Uri};
use crate::tagfile::{TagFile, TagSection};
use crate::util;

// ---------------------------------------------------------------------------
// TriState / Flag (metaindex.h)
// ---------------------------------------------------------------------------

/// `metaIndex::TriState`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TriState {
    Yes,
    DontCare,
    No,
    Unset,
}

/// `metaIndex::Flag::DEB822`.
pub const FLAG_DEB822: u8 = 0x01;

// ---------------------------------------------------------------------------
// HashString / HashStringList (contrib/hashes.cc)
// ---------------------------------------------------------------------------

/// `HashString::SupportedHashes` order (strongest first).
const SUPPORTED_HASHES: [&str; 4] = ["SHA512", "SHA256", "SHA1", "MD5Sum"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashString {
    pub typ: String,
    pub hash: String,
}

impl HashString {
    /// `HashString(string_view)` — "type:hash"; a bare 32-char string
    /// is a legacy MD5Sum.
    pub fn parse(s: &str) -> Self {
        if !s.contains(':') {
            if s.len() == 32 {
                return HashString {
                    typ: "MD5Sum".into(),
                    hash: s.to_string(),
                };
            }
            return HashString {
                typ: String::new(),
                hash: String::new(),
            };
        }
        let pos = s.find(':').unwrap();
        HashString {
            typ: s[..pos].to_string(),
            hash: s[pos + 1..].to_string(),
        }
    }

    /// `HashString::usable` — weak hashes need `APT::Hashes::<T>::Untrusted`.
    pub fn usable(&self, cfg: &Config) -> bool {
        self.typ != "Checksum-FileSize"
            && self.typ != "MD5Sum"
            && self.typ != "SHA1"
            && !cfg.find_b(&format!("APT::Hashes::{}::Untrusted", self.typ), false)
    }
}

/// `HashStringList`.
#[derive(Clone, Debug, Default)]
pub struct HashStringList {
    pub list: Vec<HashString>,
}

impl HashStringList {
    /// `find(type)` — empty type picks the strongest supported hash
    /// present, honoring `Acquire::ForceHash`.
    pub fn find(&self, cfg: &Config, typ: &str) -> Option<&HashString> {
        if typ.is_empty() {
            let forced = cfg.find("Acquire::ForceHash", "");
            if !forced.is_empty() {
                return self.find(cfg, &forced);
            }
            for t in SUPPORTED_HASHES {
                if let Some(hs) = self.list.iter().find(|hs| hs.typ.eq_ignore_ascii_case(t)) {
                    return Some(hs);
                }
            }
            return None;
        }
        self.list.iter().find(|hs| hs.typ.eq_ignore_ascii_case(typ))
    }

    /// `FileSize()`.
    pub fn file_size(&self, cfg: &Config) -> u64 {
        self.find(cfg, "Checksum-FileSize")
            .and_then(|h| h.hash.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    /// `FileSize(Size)` setter.
    pub fn set_file_size(&mut self, cfg: &Config, size: u64) -> bool {
        self.push_back(
            cfg,
            HashString {
                typ: "Checksum-FileSize".into(),
                hash: size.to_string(),
            },
        )
    }

    /// `supported(type)`.
    pub fn supported(typ: &str) -> bool {
        SUPPORTED_HASHES.iter().any(|t| t.eq_ignore_ascii_case(typ))
            || typ.eq_ignore_ascii_case("Checksum-FileSize")
    }

    /// `push_back` — rejects empty/unsupported types, dedups per type.
    pub fn push_back(&mut self, cfg: &Config, hs: HashString) -> bool {
        if hs.typ.is_empty() || hs.hash.is_empty() || !Self::supported(&hs.typ) {
            return false;
        }
        if let Some(existing) = self.find(cfg, &hs.typ) {
            return existing == &hs;
        }
        self.list.push(hs);
        true
    }
}

// ---------------------------------------------------------------------------
// metaIndex::checkSum
// ---------------------------------------------------------------------------

/// `metaIndex::checkSum`.
#[derive(Clone, Debug)]
pub struct CheckSum {
    pub meta_key_filename: String,
    pub hashes: HashStringList,
    pub size: u64,
}

// ---------------------------------------------------------------------------
// debSectionEntry / ReleaseIndex (debmetaindex.cc)
// ---------------------------------------------------------------------------

/// `debReleaseIndexPrivate::debSectionEntry`.
#[derive(Clone, Debug)]
pub struct SectionEntry {
    pub sources_entry: String,
    pub name: String,
    pub targets: Vec<String>,
    pub architectures: Vec<String>,
    pub languages: Vec<String>,
    pub use_pdiffs: bool,
    pub use_by_hash: String,
    pub include: Option<Vec<String>>,
    pub exclude: Option<Vec<String>>,
}

/// `debReleaseIndex` — one sources.list stanza group (URI+Dist).
#[derive(Clone, Debug)]
pub struct ReleaseIndex {
    pub uri: String,
    pub dist: String,
    // metaIndex base
    pub trusted: TriState,
    pub signed_by: String,
    pub suite: String,
    pub codename: String,
    pub origin: String,
    pub label: String,
    pub version: String,
    pub release_notes: String,
    pub default_pin: i16,
    pub date: i64,
    pub valid_until: i64,
    pub supports_acquire_by_hash: bool,
    pub loaded_successfully: TriState,
    pub entries: BTreeMap<String, CheckSum>,
    flags: u8,
    // debReleaseIndexPrivate
    release_options: BTreeMap<String, String>,
    deb_entries: Vec<SectionEntry>,
    deb_src_entries: Vec<SectionEntry>,
    check_valid_until: TriState,
    valid_until_min: i64,
    valid_until_max: i64,
    check_date: TriState,
    date_max_future: i64,
    not_before: i64,
    snapshot: String,
    snapshots_server: String,
    architectures: Vec<String>,
    no_support_for_all: Vec<String>,
    supported_components: Vec<String>,
}

impl ReleaseIndex {
    /// `metaIndex` ctor — Type is always "deb" for our two sourcetypes.
    pub fn new(uri: &str, dist: &str, release_options: BTreeMap<String, String>) -> Self {
        ReleaseIndex {
            uri: uri.to_string(),
            dist: dist.to_string(),
            trusted: TriState::Unset,
            signed_by: String::new(),
            suite: String::new(),
            codename: String::new(),
            origin: String::new(),
            label: String::new(),
            version: String::new(),
            release_notes: String::new(),
            default_pin: 0,
            date: 0,
            valid_until: 0,
            supports_acquire_by_hash: false,
            loaded_successfully: TriState::Unset,
            entries: BTreeMap::new(),
            flags: 0,
            release_options,
            deb_entries: Vec::new(),
            deb_src_entries: Vec::new(),
            check_valid_until: TriState::Unset,
            valid_until_min: 0,
            valid_until_max: 0,
            check_date: TriState::Unset,
            date_max_future: 0,
            not_before: 0,
            snapshot: String::new(),
            snapshots_server: String::new(),
            architectures: Vec::new(),
            no_support_for_all: Vec::new(),
            supported_components: Vec::new(),
        }
    }

    /// `debReleaseIndex` ctor with explicit trusted flag.
    pub fn with_trusted(
        uri: &str,
        dist: &str,
        trusted: bool,
        release_options: BTreeMap<String, String>,
    ) -> Self {
        let mut r = Self::new(uri, dist, release_options);
        r.trusted = if trusted { TriState::Yes } else { TriState::No };
        r
    }

    pub fn get_type(&self) -> &'static str {
        "deb"
    }

    /// `debReleaseIndex::Describe` → `MetaIndexInfo("Release")`.
    pub fn describe(&self, cfg: &Config) -> String {
        self.meta_index_info(cfg, "Release")
    }

    /// `debReleaseIndex::MetaIndexInfo`.
    pub fn meta_index_info(&self, cfg: &Config, type_: &str) -> String {
        let mut info = format!("{} ", Uri::archive_only(&self.uri));
        info.push_str(&self.dist);
        info.push(' ');
        info.push_str(type_);
        let _ = cfg;
        info
    }

    /// `debReleaseIndex::constructMetaIndexURI`.
    pub fn construct_meta_index_uri(cfg: &Config, uri: &str, dist: &str, type_: &str) -> String {
        let mut u = uri.to_string();
        if dist == "/" {
            // nothing
        } else if dist.ends_with('/') {
            u.push_str(&genutil::uri_encode(cfg, dist));
        } else {
            u.push_str("dists/");
            u.push_str(&genutil::uri_encode(cfg, dist));
            u.push('/');
        }
        u.push_str(&genutil::uri_encode(cfg, type_));
        u
    }

    /// `debReleaseIndex::MetaIndexURI`.
    pub fn meta_index_uri(&self, cfg: &Config, type_: &str) -> String {
        Self::construct_meta_index_uri(cfg, &self.uri, &self.dist, type_)
    }

    /// `debReleaseIndex::MetaIndexFile`.
    pub fn meta_index_file(&self, cfg: &Config, type_: &str) -> String {
        format!(
            "{}{}",
            cfg.find_dir("Dir::State::lists", "/var/lib/apt/lists/"),
            genutil::uri_to_file_name(&self.meta_index_uri(cfg, type_))
        )
    }

    /// `metaIndex::HasFlag`.
    pub fn has_flag(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// `metaIndex::SetFlag`.
    pub fn set_flag(&mut self, flag: u8) {
        self.flags |= flag;
    }

    /// `metaIndex::CheckDist`.
    pub fn check_dist(&self, maybe_dist: &str) -> bool {
        if maybe_dist.is_empty() || self.codename == maybe_dist || self.suite == maybe_dist {
            return true;
        }
        let mut transformed = maybe_dist.to_string();
        if transformed == "../project/experimental" {
            transformed = "experimental".into();
        }
        if let Some(pos) = transformed.rfind('/') {
            transformed.truncate(pos);
        }
        if transformed == "." {
            transformed.clear();
        }
        transformed.is_empty() || self.codename == transformed || self.suite == transformed
    }

    /// `debReleaseIndex::IsTrusted`.
    pub fn is_trusted(&self, cfg: &Config) -> bool {
        if self.trusted == TriState::Yes {
            return true;
        }
        if self.trusted == TriState::No {
            return false;
        }
        if cfg.find_b("APT::Authentication::TrustCDROM", false) && self.uri.starts_with("cdrom:") {
            return true;
        }
        if genutil::file_exists(&self.meta_index_file(cfg, "Release.gpg")) {
            return true;
        }
        genutil::file_exists(&self.meta_index_file(cfg, "InRelease"))
    }

    /// `debReleaseIndex::IsArchitectureSupported`.
    pub fn is_architecture_supported(&self, arch: &str) -> bool {
        self.architectures.is_empty() || self.architectures.iter().any(|a| a == arch)
    }

    /// `debReleaseIndex::IsArchitectureAllSupportedFor`.
    pub fn is_architecture_all_supported_for(&self, target: &IndexTarget, cfg: &Config) -> bool {
        if target.options.contains_key("Force-Support-For-All") {
            return true;
        }
        if !self.is_architecture_supported("all") {
            return false;
        }
        if self.no_support_for_all.is_empty() {
            return true;
        }
        !self
            .no_support_for_all
            .iter()
            .any(|c| *c == target.option(OptKey::CreatedBy, cfg))
    }

    /// `debReleaseIndex::HasSupportForComponent`.
    pub fn has_support_for_component(&self, component: &str) -> bool {
        self.supported_components.is_empty()
            || self.supported_components.iter().any(|c| c == component)
    }

    // -- Set* option appliers (debmetaindex.cc) -------------------------

    /// `debReleaseIndex::SetTrusted`.
    pub fn set_trusted(&mut self, t: TriState) -> bool {
        if self.trusted == TriState::Unset {
            self.trusted = t;
        } else if self.trusted != t {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                "Trusted", self.uri, self.dist
            ));
            return false;
        }
        true
    }

    /// `debReleaseIndex::SetCheckValidUntil`.
    pub fn set_check_valid_until(&mut self, t: TriState) -> bool {
        if self.check_valid_until == TriState::Unset {
            self.check_valid_until = t;
        } else if self.check_valid_until != t {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                "Check-Valid-Until", self.uri, self.dist
            ));
            return false;
        }
        true
    }

    /// `debReleaseIndex::SetValidUntilMin`.
    pub fn set_valid_until_min(&mut self, v: i64) -> bool {
        if self.valid_until_min == 0 {
            self.valid_until_min = v;
        } else if self.valid_until_min != v {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                "Min-ValidTime", self.uri, self.dist
            ));
            return false;
        }
        true
    }

    /// `debReleaseIndex::SetValidUntilMax`.
    pub fn set_valid_until_max(&mut self, v: i64) -> bool {
        if self.valid_until_max == 0 {
            self.valid_until_max = v;
        } else if self.valid_until_max != v {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                "Max-ValidTime", self.uri, self.dist
            ));
            return false;
        }
        true
    }

    /// `debReleaseIndex::SetCheckDate`.
    pub fn set_check_date(&mut self, t: TriState) -> bool {
        if self.check_date == TriState::Unset {
            self.check_date = t;
        } else if self.check_date != t {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                "Check-Date", self.uri, self.dist
            ));
            return false;
        }
        true
    }

    /// `debReleaseIndex::SetDateMaxFuture`.
    pub fn set_date_max_future(&mut self, v: i64) -> bool {
        if self.date_max_future == 0 {
            self.date_max_future = v;
        } else if self.date_max_future != v {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                "Date-Max-Future", self.uri, self.dist
            ));
            return false;
        }
        true
    }

    /// `debReleaseIndex::SetSnapshot`.
    pub fn set_snapshot(&mut self, s: &str) -> bool {
        if self.snapshot.is_empty() {
            self.snapshot = s.to_string();
        } else if self.snapshot != s {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                "Snapshot", self.uri, self.dist
            ));
            return false;
        }
        true
    }

    /// `debReleaseIndex::SetSignedBy`.
    pub fn set_signed_by(&mut self, p: &str) -> bool {
        if self.signed_by.is_empty() && !p.is_empty() {
            self.signed_by = normalize_signed_by(p, true);
            if self.signed_by.is_empty() {
                err::error(format!(
                    "Invalid value set for option {} regarding source {} {} ({})",
                    "Signed-By", self.uri, self.dist, "not a fingerprint"
                ));
            }
        } else {
            let normal = normalize_signed_by(p, true);
            if normal.is_empty() {
                return true;
            }
            if normal != self.signed_by {
                err::error(format!(
                    "Conflicting values set for option {} regarding source {} {}: {} != {}",
                    "Signed-By", self.uri, self.dist, self.signed_by, normal
                ));
                return false;
            }
        }
        true
    }

    /// `debReleaseIndex::AddComponent`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_component(
        &mut self,
        sources_entry: &str,
        is_src: bool,
        name: &str,
        targets: Vec<String>,
        architectures: Vec<String>,
        mut languages: Vec<String>,
        use_pdiffs: bool,
        use_by_hash: &str,
        include: Option<Vec<String>>,
        exclude: Option<Vec<String>>,
    ) -> bool {
        if include.is_some() && exclude.is_some() {
            err::error(format!(
                "Both 'Include' and 'Exclude' specified in {}",
                sources_entry
            ));
            return false;
        }
        if languages.is_empty() {
            languages.push("none".into());
        }
        let entry = SectionEntry {
            sources_entry: sources_entry.to_string(),
            name: name.to_string(),
            targets,
            architectures,
            languages,
            use_pdiffs,
            use_by_hash: use_by_hash.to_string(),
            include,
            exclude,
        };
        if is_src {
            self.deb_src_entries.push(entry);
        } else {
            self.deb_entries.push(entry);
        }
        true
    }

    /// `metaIndex::Load(ErrorText)` — InRelease then Release.
    /// Returns `AuthPossible` (LoadedSuccessfully == TRI_YES).
    pub fn load_auto(&mut self, cfg: &Config) -> bool {
        let f = self.meta_index_file(cfg, "InRelease");
        if genutil::file_exists(&f) {
            return self.load(&f, cfg);
        }
        let f = self.meta_index_file(cfg, "Release");
        if genutil::file_exists(&f) {
            return self.load(&f, cfg);
        }
        false
    }

    /// `debReleaseIndex::Load(Filename, ErrorText)`.
    /// `error_text`, when Some, receives upstream's user-facing message
    /// for the "Unable to parse"/"No sections"/"Invalid"-entry cases.
    pub fn load(&mut self, filename: &str, cfg: &Config) -> bool {
        self.loaded_successfully = TriState::No;
        let data = match genfile::read_maybe_clearsigned(filename) {
            Ok(d) => d,
            Err(_) => return false,
        };
        let mut tf = TagFile::new(data);
        let Some(section) = tf.step() else {
            return false;
        };
        self.supports_acquire_by_hash = section.find_b("Acquire-By-Hash", false);
        self.origin = section.find_s("Origin");
        self.label = section.find_s("Label");
        self.version = section.find_s("Version");
        self.suite = section.find_s("Suite");
        self.codename = section.find_s("Codename");
        self.release_notes = section.find_s("Release-Notes");
        self.snapshots_server = section.find_s("Snapshots");
        let archs = section.find_s("Architectures");
        if !archs.is_empty() {
            self.architectures = config::vectorize(&archs, ' ');
        }
        let targets = section.find_s("No-Support-for-Architecture-all");
        if !targets.is_empty() {
            self.no_support_for_all = config::vectorize(&targets, ' ');
        }
        for comp in config::vectorize(&section.find_s("Components"), ' ') {
            if comp.is_empty() {
                continue;
            }
            if let Some(pos) = comp.rfind('/') {
                self.supported_components.push(comp[pos + 1..].to_string());
            }
            self.supported_components.push(comp);
        }
        let mut flags = 0u8;
        section.find_flag(
            "NotAutomatic",
            &mut flags,
            crate::cache::flag::NOT_AUTOMATIC,
        );
        let mut defaultpin: i16 = 500;
        if flags & crate::cache::flag::NOT_AUTOMATIC != 0 {
            section.find_flag(
                "ButAutomaticUpgrades",
                &mut flags,
                crate::cache::flag::BUT_AUTOMATIC_UPGRADES,
            );
            defaultpin = if flags & crate::cache::flag::BUT_AUTOMATIC_UPGRADES != 0 {
                100
            } else {
                1
            };
        }
        self.default_pin = defaultpin;

        // Hash sections: SHA512/SHA256/SHA1/MD5Sum in supported order.
        let mut found_hash = false;
        let mut found_strong = false;
        for hashinfo in [
            ("SHA512", "SHA512"),
            ("SHA256", "SHA256"),
            ("SHA1", "SHA1"),
            ("MD5Sum", "MD5sum"),
        ] {
            let Some(bytes) = section.find_slice(hashinfo.1) else {
                continue;
            };
            let mut pos = 0usize;
            while pos < bytes.len() {
                let Some((name, hash, size)) = parse_sum_data(bytes, &mut pos) else {
                    return false;
                };
                let hs = HashString {
                    typ: hashinfo.0.to_string(),
                    hash,
                };
                let entry = self.entries.entry(name.clone()).or_insert_with(|| {
                    let mut h = HashStringList::default();
                    h.set_file_size(cfg, size);
                    CheckSum {
                        meta_key_filename: name.clone(),
                        hashes: h,
                        size,
                    }
                });
                // upstream: Entry created → MetaKeyFilename=Name, Size=Size,
                // Hashes.FileSize(Size); then push_back always.
                if entry.meta_key_filename.is_empty() {
                    entry.meta_key_filename = name.clone();
                    entry.size = size;
                    entry.hashes.set_file_size(cfg, size);
                }
                entry.hashes.push_back(cfg, hs.clone());
                found_hash = true;
                if !found_strong && hs.usable(cfg) {
                    found_strong = true;
                }
            }
        }

        let auth_possible = if !found_hash {
            err::warning(format!("No Hash entry in Release file {filename}"));
            false
        } else if !found_strong {
            err::warning(format!(
                "No Hash entry in Release file {filename} which is considered strong enough for security purposes"
            ));
            false
        } else {
            true
        };

        // Date
        let str_date = section.find_s("Date");
        match rfc1123_str_to_time(&str_date) {
            Some(t) => self.date = t,
            None => {
                err::warning(format!("Invalid 'Date' entry in Release file {filename}"));
                self.date = 0;
            }
        }

        // CheckDate / ValidUntil window
        let mut check_date = cfg.find_b("Acquire::Check-Date", true);
        if self.check_date == TriState::No {
            check_date = false;
        } else if self.check_date == TriState::Yes {
            check_date = true;
        }

        if check_date {
            let label = self.label.clone();
            let mut max_future = self.date_max_future;
            if max_future == 0 {
                max_future = cfg.find_i("Acquire::Max-FutureTime", 10);
                if !label.is_empty() {
                    max_future =
                        cfg.find_i(&format!("Acquire::Max-FutureTime::{label}"), max_future);
                }
            }
            self.not_before = self.date - max_future;

            let mut check_valid_until = cfg.find_b("Acquire::Check-Valid-Until", true);
            if self.check_valid_until == TriState::No {
                check_valid_until = false;
            } else if self.check_valid_until == TriState::Yes {
                check_valid_until = true;
            }

            if check_valid_until {
                let str_valid = section.find_s("Valid-Until");
                if !str_valid.is_empty() {
                    match rfc1123_str_to_time(&str_valid) {
                        Some(t) => self.valid_until = t,
                        None => return false, // ErrorText: Invalid 'Valid-Until' entry
                    }
                }
                let label = self.label.clone();
                let mut max_age = self.valid_until_max;
                if max_age == 0 {
                    max_age = cfg.find_i("Acquire::Max-ValidTime", 0);
                    if !label.is_empty() {
                        max_age = cfg.find_i(&format!("Acquire::Max-ValidTime::{label}"), max_age);
                    }
                }
                let mut min_age = self.valid_until_min;
                if min_age == 0 {
                    min_age = cfg.find_i("Acquire::Min-ValidTime", 0);
                    if !label.is_empty() {
                        min_age = cfg.find_i(&format!("Acquire::Min-ValidTime::{label}"), min_age);
                    }
                }
                if min_age != 0 || self.valid_until != 0 || max_age != 0 {
                    if min_age != 0 && self.valid_until != 0 {
                        let min_date = self.date + min_age;
                        if self.valid_until < min_date {
                            self.valid_until = min_date;
                        }
                    }
                    if max_age != 0 && self.date != 0 {
                        let max_date = self.date + max_age;
                        if self.valid_until == 0 || self.valid_until > max_date {
                            self.valid_until = max_date;
                        }
                    }
                }
            }
        }

        // Signed-By — affects the NEXT Release file, stored raw-normalized.
        let sign = section.find_s("Signed-By");
        if !sign.is_empty() {
            self.signed_by = normalize_signed_by(&sign, false);
            if self.signed_by.is_empty() {
                return false; // ErrorText: Invalid 'Signed-By' entry
            }
        }

        if auth_possible {
            self.loaded_successfully = TriState::Yes;
        }
        auth_possible
    }

    /// `debReleaseIndex::UnloadedClone` — options only, no Load data.
    pub fn unloaded_clone(&self) -> ReleaseIndex {
        match self.trusted {
            TriState::No => ReleaseIndex::with_trusted(
                &self.uri,
                &self.dist,
                false,
                self.release_options.clone(),
            ),
            TriState::Yes => ReleaseIndex::with_trusted(
                &self.uri,
                &self.dist,
                true,
                self.release_options.clone(),
            ),
            _ => ReleaseIndex::new(&self.uri, &self.dist, self.release_options.clone()),
        }
    }

    /// `metaIndex::swapLoad` — adopt Load-produced fields from `old`.
    /// (Origin/Label/Version/DefaultPin are written back into `old`
    /// upstream; both objects die right after, so keeping self's own —
    /// identical — values is equivalent.)
    pub fn swap_load(&mut self, old: &mut ReleaseIndex) {
        std::mem::swap(&mut self.signed_by, &mut old.signed_by);
        std::mem::swap(&mut self.suite, &mut old.suite);
        std::mem::swap(&mut self.codename, &mut old.codename);
        std::mem::swap(&mut self.date, &mut old.date);
        std::mem::swap(&mut self.valid_until, &mut old.valid_until);
        std::mem::swap(
            &mut self.supports_acquire_by_hash,
            &mut old.supports_acquire_by_hash,
        );
        std::mem::swap(&mut self.entries, &mut old.entries);
        std::mem::swap(&mut self.loaded_successfully, &mut old.loaded_successfully);
    }

    /// `debReleaseIndex::GetIndexTargets`.
    pub fn get_index_targets(&self, cfg: &Config) -> Vec<IndexTarget> {
        let mut out = Vec::new();
        get_index_targets_for(
            "deb-src",
            &self.uri,
            &self.dist,
            &self.deb_src_entries,
            &mut out,
            &self.release_options,
            cfg,
        );
        get_index_targets_for(
            "deb",
            &self.uri,
            &self.dist,
            &self.deb_entries,
            &mut out,
            &self.release_options,
            cfg,
        );
        out
    }

    /// `debReleaseIndex::GetIndexFiles`.
    pub fn get_index_files(&self, cfg: &Config) -> Vec<IndexFile> {
        let mut out = Vec::new();
        let trusted = self.is_trusted(cfg);
        for t in self.get_index_targets(cfg) {
            let target_name = t.option(OptKey::CreatedBy, cfg);
            if target_name == "Packages" {
                out.push(IndexFile::Target {
                    kind: IndexKind::Packages,
                    target: t,
                    trusted,
                });
            } else if target_name == "Sources" {
                out.push(IndexFile::Target {
                    kind: IndexKind::Sources,
                    target: t,
                    trusted,
                });
            } else if target_name == "Translations" {
                out.push(IndexFile::Target {
                    kind: IndexKind::Translations,
                    target: t,
                    trusted: true,
                });
            }
        }
        out
    }

    /// `debReleaseIndex::Merge` — selects the Release file and stores
    /// its IMS data + APT_INRELEASE fields. Returns false on failure
    /// (errors already queued).
    pub fn merge(&self, gen: &mut Gen, _cfg: &Config) -> bool {
        let (release_file, release_exists) = release_file_name(self, _cfg);
        let host = Uri::parse(&self.uri).host;
        if gen.select_release_file(&release_file, &host).is_err() {
            err::error(format!("Problem with SelectReleaseFile {release_file}"));
            return false;
        }
        if !release_exists {
            return true;
        }
        // OpenMaybeClearSignedFile + first tagfile stanza
        let data = match genfile::read_maybe_clearsigned(&release_file) {
            Ok(d) => d,
            Err(_) => return false,
        };
        let mut tf = TagFile::new(data);
        let Some(section) = tf.step() else {
            return false;
        };
        // Store the IMS information — stat of the Release file itself.
        match genutil::file_stat(&release_file) {
            Some((size, mtime)) => gen.set_cur_rls_ims(size, mtime),
            None => {
                err::error(format!("Unable to stat file {release_file}"));
                return false;
            }
        }
        let r = gen.cur_rls_file_idx();
        macro_rules! inrelease {
            ($ty:ident, $tag:literal, $setter:ident) => {{
                let data = section.find_s($tag);
                if !data.is_empty() {
                    let storage = gen.store_string(crate::gen::StringType::$ty, data.as_bytes());
                    if storage == 0 {
                        return false;
                    }
                    gen.$setter(r, storage);
                }
            }};
        }
        inrelease!(Mixed, "Suite", rls_set_archive);
        inrelease!(VersionNumber, "Version", rls_set_version);
        inrelease!(Mixed, "Origin", rls_set_origin);
        inrelease!(Mixed, "Codename", rls_set_codename);
        inrelease!(Mixed, "Label", rls_set_label);
        let mut fl = gen.rls_flags(r);
        section.find_flag("NotAutomatic", &mut fl, crate::cache::flag::NOT_AUTOMATIC);
        section.find_flag(
            "ButAutomaticUpgrades",
            &mut fl,
            crate::cache::flag::BUT_AUTOMATIC_UPGRADES,
        );
        gen.rls_set_flags(r, fl);
        true
    }

    /// `debReleaseIndex::FindInCache`.
    /// Returns the RlsFile element index, 0 when not found/invalid.
    pub fn find_in_cache<R: RlsCache>(&self, cache: &R, cfg: &Config, modify_check: bool) -> u32 {
        let (release_file, release_exists) = release_file_name(self, cfg);
        for f in cache.rls_files() {
            if cache.rls_fname(f).is_empty() || release_file != cache.rls_fname(f) {
                continue;
            }
            if !modify_check || (!release_exists && cache.rls_size(f) == 0) {
                return f;
            }
            match genutil::file_stat(&release_file) {
                Some((size, mtime)) => {
                    if size != cache.rls_size(f) || mtime != cache.rls_mtime(f) {
                        if cfg.find_b("Debug::pkgCacheGen", false) {
                            err::debug(format!(
                                "ReleaseIndex::FindInCache - size ({size} <> {}) or mtime ({mtime} <> {}) doesn't match for {}",
                                cache.rls_size(f),
                                cache.rls_mtime(f),
                                cache.rls_fname(f)
                            ));
                        }
                        return 0;
                    }
                    return f;
                }
                None => {
                    if cfg.find_b("Debug::pkgCacheGen", false) {
                        err::debug(format!(
                            "ReleaseIndex::FindInCache - stat failed on {}",
                            cache.rls_fname(f)
                        ));
                    }
                    return 0;
                }
            }
        }
        0
    }
}

/// `RlsCache` — read side of a cache (Gen or decoded Cache) used by
/// `FindInCache`.
pub trait RlsCache {
    fn rls_files(&self) -> Vec<u32>;
    fn rls_fname(&self, r: u32) -> String;
    fn rls_size(&self, r: u32) -> u64;
    fn rls_mtime(&self, r: u32) -> i64;
}

impl RlsCache for Gen {
    fn rls_files(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let mut f = self.rls_list_head();
        while f != 0 {
            out.push(f);
            f = self.rls_next(f);
        }
        out
    }
    fn rls_fname(&self, r: u32) -> String {
        self.rls_fname(r)
    }
    fn rls_size(&self, r: u32) -> u64 {
        self.rls_size(r)
    }
    fn rls_mtime(&self, r: u32) -> i64 {
        self.rls_mtime(r)
    }
}

/// Decoded `pkgcache.bin` view — `CheckValidity` iterates the existing
/// cache through the same interface as the generator map.
impl RlsCache for crate::cache::Cache {
    fn rls_files(&self) -> Vec<u32> {
        crate::cache::Cache::rls_files(self)
    }
    fn rls_fname(&self, r: u32) -> String {
        self.rls_file_name(r).unwrap_or("").to_string()
    }
    fn rls_size(&self, r: u32) -> u64 {
        self.rls_size(r)
    }
    fn rls_mtime(&self, r: u32) -> i64 {
        self.rls_mtime(r)
    }
}

/// `ReleaseFileName` — (path, exists).
fn release_file_name(ri: &ReleaseIndex, cfg: &Config) -> (String, bool) {
    let f = ri.meta_index_file(cfg, "InRelease");
    if genutil::file_exists(&f) {
        return (f, true);
    }
    let f = ri.meta_index_file(cfg, "Release");
    if genutil::file_exists(&f) {
        return (f, true);
    }
    (f, false)
}

// ---------------------------------------------------------------------------
// GetIndexTargetsFor (debmetaindex.cc)
// ---------------------------------------------------------------------------

fn t_config_str(cfg: &Config, type_: &str, target: &str, key: &str, default: &str) -> String {
    cfg.find(
        &format!("Acquire::IndexTargets::{type_}::{target}::{key}"),
        default,
    )
}
fn t_config_bool(cfg: &Config, type_: &str, target: &str, key: &str, default: bool) -> bool {
    cfg.find_b(
        &format!("Acquire::IndexTargets::{type_}::{target}::{key}"),
        default,
    )
}

fn compressor_cost(cfg: &Config, name: &str) -> i64 {
    cfg.find_i(&format!("Acquire::Compressor::{name}::Cost"), 0) as i64
}

fn get_index_targets_for(
    type_: &str,
    uri: &str,
    dist: &str,
    entries: &[SectionEntry],
    index_targets: &mut Vec<IndexTarget>,
    release_options: &BTreeMap<String, String>,
    cfg: &Config,
) {
    let flat_archive = dist.ends_with('/');
    let base_uri = ReleaseIndex::construct_meta_index_uri(cfg, uri, dist, "");

    // DefCompressionTypes — joined compression types
    let def_compression_types = genfile::compression_types(cfg).join(" ");

    // DefKeepCompressedAs — compressor extensions by cost + uncompressed
    let mut comps = genfile::compressors(cfg);
    comps.sort_by_key(|c| compressor_cost(cfg, &c.name));
    let mut keep: Vec<String> = comps
        .iter()
        .filter(|c| compressor_cost(cfg, &c.name) != 0)
        .map(|c| c.extension.trim_start_matches('.').to_string())
        .collect();
    keep.push("uncompressed".to_string());
    let def_keep_compressed_as = keep.join(" ");

    let native_arch = cfg.find("APT::Architecture", "");
    let native_archs = vec![native_arch.clone(), "implicit:all".to_string()];
    let gzip_index = cfg.find_b("Acquire::GzipIndexes", false);

    for e in entries {
        for t in &e.targets {
            let meta_key_tpl = t_config_str(
                cfg,
                type_,
                t,
                if flat_archive {
                    "flatMetaKey"
                } else {
                    "MetaKey"
                },
                "",
            );
            let short_desc_tpl = t_config_str(cfg, type_, t, "ShortDescription", "");
            let long_desc_tpl = format!(
                "$(SITE) {}",
                t_config_str(
                    cfg,
                    type_,
                    t,
                    if flat_archive {
                        "flatDescription"
                    } else {
                        "Description"
                    },
                    "",
                )
            );
            let ident_tpl = t_config_str(cfg, type_, t, "Identifier", t);
            let is_optional = t_config_bool(cfg, type_, t, "Optional", true);
            let keep_compressed = t_config_bool(cfg, type_, t, "KeepCompressed", gzip_index);
            let default_enabled = t_config_bool(cfg, type_, t, "DefaultEnabled", true);
            let use_pdiffs = t_config_bool(cfg, type_, t, "PDiffs", e.use_pdiffs);
            let use_by_hash = t_config_str(cfg, type_, t, "By-Hash", &e.use_by_hash);
            let compression_types =
                t_config_str(cfg, type_, t, "CompressionTypes", &def_compression_types);
            let mut keep_compressed_as = t_config_str(cfg, type_, t, "KeepCompressedAs", "");
            let fallback_of = t_config_str(cfg, type_, t, "Fallback-Of", "");
            if meta_key_tpl.is_empty() {
                continue;
            }
            if keep_compressed_as.is_empty() {
                keep_compressed_as = def_keep_compressed_as.clone();
            } else {
                let def_keep: Vec<&str> = def_keep_compressed_as.split(' ').collect();
                let mut keep2: Vec<String> = Vec::new();
                for val in keep_compressed_as.split(' ') {
                    if val.is_empty() || !def_keep.contains(&val) {
                        continue;
                    }
                    keep2.push(val.to_string());
                }
                if !keep2.iter().any(|k| k == "uncompressed") {
                    keep2.push("uncompressed".into());
                }
                keep_compressed_as = keep2.join(" ");
            }

            for l in &e.languages {
                if l == "none" && meta_key_tpl.contains("$(LANGUAGE)") {
                    continue;
                }
                for a in &e.architectures {
                    for native_arch in &native_archs {
                        const BREAK_POINT: &str = "$(NATIVE_ARCHITECTURE)";
                        let mut options: BTreeMap<String, String> = release_options.clone();
                        if meta_key_tpl.contains("$(COMPONENT)") {
                            options.insert("COMPONENT".into(), e.name.clone());
                        }
                        if meta_key_tpl.contains("$(LANGUAGE)") {
                            options.insert("LANGUAGE".into(), l.clone());
                        }
                        if meta_key_tpl.contains("$(ARCHITECTURE)") {
                            options.insert(
                                "ARCHITECTURE".into(),
                                if a == "implicit:all" { "all" } else { a }.to_string(),
                            );
                        } else if meta_key_tpl.contains(BREAK_POINT) {
                            options.insert(
                                "ARCHITECTURE".into(),
                                if native_arch == "implicit:all" {
                                    "all"
                                } else {
                                    native_arch
                                }
                                .to_string(),
                            );
                        }
                        if meta_key_tpl.contains(BREAK_POINT) {
                            options.insert(
                                "NATIVE_ARCHITECTURE".into(),
                                if native_arch == "implicit:all" {
                                    "all"
                                } else {
                                    native_arch
                                }
                                .to_string(),
                            );
                        }

                        // substitute into the four templates
                        let mut meta_key = meta_key_tpl.clone();
                        let mut short_desc = short_desc_tpl.clone();
                        let mut long_desc = long_desc_tpl.clone();
                        let mut identifier = ident_tpl.clone();
                        for (k, v) in &options {
                            let varname = format!("$({k})");
                            meta_key = config::subst_var(&meta_key, &varname, v);
                            short_desc = config::subst_var(&short_desc, &varname, v);
                            long_desc = config::subst_var(&long_desc, &varname, v);
                            identifier = config::subst_var(&identifier, &varname, v);
                        }

                        // dedup pass 1: same MetaKey+baseURI+entry+created_by
                        let dup_same = index_targets.iter().any(|it| {
                            meta_key == it.meta_key
                                && base_uri == it.option(OptKey::BaseUri, cfg)
                                && e.sources_entry == it.option(OptKey::SourcesEntry, cfg)
                                && *t == it.option(OptKey::CreatedBy, cfg)
                        });
                        if dup_same {
                            if !meta_key_tpl.contains(BREAK_POINT) {
                                break;
                            }
                            continue;
                        }
                        // dedup pass 2: same MetaKey+baseURI+entry, other creator
                        let dup_other = index_targets.iter().find(|it| {
                            meta_key == it.meta_key
                                && base_uri == it.option(OptKey::BaseUri, cfg)
                                && e.sources_entry == it.option(OptKey::SourcesEntry, cfg)
                                && *t != it.option(OptKey::CreatedBy, cfg)
                        });
                        if let Some(dup) = dup_other {
                            err::warning(format!(
                                "Target {} wants to acquire the same file ({}) as {} from source {}",
                                t,
                                meta_key,
                                dup.option(OptKey::CreatedBy, cfg),
                                dup.option(OptKey::SourcesEntry, cfg)
                            ));
                            if !meta_key_tpl.contains(BREAK_POINT) {
                                break;
                            }
                            continue;
                        }
                        // dedup pass 3: same MetaKey+baseURI, other entry
                        let dup_entry2 = index_targets.iter().find(|it| {
                            meta_key == it.meta_key
                                && base_uri == it.option(OptKey::BaseUri, cfg)
                                && e.sources_entry != it.option(OptKey::SourcesEntry, cfg)
                        });
                        if let Some(dup) = dup_entry2 {
                            if !dup.meta_key.contains("legacy") {
                                err::warning(format!(
                                    "Target {} ({}) is configured multiple times in {} and {}",
                                    dup.option(OptKey::CreatedBy, cfg),
                                    meta_key,
                                    dup.option(OptKey::SourcesEntry, cfg),
                                    e.sources_entry
                                ));
                            }
                            if !meta_key_tpl.contains(BREAK_POINT) {
                                break;
                            }
                            continue;
                        }

                        // final options
                        options.insert("IDENTIFIER".into(), identifier);
                        options.insert("TARGET_OF".into(), type_.to_string());
                        options.insert("CREATED_BY".into(), t.clone());
                        options.insert("FALLBACK_OF".into(), fallback_of.clone());
                        options.insert(
                            "PDIFFS".into(),
                            if use_pdiffs { "yes" } else { "no" }.into(),
                        );
                        options.insert("BY_HASH".into(), use_by_hash.clone());
                        options.insert(
                            "DEFAULTENABLED".into(),
                            if default_enabled { "yes" } else { "no" }.into(),
                        );
                        options.insert("COMPRESSIONTYPES".into(), compression_types.clone());
                        options.insert("KEEPCOMPRESSEDAS".into(), keep_compressed_as.clone());
                        options.insert("SOURCESENTRY".into(), e.sources_entry.clone());
                        if let Some(inc) = &e.include {
                            options.insert("INCLUDE".into(), inc.join(" "));
                        }
                        if let Some(exc) = &e.exclude {
                            options.insert("EXCLUDE".into(), exc.join(" "));
                        }

                        let mut is_opt = is_optional;
                        if let Some(arch) = options.get("ARCHITECTURE") {
                            if arch == "all" {
                                if a != "all" && native_arch != "all" {
                                    is_opt = true;
                                } else {
                                    options.insert("Force-Support-For-All".into(), "yes".into());
                                }
                            }
                        }

                        index_targets.push(IndexTarget::new(
                            &meta_key,
                            &short_desc,
                            &long_desc,
                            &format!("{}{}", base_uri, meta_key),
                            is_opt,
                            keep_compressed,
                            options,
                        ));

                        if !meta_key_tpl.contains(BREAK_POINT) {
                            break;
                        }
                    }
                    if !meta_key_tpl.contains("$(ARCHITECTURE)") {
                        break;
                    }
                }
                if !meta_key_tpl.contains("$(LANGUAGE)") {
                    break;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// pkgSourceList (sourcelist.cc)
// ---------------------------------------------------------------------------

/// `pkgSourceList` — parsed release indexes + volatile files.
#[derive(Default)]
pub struct SourceList {
    /// `SrcList` — all metaIndex objects (all type "deb").
    pub items: Vec<ReleaseIndex>,
    /// `VolatileFiles`.
    pub volatile_files: Vec<IndexFile>,
}

impl SourceList {
    pub fn new() -> Self {
        Self::default()
    }

    /// `pkgSourceList::ReadMainList`.
    pub fn read_main_list(&mut self, cfg: &Config) -> bool {
        self.reset();
        let main = cfg.find_file("Dir::Etc::sourcelist", "/dev/null");
        let parts = cfg.find_dir("Dir::Etc::sourceparts", "/dev/null");
        err::push_to_stack();
        if genutil::real_file_exists(&main) {
            self.read_append(cfg, &main);
        } else if !genutil::directory_exists(&parts) && !parts.ends_with("/dev/null") {
            err::warning(format!("Unable to read {parts}"));
        }
        if genutil::directory_exists(&parts) {
            self.read_source_dir(cfg, &parts);
        } else if !main.is_empty()
            && !genutil::real_file_exists(&main)
            && !parts.ends_with("/dev/null")
        {
            err::warning(format!("Unable to read {main}"));
        }
        for file in cfg.find_vector("APT::Sources::With", "", true) {
            if !file.is_empty() {
                self.add_volatile_file(cfg, &file);
            }
        }
        let good = !err::pending_error();
        err::merge_with_stack();
        good
    }

    /// `Reset`.
    pub fn reset(&mut self) {
        self.items.clear();
    }

    /// `ReadAppend` — dispatch on flExtension(File)=="sources".
    pub fn read_append(&mut self, cfg: &Config, file: &str) -> bool {
        if genutil::fl_extension(file) == "sources" {
            self.parse_file_deb822(cfg, file)
        } else {
            self.parse_file_old_style(cfg, file)
        }
    }

    /// `ParseFileOldStyle`.
    fn parse_file_old_style(&mut self, cfg: &Config, file: &str) -> bool {
        let text = match std::fs::read_to_string(file) {
            Ok(t) => t,
            Err(e) => {
                err::error(format!("Problem opening {file}: {e}"));
                return false;
            }
        };
        for (idx, raw_line) in text.lines().enumerate() {
            let cur_line = idx + 1;
            let mut buffer = raw_line.to_string();
            // remove comments: '#' not inside [] options
            let mut curpos = 0usize;
            while let Some(p) = buffer[curpos..].find('#').map(|i| i + curpos) {
                let open = buffer[..p].chars().filter(|&c| c == '[').count();
                let closed = buffer[..p].chars().filter(|&c| c == ']').count();
                if open > closed {
                    curpos = p + 1;
                    continue;
                }
                buffer.truncate(p);
                break;
            }
            // trim " \t\r" both ends
            let trimmed = buffer.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
            buffer = trimmed.to_string();
            if buffer.is_empty() {
                continue;
            }
            // line type = up to first space/tab/vtab
            let lt_end = buffer.find([' ', '\t', '\u{b}']).unwrap_or(buffer.len());
            let line_type = buffer[..lt_end].to_string();
            if line_type.is_empty() || line_type.len() == buffer.len() {
                err::error(format!(
                    "Malformed line {} in source list {} (type)",
                    cur_line, file
                ));
                return false;
            }
            if line_type != "deb" && line_type != "deb-src" {
                err::error(format!(
                    "Type '{}' is not known on line {} in source list {}",
                    line_type, cur_line, file
                ));
                return false;
            }
            // ParseLine gets Buffer = line + LineType.length()
            if !self.parse_line(
                cfg,
                line_type == "deb-src",
                &buffer[lt_end..],
                cur_line,
                file,
            ) {
                return false;
            }
        }
        true
    }

    /// `Type::ParseLine` — old-style `deb [opts] URI suite [comp...]`.
    /// `buffer` starts right after the line-type token.
    fn parse_line(
        &mut self,
        cfg: &Config,
        is_src: bool,
        buffer: &str,
        cur_line: usize,
        file: &str,
    ) -> bool {
        let malformed = |what: &str| {
            err::error(format!(
                "Malformed entry {} in list file {} ({})",
                cur_line, file, what
            ));
        };
        let b = buffer.as_bytes();
        let mut pos = 0usize;
        // skip leading ' ' only (upstream isspace(*Buffer) — all isspace)
        while pos < b.len() && genutil::is_space_ascii_pub(b[pos]) {
            pos += 1;
        }
        let mut options: BTreeMap<String, String> = BTreeMap::new();
        options.insert("sourceslist-entry".into(), format!("{}:{}", file, cur_line));
        if pos < b.len() && b[pos] == b'[' {
            pos += 1;
            while pos < b.len() && genutil::is_space_ascii_pub(b[pos]) {
                pos += 1;
            }
            while pos >= b.len() || b[pos] != b']' {
                if pos >= b.len() {
                    malformed("[option] unparsable");
                    return false;
                }
                let mut p = 0usize;
                let Some(mut option) = genutil::parse_quote_word(&buffer[pos..], &mut p) else {
                    malformed("[option] unparsable");
                    return false;
                };
                pos += p;
                if option.len() < 3 {
                    malformed("[option] too short");
                    return false;
                }
                // accept options even if the last has no space before ']'
                if option.ends_with(']') {
                    // upstream scans Buffer back to ']' — Buffer points
                    // just past the word; walk pos back to the ']'.
                    while pos > 0 && b[pos - 1] != b']' {
                        pos -= 1;
                    }
                    // pos now AT ']'... upstream leaves Buffer pointing
                    // AT ']' then the while-condition exits and ++Buffer
                    // skips it. Our pos points past-word; emulate:
                    // find ']' position = pos-1 after rewind? Buffer was
                    // advanced past trailing whitespace by ParseQuoteWord;
                    // rewind until *Buffer==']' i.e. pos-1 is ']'.
                    pos -= 1; // now b[pos] == ']' (the loop above left pos after ']')
                    option.pop();
                }
                let Some(needle) = option.find('=') else {
                    malformed("[option] not assignment");
                    return false;
                };
                let key = option[..needle].to_string();
                let value = option[needle + 1..].to_string();
                if key.is_empty() {
                    malformed("[option] no key");
                    return false;
                }
                if value.is_empty() {
                    malformed("[option] no value");
                    return false;
                }
                options.insert(key, value);
            }
            pos += 1; // ignore the ]
            while pos < b.len() && genutil::is_space_ascii_pub(b[pos]) {
                pos += 1;
            }
        }

        let mut p = 0usize;
        let Some(mut uri) = genutil::parse_quote_word(&buffer[pos..], &mut p) else {
            malformed("URI");
            return false;
        };
        pos += p;
        let mut p = 0usize;
        let Some(dist) = genutil::parse_quote_word(&buffer[pos..], &mut p) else {
            malformed("Suite");
            return false;
        };
        pos += p;

        // FixupURI
        if !fixup_uri(cfg, &mut uri) {
            malformed("URI parse");
            return false;
        }

        // absolute dists specification ("suite/")
        if !dist.is_empty() && dist.ends_with('/') {
            let mut p = 0usize;
            if genutil::parse_quote_word(&buffer[pos..], &mut p).is_some() {
                malformed("absolute Suite Component");
                return false;
            }
            let dist2 = config::subst_var(&dist, "$(ARCH)", &cfg.find("APT::Architecture", ""));
            // Section stays "" — upstream passes the (empty) Section var
            return self.create_item(cfg, &uri, &dist2, "", is_src, options);
        }

        let mut p = 0usize;
        let Some(mut section) = genutil::parse_quote_word(&buffer[pos..], &mut p) else {
            malformed("Component");
            return false;
        };
        pos += p;
        loop {
            if !self.create_item(cfg, &uri, &dist, &section, is_src, options.clone()) {
                return false;
            }
            let mut p = 0usize;
            match genutil::parse_quote_word(&buffer[pos..], &mut p) {
                Some(s) => {
                    pos += p;
                    section = s;
                }
                None => return true,
            }
        }
    }

    /// `ParseFileDeb822`.
    fn parse_file_deb822(&mut self, cfg: &Config, file: &str) -> bool {
        let data = match std::fs::read(file) {
            Ok(d) => d,
            Err(e) => {
                err::error(format!("Problem opening {file}: {e}"));
                return false;
            }
        };
        let mut tf = TagFile::with_comments(data, true);
        let mut i = 0usize;
        while let Some(tags) = tf.step() {
            i += 1;
            if !tags.exists("Types") {
                err::error(format!(
                    "Malformed stanza {} in source list {} (type)",
                    i, file
                ));
                return false;
            }
            for ty in genutil::find_multi_value(&tags, "Types") {
                if ty != "deb" && ty != "deb-src" {
                    err::error(format!(
                        "Type '{}' is not known on stanza {} in source list {}",
                        ty, i, file
                    ));
                    return false;
                }
                if !self.parse_stanza(cfg, &tags, i, file, ty == "deb-src") {
                    return false;
                }
            }
        }
        true
    }

    /// `Type::ParseStanza` — deb822 `.sources` stanza.
    fn parse_stanza(
        &mut self,
        cfg: &Config,
        tags: &TagSection,
        i: usize,
        file: &str,
        is_src: bool,
    ) -> bool {
        let malformed = |what: &str| {
            err::error(format!(
                "Malformed entry {} in sources file {} ({})",
                i, file, what
            ));
        };
        let enabled = tags.find_s("Enabled");
        if !enabled.is_empty() && !config::string_to_bool(&enabled, true) {
            return true;
        }
        let mut options: BTreeMap<String, String> = BTreeMap::new();
        // field → option mapping; plusminus fields emit base/+/- keys
        for (field, opt, plusminus) in [
            ("Architectures", "arch", true),
            ("Languages", "lang", true),
            ("Targets", "target", true),
            ("Trusted", "trusted", false),
            ("Check-Valid-Until", "check-valid-until", false),
            ("Valid-Until-Min", "valid-until-min", false),
            ("Valid-Until-Max", "valid-until-max", false),
            ("Check-Date", "check-date", false),
            ("Date-Max-Future", "date-max-future", false),
            ("Snapshot", "snapshot", false),
            ("Signed-By", "signed-by", false),
            ("PDiffs", "pdiffs", false),
            ("By-Hash", "by-hash", false),
            ("Include", "include", false),
            ("Exclude", "exclude", false),
        ] {
            if plusminus {
                for (suffix, key) in [
                    ("", opt.to_string()),
                    ("-Add", format!("{opt}+")),
                    ("-Remove", format!("{opt}-")),
                ] {
                    let f = format!("{field}{suffix}");
                    if tags.exists(&f) {
                        let values = genutil::find_multi_value(tags, &f);
                        options.insert(key, values.join(","));
                    }
                }
            } else if tags.exists(field) {
                options.insert(opt.to_string(), tags.find_s(field));
            }
        }
        options.insert("sourceslist-entry".into(), format!("{}:{}", file, i));
        options.insert("sourceslist-entry-is-deb822".into(), "true".into());

        let list_uris = genutil::find_multi_value(tags, "URIs");
        let list_comp = genutil::find_multi_value(tags, "Components");
        let mut list_suite = genutil::find_multi_value(tags, "Suites");
        let native_arch = cfg.find("APT::Architecture", "");
        for s in list_suite.iter_mut() {
            *s = config::subst_var(s, "$(ARCH)", &native_arch);
        }

        if list_uris.is_empty() {
            malformed("URI");
            return false;
        }
        if list_suite.is_empty() {
            malformed("Suite");
            return false;
        }
        for mut uri in list_uris {
            if !fixup_uri(cfg, &mut uri) {
                malformed("URI parse");
                return false;
            }
            for s in &list_suite {
                if !s.is_empty() && s.ends_with('/') {
                    if !list_comp.is_empty() {
                        malformed("absolute Suite Component");
                        return false;
                    }
                    if !self.create_item(cfg, &uri, s, "", is_src, options.clone()) {
                        return false;
                    }
                } else {
                    if list_comp.is_empty() {
                        malformed("Component");
                        return false;
                    }
                    for c in &list_comp {
                        if !self.create_item(cfg, &uri, s, c, is_src, options.clone()) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    /// `ReadSourceDir`.
    fn read_source_dir(&mut self, cfg: &Config, dir: &str) -> bool {
        let mut good = true;
        for f in genutil::list_of_files_in_dir(cfg, dir, &["list", "sources"]) {
            good = self.read_append(cfg, &f) && good;
        }
        good
    }

    /// `GetLastModifiedTime` — max mtime of sourcelist + *.list parts
    /// (upstream scans only "list" here, not "sources"!).
    pub fn get_last_modified_time(&self, cfg: &Config) -> i64 {
        let main = cfg.find_file("Dir::Etc::sourcelist", "/dev/null");
        let parts = cfg.find_dir("Dir::Etc::sourceparts", "/dev/null");
        let mut mtimes = vec![genutil::modification_time(&main)];
        if genutil::directory_exists(&parts) {
            for f in genutil::list_of_files_in_dir(cfg, &parts, &["list"]) {
                mtimes.push(genutil::modification_time(&f));
            }
        }
        mtimes.into_iter().max().unwrap_or(0)
    }

    /// `GetVolatileFiles`.
    pub fn volatile_files(&self) -> &[IndexFile] {
        &self.volatile_files
    }

    /// `AddVolatileFile(File, VolatileCmdL)` — path-based dispatch.
    pub fn add_volatile_file(&mut self, cfg: &Config, file: &str) -> bool {
        // Note: FileExists matches directories and links, too!
        if file.is_empty() || !genutil::file_exists(file) {
            return false;
        }
        let ext = genutil::fl_extension(file);
        // udeb is not included as installing it is usually a mistake
        if ext == "deb" || ext == "ddeb" {
            self.volatile_files.push(IndexFile::Real {
                kind: IndexKind::DebPkgFile,
                file: genutil::fl_abs_path(file),
                trusted: true,
            });
        } else if ext == "dsc" {
            self.volatile_files.push(IndexFile::Real {
                kind: IndexKind::DscFile,
                file: genutil::fl_abs_path(file),
                trusted: true,
            });
        } else if genutil::file_exists(&genutil::fl_combine(file, "debian/control")) {
            self.volatile_files.push(IndexFile::Real {
                kind: IndexKind::DscFile,
                file: genutil::fl_abs_path(&genutil::fl_combine(file, "debian/control")),
                trusted: true,
            });
        } else if ext == "changes" {
            return self.add_volatile_changes(cfg, file);
        } else {
            let filename = genutil::fl_not_dir(file);
            let target = IndexTarget::new(
                file,
                &filename,
                file,
                &format!("file:{file}"),
                false,
                true,
                [
                    ("FILENAME".to_string(), file.to_string()),
                    (
                        "REPO_URI".to_string(),
                        format!(
                            "file:{}/",
                            genutil::fl_abs_path(&genutil::fl_not_file(file))
                        ),
                    ),
                    (
                        "COMPONENT".to_string(),
                        "volatile-packages-file".to_string(),
                    ),
                ]
                .into_iter()
                .collect(),
            );
            if file_name_matches(&filename, "Packages", cfg) {
                self.volatile_files.push(IndexFile::Target {
                    kind: IndexKind::Packages,
                    target,
                    trusted: true,
                });
            } else if file_name_matches(&filename, "Sources", cfg) {
                self.volatile_files.push(IndexFile::Target {
                    kind: IndexKind::Sources,
                    target,
                    trusted: true,
                });
            } else {
                return false;
            }
        }
        true
    }

    /// `.changes` handling — `debDscRecordParser::Files` + per-file
    /// `AddVolatileFile` + `Hashes.VerifyFile`.
    fn add_volatile_changes(&mut self, cfg: &Config, file: &str) -> bool {
        let files = match dsc_files(cfg, file) {
            Some(f) if !f.is_empty() => f,
            _ => return false,
        };
        let basedir = genutil::fl_not_file(file);
        for f in files {
            let name = genutil::fl_combine(&basedir, &f.path);
            if !self.add_volatile_file(cfg, &name) {
                return false;
            }
            if !f.hashes.verify_file(cfg, &name) {
                err::error(format!(
                    "The file {} does not match with the hashes in the {} file!",
                    name, file
                ));
                return false;
            }
        }
        true
    }

    /// `CreateItem` dispatch — debSLTypeDebian::CreateItemInternal.
    fn create_item(
        &mut self,
        cfg: &Config,
        uri: &str,
        dist: &str,
        section: &str,
        is_src: bool,
        options: BTreeMap<String, String>,
    ) -> bool {
        self.create_item_internal(cfg, uri, dist, section, is_src, options)
    }

    /// `debSLTypeDebian::CreateItemInternal`.
    fn create_item_internal(
        &mut self,
        cfg: &Config,
        uri: &str,
        dist: &str,
        section: &str,
        is_src: bool,
        mut options: BTreeMap<String, String>,
    ) -> bool {
        let snapshot_apt_conf = cfg.find("APT::Snapshot", "");
        let snapshot_def = if snapshot_apt_conf.is_empty() {
            String::new()
        } else {
            format!("{snapshot_apt_conf}?")
        };
        let snapshot = get_snapshot_option(&options, "snapshot", &snapshot_def, cfg);
        if !snapshot.is_empty() {
            let snapshot_options = options.clone();
            options.insert("SHADOWED".into(), "true".into());

            let archive_uri = Uri::parse(uri);
            // Trim trailing and leading / from the path
            let mut snap_path = archive_uri.path.clone();
            if snap_path.ends_with('/') {
                snap_path.pop();
            }
            if snap_path.starts_with('/') {
                snap_path.remove(0);
            }

            let prev_deb = if self.items.is_empty() {
                None
            } else {
                Some(self.items.len() - 1)
            };
            // GetDebReleaseIndexBy on the SHADOWED options
            let deb = self.get_deb_release_index_by(cfg, uri, dist, &options);
            let mut filename = String::new();
            let mut server = String::new();
            if let Some(d) = deb {
                let (f, exists) = release_file_name(&self.items[d], cfg);
                if exists {
                    filename = f;
                    let mut old = self.items[d].unloaded_clone();
                    if !old.load(&filename, cfg) {
                        err::error(format!(
                            "Cannot identify snapshot server for {} {} - run update without snapshot id first",
                            uri, dist
                        ));
                        return false;
                    }
                    server = snapshot_server(cfg, &old);
                }
            }
            if server.is_empty() {
                let mut host = archive_uri.host.clone();
                loop {
                    server = cfg.find(&format!("Acquire::Snapshots::URI::Host::{host}"), "");
                    if !server.is_empty() {
                        break;
                    }
                    host = next_level_domain(&host);
                    if host.is_empty() {
                        break;
                    }
                }
            }
            if server.is_empty() || server == "no" {
                if snapshot.ends_with('?') {
                    options.remove("SHADOWED");
                    // Erase the release index if we created it —
                    // upstream pops List.back() whenever Deb !=
                    // PreviousDeb (the element that was back before the
                    // GetDebReleaseIndexBy call).
                    if let Some(d) = deb {
                        if Some(d) != prev_deb {
                            self.items.pop();
                        }
                    }
                    // goto nosnapshot → CreateItemInternalOne with
                    // un-shadowed options.
                    return self.create_item_internal_one(cfg, uri, dist, section, is_src, options);
                }
                if server != "no" && filename.is_empty() {
                    err::error(format!(
                        "Cannot identify snapshot server for {} {} - run update without snapshot id first",
                        uri, dist
                    ));
                    return false;
                }
                err::error(format!("Snapshots not supported for {} {}", uri, dist));
                return false;
            }
            // found a server
            let mut snap = snapshot.clone();
            if snap.ends_with('?') {
                snap.pop();
            }
            if snap.is_empty() {
                return self.create_item_internal_one(cfg, uri, dist, section, is_src, options);
            }
            let mut snapshot_uri = config::subst_var(&server, "@SNAPSHOTID@", &snap);
            snapshot_uri = config::subst_var(&snapshot_uri, "@PATH@", &snap_path);
            if !self.create_item_internal_one(
                cfg,
                &snapshot_uri,
                dist,
                section,
                is_src,
                snapshot_options,
            ) {
                return false;
            }
        }
        // nosnapshot:
        self.create_item_internal_one(cfg, uri, dist, section, is_src, options)
    }

    /// `CreateItemInternalOne`.
    fn create_item_internal_one(
        &mut self,
        cfg: &Config,
        uri: &str,
        dist: &str,
        section: &str,
        is_src: bool,
        options: BTreeMap<String, String>,
    ) -> bool {
        let Some(deb_idx) = self.get_deb_release_index_by(cfg, uri, dist, &options) else {
            return false;
        };

        let use_pdiffs = get_bool_option(&options, "pdiffs", cfg.find_b("Acquire::PDiffs", true));

        let mut use_by_hash = cfg.find("APT::Acquire::By-Hash", "yes");
        use_by_hash = cfg.find("Acquire::By-Hash", &use_by_hash);
        {
            let host = Uri::parse(uri).host;
            if !host.is_empty() {
                use_by_hash = cfg.find(&format!("APT::Acquire::{host}::By-Hash"), &use_by_hash);
                use_by_hash = cfg.find(&format!("Acquire::{host}::By-Hash"), &use_by_hash);
            }
            if let Some(opt) = options.get("by-hash") {
                use_by_hash = opt.clone();
            }
        }

        let entry_key = options
            .get("sourceslist-entry")
            .cloned()
            .unwrap_or_default();
        let archs = parse_plus_minus_arch_options("arch", &options, cfg);
        let langs = parse_plus_minus_options("lang", &options, util::get_languages(cfg, true), cfg);
        let targets =
            parse_plus_minus_target_options(if is_src { "deb-src" } else { "deb" }, &options, cfg);
        let include = get_default_set_of("include", &options);
        let exclude = get_default_set_of("exclude", &options);
        {
            let r = &mut self.items[deb_idx];
            if !r.add_component(
                &entry_key,
                is_src,
                section,
                targets,
                archs,
                langs,
                use_pdiffs,
                &use_by_hash,
                include,
                exclude,
            ) {
                return false;
            }
        }
        {
            let r = &mut self.items[deb_idx];
            if !r.set_trusted(tri_state_option(&options, "trusted"))
                || !r.set_check_valid_until(tri_state_option(&options, "check-valid-until"))
                || !r.set_valid_until_max(get_time_option(&options, "valid-until-max"))
                || !r.set_valid_until_min(get_time_option(&options, "valid-until-min"))
                || !r.set_check_date(tri_state_option(&options, "check-date"))
                || !r.set_date_max_future(get_time_option(&options, "date-max-future"))
                || !r.set_snapshot(&get_snapshot_option(&options, "snapshot", "", cfg))
            {
                return false;
            }
            if get_bool_option(&options, "sourceslist-entry-is-deb822", false) {
                r.set_flag(FLAG_DEB822);
            }
        }
        {
            let r = &mut self.items[deb_idx];
            match options.get("signed-by") {
                Some(sb) => {
                    if !r.set_signed_by(sb) {
                        return false;
                    }
                }
                None => {
                    let mut already_set = false;
                    let (filename, exists) = release_file_name(r, cfg);
                    if exists {
                        let mut old = r.unloaded_clone();
                        err::push_to_stack();
                        let _ = old.load(&filename, cfg);
                        let good_load = !err::pending_error();
                        err::revert_to_stack();
                        if good_load && old.valid_until > 0 {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            if now - old.valid_until <= 0 {
                                r.signed_by = old.signed_by.clone();
                                already_set = true;
                            }
                        }
                    }
                    if !already_set && !r.set_signed_by("") {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// `GetDebReleaseIndexBy` — dedup by MetaIndexURI("Release") file
    /// name + ReleaseOptions equality. Returns (index, created).
    fn get_deb_release_index_by(
        &mut self,
        cfg: &Config,
        uri: &str,
        dist: &str,
        options: &BTreeMap<String, String>,
    ) -> Option<usize> {
        let mut release_options: BTreeMap<String, String> = BTreeMap::new();
        release_options.insert(
            "BASE_URI".into(),
            ReleaseIndex::construct_meta_index_uri(cfg, uri, dist, ""),
        );
        release_options.insert("REPO_URI".into(), uri.to_string());
        release_options.insert("SITE".into(), Uri::archive_only(uri));
        release_options.insert(
            "RELEASE".into(),
            if dist == "/" {
                String::new()
            } else {
                dist.to_string()
            },
        );
        if get_bool_option(
            options,
            "allow-insecure",
            cfg.find_b("Acquire::AllowInsecureRepositories", false),
        ) {
            release_options.insert("ALLOW_INSECURE".into(), "true".into());
        }
        if get_bool_option(
            options,
            "allow-weak",
            cfg.find_b("Acquire::AllowWeakRepositories", false),
        ) {
            release_options.insert("ALLOW_WEAK".into(), "true".into());
        }
        if get_bool_option(
            options,
            "allow-downgrade-to-insecure",
            cfg.find_b("Acquire::AllowDowngradeToInsecureRepositories", false),
        ) {
            release_options.insert("ALLOW_DOWNGRADE_TO_INSECURE".into(), "true".into());
        }
        if get_bool_option(options, "SHADOWED", false) {
            release_options.insert("SHADOWED".into(), "true".into());
        }
        if let Some(v) = options.get("inrelease-path") {
            release_options.insert("INRELEASE_PATH".into(), v.clone());
        }
        let file_name = genutil::uri_to_file_name(&ReleaseIndex::construct_meta_index_uri(
            cfg, uri, dist, "Release",
        ));
        for (i, it) in self.items.iter().enumerate() {
            // We only worry about debian entries here
            if it.get_type() != "deb" {
                continue;
            }
            if genutil::uri_to_file_name(&it.meta_index_uri(cfg, "Release")) == file_name {
                if !maps_are_equal(&release_options, it.release_options(), uri, dist) {
                    return None;
                }
                return Some(i);
            }
        }
        // No currently created Release file indexes this entry.
        self.items
            .push(ReleaseIndex::new(uri, dist, release_options));
        Some(self.items.len() - 1)
    }
}

impl ReleaseIndex {
    /// `GetReleaseOptions`.
    pub fn release_options(&self) -> &BTreeMap<String, String> {
        &self.release_options
    }
}

// ---------------------------------------------------------------------------
// debSLTypeDebian static helpers
// ---------------------------------------------------------------------------

fn get_default_set_of(name: &str, options: &BTreeMap<String, String>) -> Option<Vec<String>> {
    options.get(name).map(|v| config::vectorize(v, ','))
}

fn apply_plus_minus(
    name: &str,
    options: &BTreeMap<String, String>,
    mut values: Vec<String>,
) -> Vec<String> {
    if let Some(val) = options.get(&format!("{name}+")) {
        for v in config::vectorize(val, ',') {
            if !values.contains(&v) {
                values.push(v);
            }
        }
    }
    if let Some(val) = options.get(&format!("{name}-")) {
        let minus = config::vectorize(val, ',');
        values.retain(|v| !minus.contains(v));
    }
    values
}

fn parse_plus_minus_options(
    name: &str,
    options: &BTreeMap<String, String>,
    default_values: Vec<String>,
    cfg: &Config,
) -> Vec<String> {
    let _ = cfg;
    let base = get_default_set_of(name, options).unwrap_or(default_values);
    apply_plus_minus(name, options, base)
}

fn parse_plus_minus_arch_options(
    name: &str,
    options: &BTreeMap<String, String>,
    cfg: &Config,
) -> Vec<String> {
    let mut values: Vec<String>;
    if let Some(opt) = get_default_set_of(name, options) {
        values = opt;
    } else {
        values = util::get_architectures(cfg);
        let veryforeign = cfg.find_vector("APT::BarbarianArchitectures", "", true);
        values.extend(veryforeign);
        // architecture variants treated as architectures
        let archs = util::get_architectures(cfg);
        for v in util::get_architecture_variants(cfg, &archs) {
            values.push(v.name);
        }
    }
    // 'all' is special: explicit removal short-circuits the implicit:all
    // append; otherwise apply plus/minus then append the marker.
    if let Some(val) = options.get(&format!("{name}-")) {
        let minus = config::vectorize(val, ',');
        if minus.iter().any(|m| m == "all") {
            return apply_plus_minus(name, options, values);
        }
    }
    let mut values = apply_plus_minus(name, options, values);
    if !values.iter().any(|v| v == "all") {
        values.push("implicit:all".to_string());
    }
    values
}

fn parse_plus_minus_target_options(
    name: &str,
    options: &BTreeMap<String, String>,
    cfg: &Config,
) -> Vec<String> {
    let alltargets = cfg.find_vector(&format!("Acquire::IndexTargets::{name}"), "", true);
    let mut deftargets: Vec<String> = Vec::new();
    for t in &alltargets {
        let c = format!("Acquire::IndexTargets::{name}::{t}::DefaultEnabled");
        if cfg.find_b(&c, true) {
            deftargets.push(t.clone());
        }
    }
    let mut mytargets = parse_plus_minus_options("target", options, deftargets, cfg);
    for target in &alltargets {
        let Some(opt) = options.get(target) else {
            continue;
        };
        let id_match = |t: &str| {
            target
                == &cfg.find(
                    &format!("Acquire::IndexTargets::{name}::{t}::Identifier"),
                    t,
                )
        };
        if config::string_to_bool(opt, false) {
            for t in &alltargets {
                if id_match(t) {
                    mytargets.push(t.clone());
                }
            }
        } else {
            mytargets.retain(|t| !id_match(t));
        }
    }
    // if we can't order it in a 1000 steps we give up… probably a cycle
    for _ in 0..1000 {
        let mut changed = false;
        let mut i = 0usize;
        while i < mytargets.len() {
            let t = mytargets[i].clone();
            let fallback = cfg.find(
                &format!("Acquire::IndexTargets::{name}::{t}::Fallback-Of"),
                "",
            );
            if fallback.is_empty() {
                i += 1;
                continue;
            }
            let faller = mytargets.iter().position(|x| *x == fallback);
            match faller {
                Some(fp) if fp < i => {
                    i += 1;
                    continue;
                }
                None => {
                    i += 1;
                    continue;
                }
                _ => {}
            }
            // erase t, append at end
            mytargets.remove(i);
            mytargets.push(t);
            changed = true;
            break;
        }
        if !changed {
            break;
        }
    }
    // remove duplicates without changing the order (first appearance)
    let mut seen = std::collections::BTreeSet::new();
    mytargets.retain(|t| seen.insert(t.clone()));
    mytargets
}

/// `GetTriStateOption` — DONTCARE when absent.
fn tri_state_option(options: &BTreeMap<String, String>, name: &str) -> TriState {
    match options.get(name) {
        None => TriState::DontCare,
        Some(v) => {
            if config::string_to_bool(v, false) {
                TriState::Yes
            } else {
                TriState::No
            }
        }
    }
}

fn get_time_option(options: &BTreeMap<String, String>, name: &str) -> i64 {
    options
        .get(name)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

fn get_bool_option(options: &BTreeMap<String, String>, name: &str, def: bool) -> bool {
    options
        .get(name)
        .map(|v| config::string_to_bool(v, def))
        .unwrap_or(def)
}

/// `GetSnapshotOption`.
fn get_snapshot_option(
    options: &BTreeMap<String, String>,
    name: &str,
    def: &str,
    cfg: &Config,
) -> String {
    let Some(v) = options.get(name) else {
        return def.to_string();
    };
    if let Some(b) = config::string_to_bool_opt(v) {
        // StringToBool(opt,-1): true→APT::Snapshot, false→""
        return if b {
            cfg.find("APT::Snapshot", "")
        } else {
            String::new()
        };
    }
    v.clone()
}

/// `GetMapKeys` — sorted option keys minus SHADOWED.
fn get_map_keys(options: &BTreeMap<String, String>) -> Vec<String> {
    let mut ret: Vec<String> = options.keys().cloned().collect();
    ret.sort();
    ret.retain(|k| k != "SHADOWED");
    ret
}

/// `MapsAreEqual`.
fn maps_are_equal(
    options_a: &BTreeMap<String, String>,
    options_b: &BTreeMap<String, String>,
    uri: &str,
    dist: &str,
) -> bool {
    let keys_a = get_map_keys(options_a);
    let keys_b = get_map_keys(options_b);
    let mut i = 0usize;
    while i < keys_a.len() && i < keys_b.len() && keys_a[i] == keys_b[i] {
        i += 1;
    }
    if i < keys_a.len() {
        // mismatch inside A (or B exhausted)
        if keys_b.iter().any(|k| *k == keys_a[i]) && i < keys_b.len() {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                keys_b[i], "<set>", "<unset>"
            ));
        } else {
            err::error(format!(
                "Conflicting values set for option {} regarding source {} {}",
                keys_a[i], "<set>", "<unset>"
            ));
        }
        return false;
    }
    if i < keys_b.len() {
        // B has extra keys
        err::error(format!(
            "Conflicting values set for option {} regarding source {} {}",
            keys_b[i], "<set>", "<unset>"
        ));
        return false;
    }
    for key in &keys_a {
        if key == "BASE_URI" || key == "REPO_URI" || key == "SITE" || key == "RELEASE" {
            continue;
        }
        match (options_a.get(key), options_b.get(key)) {
            (Some(va), Some(vb)) if va == vb => {}
            _ => {
                err::error(format!(
                    "Conflicting values set for option {} regarding source {} {}",
                    key, uri, dist
                ));
                return false;
            }
        }
    }
    true
}

/// `fileNameMatches` — volatile Packages/Sources filename matcher.
fn file_name_matches(filename: &str, idxtype: &str, cfg: &Config) -> bool {
    for t in genfile::compression_types(cfg) {
        if t == "uncompressed" {
            if filename == idxtype || filename.ends_with(&format!("_{idxtype}")) {
                return true;
            }
        } else if filename == format!("{idxtype}.{t}")
            || filename.ends_with(&format!("_{idxtype}.{t}"))
        {
            return true;
        }
    }
    false
}

/// `Type::FixupURI`.
fn fixup_uri(cfg: &Config, uri: &mut String) -> bool {
    if uri.is_empty() || !uri.contains(':') {
        return false;
    }
    *uri = config::subst_var(uri, "$(ARCH)", &cfg.find("APT::Architecture", ""));
    if !uri.ends_with('/') {
        uri.push('/');
    }
    true
}

/// `transformFingergrpints` — 40 hex chars, or 41 with `!` at
/// position 40 (after uppercasing); anything else is invalid.
fn transform_fingerprint(finger: &str) -> String {
    let f = finger.to_ascii_uppercase();
    let b = f.as_bytes();
    if b.len() == 40 && b.iter().all(|c| c.is_ascii_hexdigit()) {
        return f;
    }
    if b.len() == 41 && b[40] == b'!' && b[..40].iter().all(|c| c.is_ascii_hexdigit()) {
        return f;
    }
    String::new()
}

/// `transformFingergrpintsWithFilenames` — absolute paths pass
/// through untouched (no case folding, no hex check).
fn transform_fingerprint_with_filename(finger: &str) -> String {
    if !finger.is_empty() && finger.starts_with('/') {
        return finger.to_string();
    }
    transform_fingerprint(finger)
}

/// `NormalizeSignedBy` (debmetaindex.cc).
fn normalize_signed_by(signed_by: &str, introducer: bool) -> String {
    // Embedded public PGP key: strip each line, "." decodes to an
    // empty line, and every line keeps its newline.
    if introducer && signed_by.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        let mut out = String::new();
        for line in signed_by.lines() {
            let l = line.trim();
            out.push_str(if l == "." { "" } else { l });
            out.push('\n');
        }
        return out;
    }
    // Whitespace becomes ',' then the string vectorizes on ','.
    let mapped: String = signed_by
        .chars()
        .map(|c| {
            if matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') {
                ','
            } else {
                c
            }
        })
        .collect();
    let mut fingers: Vec<String> = mapped
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if fingers.is_empty() {
        return String::new();
    }
    for f in fingers.iter_mut() {
        *f = if introducer {
            transform_fingerprint_with_filename(f)
        } else {
            transform_fingerprint(f)
        };
    }
    // Any failed transform invalidates the whole value.
    if fingers.iter().any(|f| f.is_empty()) {
        return String::new();
    }
    fingers.join(",")
}

/// `SnapshotServer` (debmetaindex.cc).
fn snapshot_server(cfg: &Config, rls: &ReleaseIndex) -> String {
    if rls.label.is_empty() && rls.origin.is_empty() {
        return String::new();
    }
    let server_config = "Acquire::Snapshots::URI";
    macro_rules! check {
        ($field:ident, $keyname:literal, $prefix:literal) => {
            if !rls.$field.is_empty() {
                let key = format!("{}::{}{}::{}", server_config, $prefix, $keyname, rls.$field);
                let server = cfg.find(&key, "");
                if !server.is_empty() {
                    return server;
                }
            }
        };
    }
    // this way e.g. Debian-Security can fallback to Debian
    check!(label, "Label", "Override::");
    check!(origin, "Origin", "Override::");
    let server = rls.snapshots_server.clone();
    if !server.is_empty() {
        return server;
    }
    check!(label, "Label", "");
    check!(origin, "Origin", "");
    String::new()
}

/// `NextLevelDomain` — "a.b.c" → ".b.c" → ".c" → "".
fn next_level_domain(host: &str) -> String {
    match host[1..].find('.').map(|i| i + 1) {
        Some(i) => host[i..].to_string(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// debDscRecordParser::Files (debsrcrecords.cc) — .changes/.dsc file lists
// ---------------------------------------------------------------------------

/// `pkgSrcRecords::File` subset used by AddVolatileFile.
pub struct SrcFileEntry {
    pub path: String,
    pub file_size: u64,
    pub hashes: HashStringList,
}

/// `APT::Configuration::getCompressorExtensions`.
fn compressor_extensions(cfg: &Config) -> Vec<String> {
    genfile::compressors(cfg)
        .into_iter()
        .map(|c| c.extension)
        .collect()
}

/// `debSrcRecordParser::Files` — parse the checksums sections of a
/// .changes/.dsc stanza. Returns None on parse error (error queued).
fn dsc_files(cfg: &Config, path: &str) -> Option<Vec<SrcFileEntry>> {
    let data = genfile::read_maybe_clearsigned(path).ok()?;
    let mut tf = TagFile::new(data);
    // upstream debDscRecordParser ctor Steps once — Sect = first stanza
    let sect = tf.step()?;
    let mut list: Vec<SrcFileEntry> = Vec::new();

    let base_field = sect.find_s("Directory");
    let mut base = base_field;
    if !base.is_empty() && !base.ends_with('/') {
        base.push('/');
    }

    let comp_exts = compressor_extensions(cfg);
    // (chksumskey, hashname) in SupportedHashesInfo order:
    // Files (md5 legacy), Checksums-Sha1, Checksums-Sha256, Checksums-Sha512
    for (chksum_key, hash_name, is_files_key) in [
        ("Files", "MD5Sum", true),
        ("Checksums-Sha1", "SHA1", false),
        ("Checksums-Sha256", "SHA256", false),
        ("Checksums-Sha512", "SHA512", false),
    ] {
        let Some(files_val) = sect.find(chksum_key) else {
            continue;
        };
        if files_val.is_empty() {
            continue;
        }
        for line in files_val.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let (hash, size, fpath) = if is_files_key {
                // legacy Files: md5 size section priority path (5 cols)
                if cols.len() < 5 {
                    err::error(format!(
                        "Error parsing file record in {} of source package",
                        hash_name
                    ));
                    return None;
                }
                (cols[0], cols[1], cols[4])
            } else {
                if cols.len() < 3 {
                    err::error(format!(
                        "Error parsing file record in {} of source package",
                        hash_name
                    ));
                    return None;
                }
                (cols[0], cols[1], cols[2])
            };
            if hash.is_empty() || fpath.is_empty() {
                err::error(format!(
                    "Error parsing file record in {} of source package",
                    hash_name
                ));
                return None;
            }
            let mut fpath = fpath.to_string();
            if !base.is_empty() {
                fpath = format!("{base}{fpath}");
            }
            let hs = HashString {
                typ: hash_name.to_string(),
                hash: hash.to_string(),
            };
            // dedup by path
            if let Some(existing) = list.iter_mut().find(|f| f.path == fpath) {
                if !existing.hashes.push_back_hash_only(hs) {
                    err::error(format!(
                        "Error parsing checksum in {} of source package",
                        hash_name
                    ));
                    return None;
                }
                continue;
            }
            let size_num: u64 = size.trim().parse().unwrap_or(0);
            let mut hashes = HashStringList::default();
            hashes.push_back_hash_only(hs);
            hashes.set_file_size_raw(size_num);
            // guess file type from trailing extensions
            let mut ftype = String::new();
            let mut pos = fpath.len();
            while let Some(tmp) = fpath[..pos].rfind('.') {
                if ftype == "tar" {
                    // source v3 'debian.tar.*' instead of 'diff.*'
                    if &fpath[tmp + 1..pos] == "debian" {
                        ftype = "diff".to_string();
                    }
                    break;
                }
                ftype = fpath[tmp + 1..pos].to_string();
                if comp_exts.contains(&format!(".{ftype}")) || ftype == "tar" {
                    pos = tmp;
                    continue;
                }
                break;
            }
            let _ = ftype; // type is informational for volatile adds
            list.push(SrcFileEntry {
                path: fpath,
                file_size: size_num,
                hashes,
            });
        }
    }
    Some(list)
}

impl HashStringList {
    /// `push_back` without config (type already known-supported).
    fn push_back_hash_only(&mut self, hs: HashString) -> bool {
        if self
            .list
            .iter()
            .any(|h| h.typ.eq_ignore_ascii_case(&hs.typ))
        {
            return self
                .list
                .iter()
                .any(|h| h.typ.eq_ignore_ascii_case(&hs.typ) && *h == hs);
        }
        self.list.push(hs);
        true
    }

    /// `FileSize(Size)` without config.
    fn set_file_size_raw(&mut self, size: u64) {
        let _ = self.push_back_hash_only(HashString {
            typ: "Checksum-FileSize".into(),
            hash: size.to_string(),
        });
    }

    /// `HashStringList::VerifyFile` — recompute hashes of `name` and
    /// compare against the list (file-size check first).
    pub fn verify_file(&self, cfg: &Config, name: &str) -> bool {
        if !self.usable(cfg) {
            return false;
        }
        // Checksum-FileSize check
        if let Some(hsf) = self.find(cfg, "Checksum-FileSize") {
            let file_size = genutil::file_stat(name).map(|s| s.0).unwrap_or(0);
            if hsf.hash.trim() != file_size.to_string() {
                return false;
            }
        }
        let computed = compute_hashes(name);
        // upstream compares HashStringList == — every entry in `self`
        // must match a computed hash of the same type+value.
        let mut any_usable = false;
        for hs in &self.list {
            if hs.typ == "Checksum-FileSize" {
                continue;
            }
            if !hs.usable(cfg) {
                continue;
            }
            any_usable = true;
            let ok = computed
                .iter()
                .any(|(t, h)| t.eq_ignore_ascii_case(&hs.typ) && h.eq_ignore_ascii_case(&hs.hash));
            if !ok {
                return false;
            }
        }
        any_usable
    }

    /// `HashStringList::usable` — any usable hash present.
    fn usable(&self, cfg: &Config) -> bool {
        self.list.iter().any(|h| h.usable(cfg))
    }
}

/// Compute MD5/SHA1/SHA256/SHA512 of a file (lowercase hex).
fn compute_hashes(path: &str) -> Vec<(String, String)> {
    use sha2::Digest;
    let Ok(data) = std::fs::read(path) else {
        return Vec::new();
    };
    let md5 = format!("{:x}", md5::Md5::digest(&data));
    let sha1 = format!("{:x}", sha1::Sha1::digest(&data));
    let sha256 = format!("{:x}", sha2::Sha256::digest(&data));
    let sha512 = format!("{:x}", sha2::Sha512::digest(&data));
    vec![
        ("MD5Sum".to_string(), md5),
        ("SHA1".to_string(), sha1),
        ("SHA256".to_string(), sha256),
        ("SHA512".to_string(), sha512),
    ]
}

// ---------------------------------------------------------------------------
// parseSumData / RFC1123StrToTime (debmetaindex.cc / strutl.cc)
// ---------------------------------------------------------------------------

/// `debReleaseIndex::parseSumData` — one "hash size filename" triple.
fn parse_sum_data(bytes: &[u8], pos: &mut usize) -> Option<(String, String, u64)> {
    let end = bytes.len();
    // skip blanks (tab/space/\n/\r)
    while *pos < end && matches!(bytes[*pos], b'\t' | b' ' | b'\n' | b'\r') {
        *pos += 1;
    }
    if *pos >= end {
        return None;
    }
    // hash: up to tab/space
    let start = *pos;
    while *pos < end && !matches!(bytes[*pos], b'\t' | b' ') {
        *pos += 1;
    }
    if *pos >= end {
        return None;
    }
    let hash = String::from_utf8_lossy(&bytes[start..*pos]).to_string();
    // skip blanks
    while *pos < end && matches!(bytes[*pos], b'\t' | b' ') {
        *pos += 1;
    }
    if *pos >= end {
        return None;
    }
    // size: up to tab/space
    let start = *pos;
    while *pos < end && !matches!(bytes[*pos], b'\t' | b' ') {
        *pos += 1;
    }
    if *pos >= end {
        return None;
    }
    let size: u64 = String::from_utf8_lossy(&bytes[start..*pos])
        .trim()
        .parse()
        .unwrap_or(0);
    // skip blanks
    while *pos < end && matches!(bytes[*pos], b'\t' | b' ') {
        *pos += 1;
    }
    if *pos >= end {
        return None;
    }
    // filename: up to tab/space/\n/\r
    let start = *pos;
    while *pos < end && !matches!(bytes[*pos], b'\t' | b' ' | b'\n' | b'\r') {
        *pos += 1;
    }
    let name = String::from_utf8_lossy(&bytes[start..*pos]).to_string();
    Some((name, hash, size))
}

/// `RFC1123StrToTime` — full-date parse (3 formats + numeric zone).
pub fn rfc1123_str_to_time(s: &str) -> Option<i64> {
    let mut parts = s.split_whitespace();
    let weekday = parts.next()?.to_lowercase();
    const C_WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
    if weekday.len() < 3 || !C_WEEKDAYS.contains(&&weekday[..3]) {
        return None;
    }
    let wb = weekday.as_bytes();
    let mut datespec = String::new();
    let timespec: String;
    let zone: String;
    let day: u32;
    let mut month = String::new();
    let year: i32;
    // Last whitespace-delimited token extracted — the `ss.eof()` check
    // requires the input to end exactly at this token.
    let last_tok: String;
    match weekday.len() {
        4 => {
            // "Sun, 06 Nov 1994 08:49:37 GMT" — RFC 822, updated by RFC 1123
            if wb[3] != b',' {
                return None;
            }
            day = parts.next()?.parse().ok()?;
            month = parts.next()?.to_string();
            year = parts.next()?.parse().ok()?;
            timespec = parts.next()?.to_string();
            zone = parts.next()?.to_string();
            last_tok = zone.clone();
        }
        3 => {
            // "Sun Nov  6 08:49:37 1994" — ANSI C's asctime() format
            month = parts.next()?.to_string();
            day = parts.next()?.parse().ok()?;
            timespec = parts.next()?.to_string();
            last_tok = parts.next()?.to_string();
            year = last_tok.parse().ok()?;
            zone = "UTC".into();
        }
        n if n > 4 => {
            // "Sunday, 06-Nov-94 08:49:37 GMT" — RFC 850
            if wb[wb.len() - 1] != b',' {
                return None;
            }
            let ds = parts.next()?;
            let date_parts: Vec<&str> = ds.split('-').collect();
            if date_parts.len() != 3 {
                return None;
            }
            // std::stoi semantics: whole token must parse
            day = parse_whole::<u32>(date_parts[0])?;
            year = 1900 + parse_whole::<i32>(date_parts[2])?;
            datespec = format!("{year:04}-{:02}-{:02}", month_conv(date_parts[1]) + 1, day);
            timespec = parts.next()?.to_string();
            zone = parts.next()?.to_string();
            last_tok = zone.clone();
        }
        _ => return None,
    }
    // `ss.fail() || ss.bad() || !ss.eof()` — extraction must consume the
    // entire string, so no token may follow the last one and the string
    // must end exactly at its last character.
    if parts.next().is_some() || !s.ends_with(&last_tok) {
        return None;
    }
    if !(zone == "GMT" || zone == "UTC" || zone == "Z") {
        // numeric timezones: must parse fully and be 0 (±0000)
        if parse_whole::<i64>(&zone)? != 0 {
            return None;
        }
    }
    if datespec.is_empty() {
        if month.is_empty() {
            return None;
        }
        datespec = format!("{year:04}-{:02}-{:02}", month_conv(&month) + 1, day);
    }
    let tm = parse_tm(&format!("{} {}", datespec, timespec))?;
    Some(timegm(&tm))
}

/// `std::stoi` with full-consumption check.
fn parse_whole<T: std::str::FromStr>(s: &str) -> Option<T> {
    s.parse::<T>().ok()
}

/// `MonthConv` — 0-based month index; unknown months default to January.
fn month_conv(m: &str) -> u32 {
    let b = m.as_bytes();
    let c = |i: usize| -> char {
        b.get(i)
            .map(|&x| x.to_ascii_lowercase() as char)
            .unwrap_or('\0')
    };
    match c(0) {
        'a' => {
            if c(1) == 'p' {
                3
            } else {
                7
            }
        }
        'd' => 11,
        'f' => 1,
        'j' => {
            if c(1) == 'a' {
                0
            } else if c(2) == 'n' {
                5
            } else {
                6
            }
        }
        'm' => {
            if c(2) == 'r' {
                2
            } else {
                4
            }
        }
        'n' => 10,
        'o' => 9,
        's' => 8,
        _ => 0,
    }
}

struct Tm {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
}

/// `strptime(s, "%Y-%m-%d %H:%M:%S")` — sequential digit-run fields;
/// parsing stops after `%S` and trailing characters are ignored.
fn parse_tm(s: &str) -> Option<Tm> {
    let b = s.as_bytes();
    let mut i = 0usize;
    let num = |i: &mut usize| -> Option<i64> {
        let start = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        if *i == start {
            return None;
        }
        s[start..*i].parse().ok()
    };
    let year = num(&mut i)?;
    if b.get(i) != Some(&b'-') {
        return None;
    }
    i += 1;
    let month = num(&mut i)?;
    if b.get(i) != Some(&b'-') {
        return None;
    }
    i += 1;
    let day = num(&mut i)?;
    if b.get(i) != Some(&b' ') {
        return None;
    }
    i += 1;
    let hour = num(&mut i)?;
    if b.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    let min = num(&mut i)?;
    if b.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    let sec = num(&mut i)?;
    Some(Tm {
        year,
        month: month as u32,
        day: day as u32,
        hour: hour as u32,
        min: min as u32,
        sec: sec as u32,
    })
}

/// `timegm` — days-from-civil algorithm (deterministic, no libc).
fn timegm(tm: &Tm) -> i64 {
    let y = if tm.month <= 2 { tm.year - 1 } else { tm.year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (tm.month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + tm.day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + tm.hour as i64 * 3600 + tm.min as i64 * 60 + tm.sec as i64
}
