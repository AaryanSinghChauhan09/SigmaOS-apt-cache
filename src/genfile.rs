//! Index-file layer — a port of `apt-pkg/indexfile.{h,cc}` and
//! `apt-pkg/deb/debindexfile.{h,cc}` plus the `FileFd` decompression
//! front-end of `contrib/fileutl.cc`.
//!
//! `IndexTarget` is the options bag produced by the release index;
//! `IndexFile` is the runtime object (`debPackagesIndex`,
//! `debSourcesIndex`, `debTranslationsIndex`, `debStatusIndex`,
//! `debDebPkgFileIndex`, `debDscFileIndex`, `debStringPackageIndex`)
//! that knows how to stat/open/merge one index.

use std::collections::BTreeMap;
use std::io::Read;

use crate::config::Config;
use crate::err;
use crate::gen::{Gen, ListParser};
use crate::genutil;
use crate::gendep::{DebListParser, Kind};
use crate::tagfile::TagFile;

// ---------------------------------------------------------------------------
// IndexTarget (indexfile.cc)
// ---------------------------------------------------------------------------

/// `IndexTarget::OptionKeys` — only the keys the generator path reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OptKey {
    Site,
    Release,
    Component,
    Language,
    Architecture,
    BaseUri,
    RepoUri,
    Identifier,
    TargetOf,
    CreatedBy,
    Filename,
    ExistingFilename,
    Pdiffs,
    CompressionTypes,
    DefaultEnabled,
    SourcesEntry,
    ByHash,
    KeepCompressedAs,
    FallbackOf,
    Shadowed,
    InreleasePath,
}

impl OptKey {
    fn name(self) -> &'static str {
        match self {
            OptKey::Site => "SITE",
            OptKey::Release => "RELEASE",
            OptKey::Component => "COMPONENT",
            OptKey::Language => "LANGUAGE",
            OptKey::Architecture => "ARCHITECTURE",
            OptKey::BaseUri => "BASE_URI",
            OptKey::RepoUri => "REPO_URI",
            OptKey::Identifier => "IDENTIFIER",
            OptKey::TargetOf => "TARGET_OF",
            OptKey::CreatedBy => "CREATED_BY",
            OptKey::Filename => "FILENAME",
            OptKey::ExistingFilename => "EXISTING_FILENAME",
            OptKey::Pdiffs => "PDIFFS",
            OptKey::CompressionTypes => "COMPRESSIONTYPES",
            OptKey::DefaultEnabled => "DEFAULTENABLED",
            OptKey::SourcesEntry => "SOURCESENTRY",
            OptKey::ByHash => "BY_HASH",
            OptKey::KeepCompressedAs => "KEEPCOMPRESSEDAS",
            OptKey::FallbackOf => "FALLBACK_OF",
            OptKey::Shadowed => "SHADOWED",
            OptKey::InreleasePath => "INRELEASE_PATH",
        }
    }
}

/// `IndexTarget` — one acquire target with its option map.
#[derive(Clone, Debug)]
pub struct IndexTarget {
    pub meta_key: String,
    pub short_desc: String,
    pub description: String,
    pub uri: String,
    pub is_optional: bool,
    pub keep_compressed: bool,
    /// `Options` — BTreeMap mirrors std::map ordering for MapsAreEqual.
    pub options: BTreeMap<String, String>,
}

impl IndexTarget {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        meta_key: &str,
        short_desc: &str,
        long_desc: &str,
        uri: &str,
        is_optional: bool,
        keep_compressed: bool,
        options: BTreeMap<String, String>,
    ) -> Self {
        IndexTarget {
            meta_key: meta_key.to_string(),
            short_desc: short_desc.to_string(),
            description: long_desc.to_string(),
            uri: uri.to_string(),
            is_optional,
            keep_compressed,
            options,
        }
    }

    /// `IndexTarget::Option` — FILENAME defaults to
    /// `Dir::State::lists` + URItoFileName(URI); EXISTING_FILENAME probes
    /// the compression types.
    pub fn option(&self, key: OptKey, cfg: &Config) -> String {
        if key == OptKey::Filename {
            if let Some(m) = self.options.get("FILENAME") {
                return m.clone();
            }
            return format!(
                "{}{}",
                cfg.find_dir("Dir::State::lists", "/var/lib/apt/lists/"),
                genutil::uri_to_file_name(&self.uri)
            );
        }
        if key == OptKey::ExistingFilename {
            let filename = self.option(OptKey::Filename, cfg);
            for t in crate::config::vectorize(
                &self.option(OptKey::CompressionTypes, cfg),
                ' ',
            ) {
                if t.is_empty() {
                    continue;
                }
                let file = if t == "uncompressed" {
                    filename.clone()
                } else {
                    format!("{filename}.{t}")
                };
                if genutil::file_exists(&file) {
                    return file;
                }
            }
            return String::new();
        }
        self.options.get(key.name()).cloned().unwrap_or_default()
    }

    /// `IndexTarget::OptionBool`.
    pub fn option_bool(&self, key: OptKey, cfg: &Config) -> bool {
        crate::config::string_to_bool(&self.option(key, cfg), false)
    }

    /// `IndexTarget::Format` — `$(VAR)` substitution over Options then
    /// the fixed keys.
    pub fn format(&self, mut format: String, cfg: &Config) -> String {
        for (k, v) in &self.options {
            format = crate::config::subst_var(&format, &format!("$({k})"), v);
        }
        format = crate::config::subst_var(&format, "$(METAKEY)", &self.meta_key);
        format = crate::config::subst_var(&format, "$(SHORTDESC)", &self.short_desc);
        format = crate::config::subst_var(&format, "$(DESCRIPTION)", &self.description);
        format = crate::config::subst_var(&format, "$(URI)", &self.uri);
        format = crate::config::subst_var(
            &format,
            "$(FILENAME)",
            &self.option(OptKey::Filename, cfg),
        );
        format
    }
}

// ---------------------------------------------------------------------------
// FileFd-equivalent: open + decompress an index file
// ---------------------------------------------------------------------------

/// One entry of `APT::Configuration::getCompressors()`.
#[derive(Clone, Debug)]
pub struct Compressor {
    pub name: String,
    pub extension: String,
}

/// `APT::Configuration::getCompressors` — order and extensions are fixed
/// upstream; availability of the binary only matters for the piped
/// fallback which we implement in-process instead.
pub fn compressors(cfg: &Config) -> Vec<Compressor> {
    // setDefaultConfigurationForCompressors() side effects first —
    // callers must run this before reading Dir::Bin::*/APT::Compressor.
    let mut c = cfg.clone();
    cnd_set_compressor_defaults(&mut c);
    let mut out = vec![
        Compressor {
            name: ".".into(),
            extension: String::new(),
        },
        Compressor {
            name: "zstd".into(),
            extension: ".zst".into(),
        },
        Compressor {
            name: "lz4".into(),
            extension: ".lz4".into(),
        },
        Compressor {
            name: "gzip".into(),
            extension: ".gz".into(),
        },
        Compressor {
            name: "xz".into(),
            extension: ".xz".into(),
        },
        Compressor {
            name: "bzip2".into(),
            extension: ".bz2".into(),
        },
        Compressor {
            name: "lzma".into(),
            extension: ".lzma".into(),
        },
    ];
    // Custom APT::Compressor::<name> entries append at the end.
    for name in c.find_vector("APT::Compressor", "", true) {
        if name.is_empty() || out.iter().any(|x| x.name == name) {
            continue;
        }
        out.push(Compressor {
            name,
            extension: format!(".{name}"),
        });
    }
    out
}

/// `setDefaultConfigurationForCompressors()` — the CndSet defaults and
/// the lzma/xz special-casing.
fn cnd_set_compressor_defaults(cfg: &mut Config) {
    cfg.cnd_set("Dir::Bin::gzip", "/bin/gzip");
    cfg.cnd_set("Dir::Bin::bzip2", "/bin/bzip2");
    cfg.cnd_set("Dir::Bin::xz", "/usr/bin/xz");
    cfg.cnd_set("Dir::Bin::lz4", "/usr/bin/lz4");
    cfg.cnd_set("Dir::Bin::zstd", "/usr/bin/zstd");
    if genutil::file_exists(&cfg.find("Dir::Bin::xz", "/usr/bin/xz")) {
        cfg.set("Dir::Bin::lzma", &cfg.find("Dir::Bin::xz", "/usr/bin/xz"));
        cfg.set("APT::Compressor::lzma::Binary", "xz");
        if !cfg.exists("APT::Compressor::lzma::CompressArg") {
            cfg.set("APT::Compressor::lzma::CompressArg::", "--format=lzma");
            cfg.set("APT::Compressor::lzma::CompressArg::", "-6");
        }
        if !cfg.exists("APT::Compressor::lzma::UncompressArg") {
            cfg.set("APT::Compressor::lzma::UncompressArg::", "--format=lzma");
            cfg.set(
                "APT::Compressor::lzma::UncompressArg::",
                "-d",
            );
        }
    } else {
        cfg.cnd_set("Dir::Bin::lzma", "/usr/bin/lzma");
        if !cfg.exists("APT::Compressor::lzma::CompressArg") {
            cfg.set("APT::Compressor::lzma::CompressArg::", "--suffix=");
            cfg.set("APT::Compressor::lzma::CompressArg::", "-6");
        }
        if !cfg.exists("APT::Compressor::lzma::UncompressArg") {
            cfg.set("APT::Compressor::lzma::UncompressArg::", "--suffix=");
            cfg.set("APT::Compressor::lzma::UncompressArg::", "-d");
        }
    }
    cfg.cnd_set("Acquire::CompressionTypes::xz", "xz");
    cfg.cnd_set("Acquire::CompressionTypes::bz2", "bzip2");
    cfg.cnd_set("Acquire::CompressionTypes::lzma", "lzma");
    cfg.cnd_set("Acquire::CompressionTypes::gz", "gzip");
    cfg.cnd_set("Acquire::CompressionTypes::lz4", "lz4");
    cfg.cnd_set("Acquire::CompressionTypes::zst", "zstd");
}

/// `APT::Configuration::getCompressionTypes` — the ordered list of
/// usable compression *types* ("gz", "xz", ... plus "uncompressed").
pub fn compression_types(cfg: &Config) -> Vec<String> {
    let mut c = cfg.clone();
    cnd_set_compressor_defaults(&mut c);
    let comps = compressors(&c);
    let mut types = Vec::new();
    // Acquire::CompressionTypes::Order — empty by default; every child
    // of the CompressionTypes tree contributes a type when a compressor
    // with that name exists.
    let order = c.find_vector("Acquire::CompressionTypes::Order", "", true);
    for o in &order {
        if o.is_empty() {
            continue;
        }
        let method = c.find(&format!("Acquire::CompressionTypes::{o}"), "");
        if comps.iter().any(|x| x.name == method) {
            types.push(o.clone());
        }
    }
    // Tree children not already covered (upstream iterates the config
    // tree; the defaults above make the order deterministic).
    for (ext_type, method) in [
        ("xz", "xz"),
        ("bz2", "bzip2"),
        ("lzma", "lzma"),
        ("gz", "gzip"),
        ("lz4", "lz4"),
        ("zst", "zstd"),
    ] {
        if types.iter().any(|t| t == ext_type) {
            continue;
        }
        let actual = c.find(&format!("Acquire::CompressionTypes::{ext_type}"), method);
        if comps.iter().any(|x| x.name == actual) && !types.contains(&ext_type.to_string()) {
            types.push(ext_type.to_string());
        }
    }
    // "uncompressed" is appended unless Dir::Bin::uncompressed is set
    // and missing.
    let uncompr = c.find("Dir::Bin::uncompressed", "");
    if uncompr.is_empty() || genutil::file_exists(&uncompr) {
        if !types.iter().any(|t| t == "uncompressed") {
            types.push("uncompressed".into());
        }
    }
    types
}

/// `FileFd::Open(..., CompressMode::Extension)` resolution + decompress.
/// Returns the decompressed bytes. The caller records the *on-disk*
/// file size/mtime separately (`FileFd::FileSize`).
pub fn decompress_file(path: &str, cfg: &Config) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| {
        format!("Problem opening {path}: {e}")
    })?;
    // Extension selection: last '.' of the *whole* path string, with
    // the ".new"/".bak" second-chance rule.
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
    let comps = compressors(cfg);
    let mut comp = comps.iter().find(|c| c.extension == ext);
    if comp.is_none() {
        comp = comps.iter().find(|c| c.name == ".");
    }
    let Some(comp) = comp else {
        return Err(format!("Can't find a match for specified compressor mode for file {path}"));
    };
    match comp.name.as_str() {
        "." => Ok(raw),
        "gzip" => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&raw[..])
                .read_to_end(&mut out)
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            Ok(out)
        }
        "xz" => {
            let mut out = Vec::new();
            xz2::read::XzDecoder::new(&raw[..])
                .read_to_end(&mut out)
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            Ok(out)
        }
        "bzip2" => {
            let mut out = Vec::new();
            bzip2::read::BzDecoder::new(&raw[..])
                .read_to_end(&mut out)
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            Ok(out)
        }
        "lz4" => {
            let mut out = Vec::new();
            lz4_flex::frame::FrameDecoder::new(&raw[..])
                .read_to_end(&mut out)
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            Ok(out)
        }
        "zstd" => {
            let mut out = Vec::new();
            zstd::stream::decode_all(&raw[..], usize::MAX)
                .map(|d| out = d)
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            Ok(out)
        }
        "lzma" => {
            let mut out = Vec::new();
            lzma_rs::lzma_decompress(&mut std::io::BufReader::new(&raw[..]), &mut out)
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            Ok(out)
        }
        // Custom APT::Compressor entries have no internal decoder —
        // upstream pipes through Dir::Bin::<name>; spawn it.
        name => {
            let binary = cfg.find(&format!("Dir::Bin::{name}"), name);
            let mut child = std::process::Command::new(&binary)
                .arg("-d")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            {
                use std::io::Write;
                let mut stdin = child.stdin.take().unwrap();
                stdin
                    .write_all(&raw)
                    .and_then(|_| stdin.flush())
                    .map_err(|e| format!("Problem opening {path}: {e}"))?;
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("Problem opening {path}: {e}"))?;
            if !out.status.success() {
                return Err(format!("Problem opening {path}: decompressor failed"));
            }
            Ok(out.stdout)
        }
    }
}

/// The subset of `FileFd` state the cache generator consumes.
pub struct OpenedIndex {
    /// Decompressed content (what `pkgTagFile` parses).
    pub data: Vec<u8>,
    /// `FileFd::FileSize` — fstat of the underlying file (compressed size).
    pub file_size: u64,
    /// `FileFd::ModificationTime` — underlying file mtime.
    pub mtime: i64,
}

/// `OpenListFile` for target/real files: `Pkg.Open(FileName,
/// ReadOnly, Extension)`; failures are `_error->Error` upstream.
pub fn open_list_file(path: &str, cfg: &Config) -> Result<OpenedIndex, String> {
    let data = decompress_file(path, cfg)?;
    let (file_size, mtime) = genutil::file_stat(path).unwrap_or((data.len() as u64, 0));
    Ok(OpenedIndex {
        data,
        file_size,
        mtime,
    })
}

// ---------------------------------------------------------------------------
// Index file objects (debindexfile.h)
// ---------------------------------------------------------------------------

/// Which upstream index class an `IndexFile` emulates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IndexKind {
    /// `debSourcesIndex` — Sources stanza targets (never produce records).
    Sources,
    /// `debPackagesIndex`.
    Packages,
    /// `debTranslationsIndex`.
    Translations,
    /// `debStatusIndex` — the dpkg status file.
    Status,
    /// `debDebPkgFileIndex` — volatile .deb file.
    DebPkgFile,
    /// `debDscFileIndex` — volatile .dsc / control dir (no packages).
    DscFile,
    /// `debStringPackageIndex` — volatile Packages-content string.
    StringPackage,
}

/// Runtime index-file object — target-file or real-file backing.
#[derive(Clone, Debug)]
pub enum IndexFile {
    /// `pkgDebianIndexTargetFile` — backed by an IndexTarget.
    Target {
        kind: IndexKind,
        target: IndexTarget,
        trusted: bool,
    },
    /// `pkgDebianIndexRealFile` — backed by a plain path.
    Real {
        kind: IndexKind,
        file: String,
        trusted: bool,
    },
}

impl IndexFile {
    pub fn kind(&self) -> IndexKind {
        match self {
            IndexFile::Target { kind, .. } | IndexFile::Real { kind, .. } => *kind,
        }
    }

    /// `GetType()->Label` for warning/error text.
    pub fn label(&self) -> &'static str {
        match self.kind() {
            IndexKind::Sources => "Debian Source Index",
            IndexKind::Packages => "Debian Package Index",
            IndexKind::Translations => "Debian Translation Index",
            IndexKind::Status => "Debian dpkg status file",
            IndexKind::DebPkgFile => "Debian deb file",
            IndexKind::DscFile => "Debian dsc file",
            IndexKind::StringPackage => "Debian Package Index",
        }
    }

    /// `IndexFileName()` — target files resolve FILENAME then
    /// compression-suffixed variants; real files are flAbsPath'd.
    pub fn index_file_name(&self, cfg: &Config) -> String {
        match self {
            IndexFile::Target { target, .. } => {
                let s = target.option(OptKey::Filename, cfg);
                if genutil::file_exists(&s) {
                    return s;
                }
                for t in crate::config::vectorize(
                    &target.option(OptKey::CompressionTypes, cfg),
                    ' ',
                ) {
                    let p = format!("{s}.{t}");
                    if genutil::file_exists(&p) {
                        return p;
                    }
                }
                s
            }
            IndexFile::Real { file, .. } => file.clone(),
        }
    }

    /// `GetComponent()`.
    pub fn component(&self, cfg: &Config) -> String {
        match self {
            IndexFile::Target { target, .. } => target.option(OptKey::Component, cfg),
            IndexFile::Real { kind, .. } => match kind {
                IndexKind::Status => "now".into(),
                IndexKind::DebPkgFile => "local-deb".into(),
                IndexKind::DscFile => "local-dsc".into(),
                IndexKind::StringPackage => "apt-tmp-index".into(),
                _ => String::new(),
            },
        }
    }

    /// `GetArchitecture()`.
    pub fn architecture(&self, cfg: &Config) -> String {
        match self {
            IndexFile::Target { target, .. } => target.option(OptKey::Architecture, cfg),
            IndexFile::Real { kind, .. } => match kind {
                IndexKind::DscFile => "source".into(),
                _ => String::new(),
            },
        }
    }

    /// `GetProgressDescription()` / `Describe()`.
    pub fn progress_description(&self, cfg: &Config) -> String {
        match self {
            IndexFile::Target { target, .. } => target.description.clone(),
            IndexFile::Real { file, .. } => file.clone(),
        }
    }

    /// `pkgIndexFile::Describe(Short)` — used in duplicate warnings.
    pub fn describe(&self, cfg: &Config, short: bool) -> String {
        match self {
            IndexFile::Target { target, .. } => {
                if short {
                    target.description.clone()
                } else {
                    format!("{} ({})", target.description, self.index_file_name(cfg))
                }
            }
            IndexFile::Real { file, .. } => file.clone(),
        }
    }

    /// `Exists()` — target files honor SHADOWED; real files stat.
    pub fn exists(&self, cfg: &Config) -> bool {
        match self {
            IndexFile::Target { target, .. } => {
                if target.option_bool(OptKey::Shadowed, cfg) {
                    return false;
                }
                genutil::file_exists(&self.index_file_name(cfg))
            }
            IndexFile::Real { file, .. } => genutil::file_exists(file),
        }
    }

    /// `HasPackages()`.
    pub fn has_packages(&self) -> bool {
        match self.kind() {
            IndexKind::Sources | IndexKind::DscFile => false,
            IndexKind::Translations => self.exists_cached(),
            _ => true,
        }
    }

    fn exists_cached(&self) -> bool {
        // Translations::HasPackages == Exists() — resolved by caller
        // with cfg; see has_packages_cfg.
        true
    }

    /// `Size()` — target files open via FileFd::Extension and take
    /// FileSize() (on-disk size); real files stat directly. Errors are
    /// suppressed upstream (PushToStack/RevertToStack).
    pub fn size(&self, cfg: &Config) -> u64 {
        match self {
            IndexFile::Target { .. } => {
                let name = self.index_file_name(cfg);
                match open_list_file(&name, cfg) {
                    Ok(o) => o.file_size,
                    Err(_) => 0,
                }
            }
            IndexFile::Real { file, .. } => genutil::file_stat(file).map(|s| s.0).unwrap_or(0),
        }
    }

    /// `GetIndexFlags()`.
    pub fn index_flags(&self) -> u8 {
        match self.kind() {
            IndexKind::Translations => cache_flag_not_source() | cache_flag_no_packages(),
            IndexKind::Status => cache_flag_not_source(),
            IndexKind::DebPkgFile => cache_flag_local_source(),
            IndexKind::DscFile => cache_flag_local_source(),
            IndexKind::StringPackage => cache_flag_not_source(),
            _ => 0,
        }
    }

    /// `pkgDebianIndexTargetFile::GetIndexTarget` equivalent.
    pub fn target(&self) -> Option<&IndexTarget> {
        match self {
            IndexFile::Target { target, .. } => Some(target),
            _ => None,
        }
    }

    /// `OpenListFile` + `CreateListParser` — produces the stanza
    /// parser for Merge. Mirrors the PushToStack/PendingError/
    /// MergeWithStack dance: construction-time errors leave a queued
    /// message but return None → Merge treats it as success.
    pub fn create_list_parser(
        &self,
        cfg: &Config,
    ) -> Result<Option<Box<dyn ListParser + '_>>, String> {
        let name = self.index_file_name(cfg);
        // debSourcesIndex::OpenListFile is a no-op success and
        // CreateListParser returns nullptr → "no parser".
        if self.kind() == IndexKind::Sources {
            return Ok(None);
        }
        // debTranslationsIndex::OpenListFile: missing file → success
        // with unopened Pkg → CreateListParser nullptr.
        if self.kind() == IndexKind::Translations && !genutil::file_exists(&name) {
            return Ok(None);
        }
        let opened = open_list_file(&name, cfg)?;
        let kind = match self.kind() {
            IndexKind::Status => Kind::Status,
            IndexKind::Translations => Kind::Translations,
            IndexKind::DebPkgFile => Kind::DebFile,
            _ => Kind::Deb,
        };
        let deb_file = match self {
            IndexFile::Real { file, .. } if self.kind() == IndexKind::DebPkgFile => file.clone(),
            _ => String::new(),
        };
        let parser: Box<dyn ListParser + '_> = match self.kind() {
            IndexKind::DebPkgFile => Box::new(DebListParser::with_deb_file(
                opened.data,
                cfg,
                kind,
                deb_file,
            )),
            _ => Box::new(DebListParser::new(opened.data, cfg, kind)),
        };
        Ok(Some(parser))
    }

    /// `pkgDebianIndexFile::Merge` — open, parse, SelectFile, store
    /// IMS, MergeList. `opened` must be the same file `create_list_parser`
    /// consumed; we reopen here to keep the upstream two-phase shape
    /// (OpenListFile happens before parser creation upstream too — the
    /// FileFd stays open for FileSize/mtime afterwards).
    pub fn merge(&self, gen: &mut Gen, cfg: &Config) -> Result<(), String> {
        let name = self.index_file_name(cfg);
        // OpenListFile
        let opened = match self.kind() {
            IndexKind::Sources => None,
            IndexKind::Translations if !genutil::file_exists(&name) => None,
            _ => Some(open_list_file(&name, cfg)?),
        };
        // CreateListParser (with the upstream error dance)
        let parser = self.create_list_parser(cfg)?;
        let Some(mut parser) = parser else {
            // Parser==nullptr && no error → return true early.
            if !crate::err::pending_error() {
                return Ok(());
            }
            return Err(String::new());
        };
        // Prog->SubProgress(0, desc) — progress handled by caller.
        let target = self.target().cloned();
        if !gen.select_file(
            &name,
            self.architecture(cfg).as_str(),
            self.component(cfg).as_str(),
            target.as_ref(),
            self.index_flags(),
            cfg,
        ) {
            return Err(format!("Problem with SelectFile {name}"));
        }
        // Store IMS: File->Size = Pkg.FileSize(), File->mtime.
        if let Some(o) = &opened {
            gen.set_cur_file_ims(o.file_size, o.mtime);
        }
        if !gen.merge_list(&mut *parser, cfg) {
            return Err(format!("Problem with MergeList {name}"));
        }
        Ok(())
    }

    /// `pkgDebianIndexFile::FindInCache` — filename match + stat IMS.
    /// Returns the PkgFile element index or 0.
    pub fn find_in_cache(&self, cache: &crate::cache::Cache, cfg: &Config) -> u32 {
        let name = self.index_file_name(cfg);
        for f in cache.pkg_files() {
            if cache.pf_file_name(f) != Some(name.as_str()) {
                continue;
            }
            let st = match std::fs::metadata(&name) {
                Ok(m) => m,
                Err(_) => {
                    if cfg.find_b("Debug::pkgCacheGen", false) {
                        crate::err::debug(format!(
                            "DebianIndexFile::FindInCache - stat failed on {}",
                            cache.pf_file_name(f).unwrap_or("")
                        ));
                    }
                    return 0;
                }
            };
            use std::os::unix::fs::MetadataExt;
            if st.size() as u64 != cache.pf_size(f) || st.mtime() != cache.pf_mtime(f) {
                if cfg.find_b("Debug::pkgCacheGen", false) {
                    crate::err::debug(format!(
                        "DebianIndexFile::FindInCache - size ({} <> {}) or mtime ({} <> {}) doesn't match for {}",
                        st.size(),
                        cache.pf_size(f),
                        st.mtime(),
                        cache.pf_mtime(f),
                        cache.pf_file_name(f).unwrap_or("")
                    ));
                }
                return 0;
            }
            return f;
        }
        0
    }

    /// `debDebPkgFileIndex::FindInCache` — filename match only.
    pub fn find_in_cache_deb(&self, cache: &crate::cache::Cache, cfg: &Config) -> u32 {
        if self.kind() != IndexKind::DebPkgFile {
            return self.find_in_cache(cache, cfg);
        }
        let name = self.index_file_name(cfg);
        for f in cache.pkg_files() {
            if cache.pf_file_name(f) == Some(name.as_str()) {
                return f;
            }
        }
        0
    }
}

// pkgCache::Flag values used by GetIndexFlags (cache.rs re-exports).
fn cache_flag_not_source() -> u8 {
    crate::cache::flag::NOTSOURCE
}
fn cache_flag_no_packages() -> u8 {
    crate::cache::flag::NOPACKAGES
}
fn cache_flag_local_source() -> u8 {
    crate::cache::flag::LOCALSOURCE
}

// ---------------------------------------------------------------------------
// Release-file tag parsing shared by Merge/Load
// ---------------------------------------------------------------------------

/// `OpenMaybeClearSignedFile` + tagfile — returns the first stanza's
/// fields we need. Errors are queued upstream via ScopedErrors.
pub fn read_release_stanza(path: &str, cfg: &Config) -> Option<TagSectionLite> {
    let data = match read_maybe_clearsigned(path) {
        Ok(d) => d,
        Err(_) => return None,
    };
    let mut tf = TagFile::new(data);
    tf.step().map(|s| TagSectionLite::from(&s))
}

/// The fields `debReleaseIndex::Merge`/`Load` extract.
#[derive(Default, Clone)]
pub struct TagSectionLite {
    pub fields: BTreeMap<String, String>,
    /// Raw slice view for hash lines is unnecessary — fields suffice.
    pub notautomatic: bool,
    pub butautomaticupgrades: bool,
}

impl TagSectionLite {
    fn from(s: &crate::tagfile::TagSection) -> Self {
        let mut fields = BTreeMap::new();
        // TagSection doesn't expose iteration publicly; collect the
        // fields we need explicitly.
        for key in [
            "Suite",
            "Version",
            "Origin",
            "Codename",
            "Label",
            "Architectures",
            "No-Support-for-Architecture-all",
            "Components",
            "Date",
            "Valid-Until",
            "Signed-By",
            "Acquire-By-Hash",
            "NotAutomatic",
            "ButAutomaticUpgrades",
            "Release-Notes",
            "Snapshots",
            "MD5Sum",
            "SHA1",
            "SHA256",
            "SHA512",
        ] {
            let v = s.find_s(key);
            if !v.is_empty() {
                fields.insert(key.to_string(), v);
            }
        }
        let mut flags = 0u8;
        s.find_flag("NotAutomatic", &mut flags, crate::cache::flag::NOTAUTOMATIC);
        let mut flags2 = 0u8;
        s.find_flag(
            "ButAutomaticUpgrades",
            &mut flags2,
            crate::cache::flag::BUTAUTOMATICUPGRADES,
        );
        TagSectionLite {
            fields,
            notautomatic: (flags & crate::cache::flag::NOTAUTOMATIC) != 0,
            butautomaticupgrades: (flags2 & crate::cache::flag::BUTAUTOMATICUPGRADES) != 0,
        }
    }

    pub fn find(&self, key: &str) -> &str {
        self.fields.get(key).map(|s| s.as_str()).unwrap_or("")
    }
}

/// `SplitClearSignedFile` + `OpenMaybeClearSignedFile`: if the file
/// starts with `-----BEGIN PGP SIGNED MESSAGE-----`, strip armor
/// headers and the signature block; `- ` dash-escapes are removed.
/// Otherwise return the raw bytes (possibly decompressed? No — Release
/// files are opened *without* decompression upstream: `Open` with
/// `FileFd::None`? Check: `OpenMaybeClearSignedFile` → `make_unique_FILE`
/// — plain fopen, NO decompression. InRelease/Release are never
/// compressed in practice).
pub fn read_maybe_clearsigned(path: &str) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    // Line-based scan matching SplitClearSignedFile.
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.split_inclusive('\n').peekable();
    let first = lines.next().unwrap_or("").trim_end_matches(['\n', '\r']);
    if first != "-----BEGIN PGP SIGNED MESSAGE-----" {
        // Not clearsigned — upstream scans the whole file for a BEGIN
        // line and errors if found later; we replicate loosely: return
        // raw content. (Error path only matters for malformed files.)
        return Ok(raw);
    }
    // Armor headers until empty line.
    for line in lines.by_ref() {
        let l = line.trim_end_matches(['\n', '\r']);
        if l.is_empty() {
            break;
        }
        if l.starts_with('-') {
            crate::err::error(format!(
                "Clearsigned file '{path}' contains unexpected line starting with a dash (armor)"
            ));
            return Err(format!("clearsigned {path}"));
        }
    }
    // Message body until signature.
    let mut out = Vec::new();
    let mut first_line = true;
    let mut in_sig = false;
    for line in lines.by_ref() {
        let l = line.trim_end_matches(['\n', '\r']);
        if !in_sig && l.starts_with('-') {
            if l == "-----BEGIN PGP SIGNATURE-----" {
                in_sig = true;
                break;
            } else if let Some(rest) = l.strip_prefix("- ") {
                if !first_line {
                    out.push(b'\n');
                }
                out.extend_from_slice(rest.as_bytes());
                out.push(b'\n');
                first_line = false;
                continue;
            } else {
                crate::err::error(format!(
                    "Clearsigned file '{path}' contains unexpected line starting with a dash (msg)"
                ));
                return Err(format!("clearsigned {path}"));
            }
        }
        if !first_line {
            out.push(b'\n');
        }
        out.extend_from_slice(l.as_bytes());
        out.push(b'\n');
        first_line = false;
    }
    Ok(out)
}

// Silence unused-import warning for TagFile re-export path.
#[allow(dead_code)]
fn _t(_: TagFile) {}
