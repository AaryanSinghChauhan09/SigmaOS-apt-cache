#![forbid(unsafe_code)]
//! SigmaOS-apt-cache — apt-cache-style package metadata query.
//!
//! Loads `Packages` indexes from the APT lists directory
//! (`/var/lib/apt/lists`, or `--lists DIR` / `$SIGMAOS_APT_LISTS`)
//! and answers `search`, `show`, and `stats` queries.

use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_apt_cache::config;
use sigmaos_apt_cache::err;
use sigmaos_apt_cache::{deb, genutil, util};
use sigmaos_apt_cache::{load_dir, PackageCache};

const DEFAULT_LISTS: &str = "/var/lib/apt/lists";
const DEFAULT_PKCACHE: &str = "/var/cache/apt/pkgcache.bin";

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("apt-cache: {msg}");
    ExitCode::FAILURE
}

/// Rust ignores `SIGPIPE` (unlike the reference implementation, which
/// dies on it). When a `print!`/`println!`/`eprint!` hits EPIPE the
/// std macros panic; map that panic to exit 141 — the same status a
/// caller observes from signal death. `#![forbid(unsafe_code)]`
/// prevents resetting the signal disposition, so this is the safe
/// equivalent.
fn install_sigpipe_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let broken_pipe = std::io::Error::last_os_error().kind() == std::io::ErrorKind::BrokenPipe;
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        if broken_pipe && msg.contains("failed printing to") {
            std::process::exit(141);
        }
        prev(info);
    }));
}

/// `Write` wrapper reproducing the reference implementation's
/// SIGPIPE death for the buffered-output paths: a broken pipe exits
/// 141 immediately instead of surfacing an `Err` that callers may
/// legitimately ignore.
struct SigpipeWriter<W: std::io::Write>(W);

impl<W: std::io::Write> SigpipeWriter<W> {
    fn new(inner: W) -> Self {
        Self(inner)
    }
    fn map_err(e: std::io::Error) -> std::io::Error {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(141);
        }
        e
    }
}

impl<W: std::io::Write> std::io::Write for SigpipeWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf).map_err(Self::map_err)
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.0.write_all(buf).map_err(Self::map_err)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush().map_err(Self::map_err)
    }
}

/// `ShowCommonHelp`/`ShowHelp` output for `apt-cache` — byte-identical
/// to the reference `apt-cache help` text.
const APT_CACHE_HELP: &str = concat!(
    "apt 3.2.2 (amd64)\n",
    "Usage: apt-cache [options] command\n",
    "       apt-cache [options] show pkg1 [pkg2 ...]\n",
    "\n",
    "apt-cache queries and displays available information about installed\n",
    "and installable packages. It works exclusively on the data acquired\n",
    "into the local cache via the 'update' command of e.g. apt-get. The\n",
    "displayed information may therefore be outdated if the last update was\n",
    "too long ago, but in exchange apt-cache works independently of the\n",
    "availability of the configured sources (e.g. offline).\n",
    "\n",
    "Most used commands:\n",
    "  showsrc - Show source records\n",
    "  search - Search the package list for a regex pattern\n",
    "  depends - Show raw dependency information for a package\n",
    "  rdepends - Show reverse dependency information for a package\n",
    "  show - Show a readable record for the package\n",
    "  pkgnames - List the names of all packages in the system\n",
    "  policy - Show policy settings\n",
    "\n",
    "See apt-cache(8) for more information about the available commands.\n",
    "Configuration options and syntax is detailed in apt.conf(5).\n",
    "Information about how to configure sources can be found in sources.list(5).\n",
    "Package and version choices can be expressed via apt_preferences(5).\n",
    "Security details are available in apt-secure(8).\n",
);

const USAGE: &str = "usage: apt-cache [--lists DIR] <command>\n\
         \n\
         commands:\n\
         \x20 search <query>   substring search over name+description\n\
         \x20 show <package>    show package record(s)\n\
         \x20 stats             cache statistics\n\
         \x20 pkgcache [FILE]   decode pkgcache.bin (default: /var/cache/apt/pkgcache.bin)\n\
         \x20                   options: --arch ARCH, --apt-version VER (verify XXH3 hash)\n\
         \x20 global: --lists DIR, --pkgcache FILE (query binary cache instead of lists),\n\
         \x20         --arch ARCH (native arch for pkgcache decode)\n\
         \x20 pkgcache-native: depends <pkg>, rdepends <pkg>, madison <pkg>, policy <pkg>,\n\
         \x20                   showpkg <pkg> [<pkg>...], unmet [pkg...], pkgnames [prefix],\n\
         \x20                   showauto, dump, dotty [pkg...], xvcg [pkg...], dumpavail\n\
         \x20                   policy options: --preferences FILE (repeatable),\n\
         \x20                   --no-preferences (ignore /etc/apt/preferences*)\n\
         \x20 gencaches          build the pkgcache.bin/srcpkgcache.bin caches";

/// Lists-mode loader (`--lists`/`--pkgcache`/`--arch` SigmaOS flags,
/// now config keys). `files` are the pure positional args.
fn load_cache(files: &[String]) -> Result<(PackageCache, Vec<String>), ExitCode> {
    let cfg = config::system_config();
    let lists_dir = {
        let v = cfg.find("SigmaOS::Lists", "");
        if !v.is_empty() {
            PathBuf::from(v)
        } else {
            std::env::var("SIGMAOS_APT_LISTS")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(DEFAULT_LISTS))
        }
    };
    let pkgcache = {
        let v = cfg.find("SigmaOS::Pkgcache", "");
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    };
    let arch = {
        let v = cfg.find("SigmaOS::Arch", "");
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    };
    let cache = if let Some(path) = pkgcache {
        let mut cfg = config::system_config();
        if let Some(a) = arch {
            cfg.set("APT::Architecture", &a);
        }
        match sigmaos_apt_cache::cache::decode(&path, &cfg) {
            Ok(c) => sigmaos_apt_cache::from_pkgcache(&c),
            Err(e) => return Err(fail(format!("cannot decode {path}: {e:?}"))),
        }
    } else {
        match load_dir(&lists_dir) {
            Ok(c) => c,
            Err(e) => return Err(fail(format!("cannot load {}: {e}", lists_dir.display()))),
        }
    };
    Ok((cache, files.to_vec()))
}

fn print_record(rec: &sigmaos_apt_cache::PackageRecord) {
    println!("Package: {}", rec.name);
    println!("Version: {}", rec.version);
    println!("Description: {}", rec.description);
    if let Some(src) = &rec.source {
        println!("Source: {src}");
    }
    if !rec.depends.is_empty() {
        println!("Depends: {}", rec.depends.join(", "));
    }
    if let Some(f) = &rec.filename {
        println!("Filename: {f}");
    }
    if let Some(s) = rec.size {
        println!("Size: {s}");
    }
    if let Some(s) = &rec.sha256 {
        println!("SHA256: {s}");
    }
    println!();
}

/// `apt-cache pkgcache` — decode pkgcache.bin header + integrity hash.
/// `files` is `CmdL.FileList + 1` (at most one positional FILE).
fn cmd_pkgcache(files: &[String]) -> ExitCode {
    let mut path = PathBuf::from(DEFAULT_PKCACHE);
    let mut have_path = false;
    for s in files {
        if have_path {
            eprintln!("apt-cache: unexpected argument: {s}");
            return usage_code();
        }
        path = PathBuf::from(s);
        have_path = true;
    }
    let cfg_cli = config::system_config();
    let arch = {
        let v = cfg_cli.find("SigmaOS::Arch", "");
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    };
    let apt_version = {
        let v = cfg_cli.find("SigmaOS::AptVersion", "");
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    };
    let mut cfg = config::system_config();
    if let Some(a) = arch {
        cfg.set("APT::Architecture", &a);
    }
    let cache = match sigmaos_apt_cache::cache::decode(&path.to_string_lossy(), &cfg) {
        Ok(c) => c,
        Err(e) => return fail(format!("{}: {e:?}", path.display())),
    };
    println!("pkgcache: {}", path.display());
    println!("  version system: {}", cache.ver_sys_label);
    println!(
        "  architecture: {} ({})",
        cache.arch_string, cache.archs_string
    );
    println!("  groups: {}", cache.group_count);
    println!("  packages: {}", cache.package_count);
    println!("  versions: {}", cache.version_count);
    println!("  source versions: {}", cache.source_version_count);
    println!("  descriptions: {}", cache.description_count);
    println!(
        "  depends: {} (+ {} data)",
        cache.depends_count, cache.depends_data_count
    );
    println!("  release files: {}", cache.release_file_count);
    println!("  package files: {}", cache.package_file_count);
    println!("  version files: {}", cache.ver_file_count);
    println!("  description files: {}", cache.desc_file_count);
    println!("  provides: {}", cache.provides_count);
    match apt_version {
        Some(v) => {
            if cache.verify_hash(&v) {
                println!("  integrity: OK (apt {v})");
            } else {
                println!("  integrity: FAILED (apt {v})");
                return ExitCode::FAILURE;
            }
        }
        None => println!("  integrity: not checked (pass --apt-version)"),
    }
    ExitCode::SUCCESS
}

/// `apt-cache gencaches` — `pkgCacheFile::BuildCaches(&Progress, true)`.
fn cmd_gencaches() -> ExitCode {
    let mut cfg = config::system_config();
    // apt-cache.cc main: APT::Cache::Generate → pkgCacheFile::Generate.
    if cfg.exists("APT::Cache::Generate") {
        let v = cfg.find_b("APT::Cache::Generate", true);
        cfg.set("pkgCacheFile::Generate", if v { "1" } else { "0" });
    }
    // InitOutput: stdout not a tty → quiet=1 unless FindI resolves
    // to something other than the -1 sentinel (unset/unparsable/-1
    // all get overridden upstream).
    if !std::io::stdout().is_terminal() && cfg.find_i("quiet", -1) == -1 {
        cfg.set("quiet", "1");
    }
    sigmaos_apt_cache::progress::install(&cfg);
    let returned = sigmaos_apt_cache::gencache::build_caches(&mut cfg);
    sigmaos_apt_cache::progress::clear();
    // DispatchCommandLine — dump queued messages, then derive exit code.
    let errors = sigmaos_apt_cache::err::pending_error();
    if cfg.find_b("APT::Audit", false) {
        sigmaos_apt_cache::err::dump_errors(sigmaos_apt_cache::err::MsgType::Audit);
    } else if cfg.find_i("quiet", 0) > 0 {
        sigmaos_apt_cache::err::dump_errors(sigmaos_apt_cache::err::MsgType::Warning);
    } else {
        sigmaos_apt_cache::err::dump_errors(sigmaos_apt_cache::err::MsgType::Notice);
    }
    if !returned || errors {
        ExitCode::from(100)
    } else {
        ExitCode::SUCCESS
    }
}

fn usage_code() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

/// Parsed pkgcache-command options.
struct PkgOpts {
    pkgcache: String,
    arch: Option<String>,
    pos: Vec<String>,
    prefs: PrefOpts,
    sources_dir: Option<PathBuf>,
}

/// Shared option state for pkgcache-backed commands. `args` is
/// `CmdL.FileList + 1` (pure positional args); the SigmaOS extension
/// flags were consumed by `parse_command_line` into the config.
fn parse_pkgcache_opts(args: &[String]) -> Result<PkgOpts, ExitCode> {
    let cfg = config::system_config();
    let path = {
        let v = cfg.find("SigmaOS::Pkgcache", "");
        if v.is_empty() {
            DEFAULT_PKCACHE.to_string()
        } else {
            v
        }
    };
    let arch = {
        let v = cfg.find("SigmaOS::Arch", "");
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    };
    let prefs = PrefOpts {
        disabled: cfg.find_b("SigmaOS::NoPreferences", false),
        files: cfg
            .subtree_values("SigmaOS::Preferences")
            .into_iter()
            .map(PathBuf::from)
            .collect(),
    };
    let sources_dir = {
        let v = cfg.find("SigmaOS::Sources", "");
        if v.is_empty() {
            None
        } else {
            Some(PathBuf::from(v))
        }
    };
    Ok(PkgOpts {
        pkgcache: path,
        arch,
        pos: args.to_vec(),
        prefs,
        sources_dir,
    })
}

/// Where `policy` gets its apt_preferences pins.
#[derive(Default)]
struct PrefOpts {
    /// Explicit `--preferences` files, in order.
    files: Vec<PathBuf>,
    /// `--no-preferences` — ignore all pin files.
    disabled: bool,
}

/// Load preferences: explicit files in order, else the system
/// `Dir::Etc::Preferences` + `Dir::Etc::PreferencesParts` files
/// (`BuildPolicy`'s `ReadPinFile`/`ReadPinDir`). Pin-file problems
/// queue `E:`/`W:` messages upstream-style and never fail the load.
fn load_preferences(opts: &PrefOpts) -> sigmaos_apt_cache::preferences::Preferences {
    use sigmaos_apt_cache::preferences::Preferences;
    if opts.disabled {
        return Preferences::default();
    }
    if !opts.files.is_empty() {
        let mut prefs = Preferences::default();
        for f in &opts.files {
            prefs.merge(Preferences::load_file(f));
        }
        return prefs;
    }
    Preferences::load_system()
}

fn decode_pkgcache(
    path: &str,
    arch: Option<String>,
) -> Result<sigmaos_apt_cache::cache::Cache, ExitCode> {
    let mut cfg = config::system_config();
    // debSystem::Initialize — Dir::State::status default (needed by
    // getArchitectures → ExecDpkg's --admindir resolution).
    if !cfg.exists("Dir::State::status") {
        let loc = sigmaos_apt_cache::gencache::dpkg_status_location(&cfg);
        cfg.set("Dir::State::status", &loc);
    }
    if let Some(a) = arch {
        cfg.set("APT::Architecture", &a);
    }
    sigmaos_apt_cache::cache::decode(path, &cfg)
        .map_err(|e| fail(format!("cannot decode {path}: {e:?}")))
}

/// The `pkgPolicy` constructor's `APT::Default-Release` handling:
/// returns the configured value when it names an available release
/// (or is empty), `Err(())` after queueing the upstream error when it
/// names none. Callers that only need the validation (not the pin)
/// use this directly.
fn check_default_release(cache: &sigmaos_apt_cache::cache::Cache) -> Result<String, ()> {
    use sigmaos_apt_cache::preferences::expression_matches;
    let defrel = config::system_config().find("APT::Default-Release", "");
    if defrel.is_empty() {
        return Ok(String::new());
    }
    let mut found = defrel.len() > 2 && defrel.as_bytes()[1] == b'=';
    for pf in cache.pkg_files() {
        let rls = cache.pf_release(pf);
        // PkgFileIterator::Archive() falls back to Component() when the
        // file has no ReleaseFile; Codename/Version return NULL.
        let archive = if rls != 0 {
            cache.rls_archive(rls)
        } else {
            cache.pf_component(pf)
        };
        let codename = if rls != 0 {
            cache.rls_codename(rls)
        } else {
            None
        };
        let version = if rls != 0 {
            cache.rls_version(rls)
        } else {
            None
        };
        if expression_matches(&defrel, archive)
            || expression_matches(&defrel, codename)
            || expression_matches(&defrel, version)
        {
            found = true;
            break;
        }
    }
    // "now" is the internal archive name of the status file.
    if !found && expression_matches(&defrel, Some("now")) {
        found = true;
    }
    if !found {
        err::error(format!(
            "The value '{defrel}' is invalid for APT::Default-Release as such a release is not available in the sources"
        ));
        return Err(());
    }
    Ok(defrel)
}

/// Outcome of `pkgCacheFile::BuildPolicy` — the built policy plus the
/// two success flags upstream callers branch on.
struct PolicyBuild {
    /// The `pkgPolicy` contents (pin priorities + default-release pin).
    prefs: sigmaos_apt_cache::preferences::Preferences,
    /// `GetPolicy()` would return non-null: the `pkgPolicy` ctor ran
    /// without a pending error (no prior error and a valid
    /// `APT::Default-Release`). Pin-file errors do NOT clear this —
    /// upstream releases the Policy object before re-checking
    /// `PendingError`, so `GetPolicy()` stays non-null even when pin
    /// files queued errors.
    policy_ok: bool,
    /// `BuildPolicy()` returned true — nothing was pending after the
    /// pin files were read, so `GetDepCache()` can succeed.
    depcache_ok: bool,
}

/// `pkgCacheFile::BuildPolicy`: the `pkgPolicy` ctor
/// (`APT::Default-Release` validation) runs before any pin file is
/// read, and a pending error at ctor time leaves `GetPolicy()` null
/// and skips `ReadPinFile`/`ReadPinDir` entirely. Afterwards the
/// Policy object is released unconditionally.
fn build_policy(cache: &sigmaos_apt_cache::cache::Cache, opts: &PrefOpts) -> PolicyBuild {
    let failed = || PolicyBuild {
        prefs: sigmaos_apt_cache::preferences::Preferences::default(),
        policy_ok: false,
        depcache_ok: false,
    };
    if err::pending_error() {
        return failed();
    }
    let defrel = match check_default_release(cache) {
        Ok(v) => v,
        Err(()) => return failed(),
    };
    let mut prefs = load_preferences(opts);
    if !defrel.is_empty() {
        prefs.prepend_default_release(defrel);
    }
    let depcache_ok = !err::pending_error();
    PolicyBuild {
        prefs,
        policy_ok: true,
        depcache_ok,
    }
}

/// `CacheSetHelper::PackageFromTask`'s pattern test: an optional
/// `:arch` suffix is stripped at the last colon, then the pattern
/// must end with `^`. Reaching this stage builds the depcache
/// upstream, so callers use it to detect lazy policy construction.
fn is_task_pattern(s: &str) -> bool {
    let pat = match s.rfind(':') {
        Some(pos) => &s[..pos],
        None => s,
    };
    pat.ends_with('^')
}

/// Origin string for a version's index file, madison-style. Prefers
/// the sources.list-derived Describe (`<uri> <dist>/<component>
/// <arch> Packages`) — the same string real apt prints — then falls
/// back to ReleaseFile fields, then the raw index path.
fn version_origin(
    cache: &sigmaos_apt_cache::cache::Cache,
    pf: u32,
    origins: &std::collections::HashMap<String, String>,
) -> String {
    if let Some(fname) = cache.pf_file_name(pf) {
        if let Some(d) = sigmaos_apt_cache::sources::describe(origins, fname) {
            return d;
        }
    }
    let rls = cache.pf_release(pf);
    if rls != 0 {
        let site = cache.rls_site(rls).unwrap_or("");
        let codename = cache.rls_codename(rls).unwrap_or("");
        let comp = cache.pf_component(pf).unwrap_or("");
        let arch = cache.pf_arch(pf).unwrap_or("");
        if !site.is_empty() {
            return format!("{site} {codename}/{comp} {arch} Packages");
        }
    }
    cache.pf_file_name(pf).unwrap_or("").to_string()
}

/// Build the pkgcache-FileName → Describe map from the system sources
/// (`/etc/apt` by default; `--sources DIR` overrides for testing).
fn load_origin_map(sources_dir: Option<&PathBuf>) -> std::collections::HashMap<String, String> {
    use sigmaos_apt_cache::sources;
    let etc = sources_dir
        .cloned()
        .unwrap_or_else(|| PathBuf::from("/etc/apt"));
    let entries = sources::load_sources(&etc).unwrap_or_default();
    let cfg = config::system_config();
    let archs = sigmaos_apt_cache::util::get_architectures(&cfg);
    sources::origin_map(&entries, &archs)
}

/// `apt-cache madison [pkg...]` — port of `Madison` in
/// cmdline/apt-cache.cc: per argument, `PackageList::FromString`
/// (the PACKAGENAME stage only — `name[:arch]`, no version/glob
/// selectors), then every version × VerFile matched against the
/// source list's index files (`FindInCache` filename + stat check),
/// then a `pkgSrcRecords` pass printing source records. Selector
/// errors stay on a per-argument stack, reverted when a source record
/// matched and merged otherwise.
fn cmd_madison(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch, pos) = (o.pkgcache, o.arch, o.pos);
    let mut cfg = config::system_config();
    // `--sources DIR` test override points the source list at a
    // scratch etc/apt directory.
    if let Some(sd) = o.sources_dir.as_ref() {
        let sd = sd.to_string_lossy().into_owned();
        cfg.set("Dir::Etc::sourcelist", &format!("{sd}/sources.list"));
        cfg.set("Dir::Etc::sourceparts", &format!("{sd}/sources.list.d"));
    }
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };

    // pkgCacheFile::GetSourceList — a null list aborts the command.
    let mut list = sigmaos_apt_cache::gensrc::SourceList::new();
    if !list.read_main_list(&cfg) {
        err::error("The list of sources could not be read.".to_string());
        return dispatch_exit(false);
    }

    // pkgSrcRecords SrcRecs(*SrcList); ctor-time errors are discarded.
    let mut recs = sigmaos_apt_cache::srcrecords::SrcRecords::build_lenient(&list, &cfg);
    if err::pending_error() {
        err::discard();
    }

    // SrcList index files: (IndexFileName, Describe(true)) pairs —
    // `FindInCache` matches a VerFile's pkgfile by name plus a live
    // size/mtime check against the pkgcache record.
    let mut src_indexes: Vec<(String, String)> = Vec::new();
    for ri in &list.items {
        for idx in ri.get_index_files(&cfg) {
            src_indexes.push((idx.index_file_name(&cfg), idx.progress_description(&cfg)));
        }
    }

    for arg in &pos {
        err::push_to_stack();
        let pkgs = pkgs_from_pkgname(&cache, &cfg, arg);
        if pkgs.is_empty() {
            // CacheSetHelper::canNotFindPkgName — NOTICE level.
            err::notice(format!("Unable to locate package {arg}"));
        }
        for pkg in pkgs {
            // PkgIterator::FullName(true) — ":arch" unless all/any/native.
            let name = cache.pkg_name(pkg).unwrap_or("");
            let parch = cache.pkg_arch(pkg).unwrap_or("");
            let fullname = if parch != "all" && parch != "any" && parch != cache.native_arch() {
                format!("{name}:{parch}")
            } else {
                name.to_string()
            };
            for ver in cache.pkg_versions(pkg) {
                let vstr = cache.ver_str(ver).unwrap_or("");
                if vstr.is_empty() {
                    continue;
                }
                for (pf, _off) in cache.ver_files(ver) {
                    for (iname, idesc) in &src_indexes {
                        if !madison_index_matches(&cache, pf, iname) {
                            continue;
                        }
                        println!("{:>10} | {:>10} | {}", fullname, vstr, idesc);
                    }
                }
            }
        }

        recs.restart();
        let mut found_something = false;
        while let Some(pi) = recs.find(arg, false) {
            found_something = true;
            println!(
                "{:>10} | {:>10} | {}",
                recs.package(pi),
                recs.version(pi),
                recs.describe(pi)
            );
        }
        if found_something {
            err::revert_to_stack();
        } else {
            err::merge_with_stack();
        }
    }
    dispatch_exit(true)
}

/// `pkgDebianIndexFile::FindInCache` — the index's `IndexFileName()`
/// must equal the pkgcache file name and the live file's size/mtime
/// must still match the pkgcache record.
fn madison_index_matches(cache: &sigmaos_apt_cache::cache::Cache, pf: u32, iname: &str) -> bool {
    let Some(fname) = cache.pf_file_name(pf) else {
        return false;
    };
    if fname != iname {
        return false;
    }
    let Ok(md) = std::fs::metadata(fname) else {
        return false;
    };
    if md.len() != cache.pf_size(pf) {
        return false;
    }
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    mtime == Some(cache.pf_mtime(pf))
}

/// `apt-cache policy <pkg>` — installed/candidate + version table with
/// apt_preferences pin priorities (pkgPolicy::GetPriority port).
fn cmd_policy(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch, pos, sources_dir) = (o.pkgcache, o.arch, o.pos, o.sources_dir);
    let pref_opts = o.prefs;
    let origins = load_origin_map(sources_dir.as_ref());
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    // Policy() builds the policy up front (GetPolicy) — a null policy
    // (a pending error at ctor time or an invalid APT::Default-Release)
    // aborts the command; pin-file errors leave the policy usable.
    let pb = build_policy(&cache, &pref_opts);
    if !pb.policy_ok {
        return dispatch_exit(false);
    }
    let prefs = pb.prefs;
    // No arguments: "Package files:" + "Pinned packages:" sections.
    if pos.is_empty() {
        println!("Package files:");
        for pf in cache.pkg_files() {
            if cache.pf_flags(pf) & sigmaos_apt_cache::cache::flag::NO_PACKAGES != 0 {
                continue;
            }
            println!(
                "{:4} {}",
                prefs.file_priority(&cache, pf),
                version_origin(&cache, pf, &origins)
            );
            let rel = pf_relstr(&cache, pf);
            if !rel.is_empty() {
                println!("     release {rel}");
            }
            let rls = cache.pf_release(pf);
            if rls != 0 {
                if let Some(site) = cache.rls_site(rls) {
                    if !site.is_empty() {
                        println!("     origin {site}");
                    }
                }
            }
        }
        println!("Pinned packages:");
        for pkg in cache.all_pkgs() {
            for ver in cache.pkg_versions(pkg) {
                let prio = prefs.version_pin_priority(&cache, ver);
                if prio == 0 {
                    continue;
                }
                println!(
                    "     {} -> {} with priority {}",
                    pkg_fullname(&cache, pkg),
                    cache.ver_str(ver).unwrap_or(""),
                    prio
                );
            }
        }
        return dispatch_exit(true);
    }

    // PackageList::FromCommandLine — a std::list PackageContainer:
    // insertion order preserved, duplicates NOT removed. Per argument
    // the STRING selector chain runs; a total miss queues the
    // canNotFind* notices inside PackageFromString's error stack.
    let cfg = config::system_config();
    let mut resolver = DepResolver::new(&cache, &cfg, &prefs);
    let mut pkgset: Vec<u32> = Vec::new();
    for name in &pos {
        pkgset.extend(resolver.packages_from_string(name).1);
    }

    for pkg in pkgset {
        println!("{}:", pkg_fullname(&cache, pkg));

        let cur = cache.pkg_cur_ver(pkg);
        if cur == 0 {
            println!("  Installed: (none)");
        } else {
            println!("  Installed: {}", cache.ver_str(cur).unwrap_or(""));
        }

        let cand = get_candidate_ver(&cache, &prefs, pkg);
        if cand == 0 {
            println!("  Candidate: (none)");
        } else {
            println!("  Candidate: {}", cache.ver_str(cand).unwrap_or(""));
        }

        println!("  Version table:");
        for ver in cache.pkg_versions(pkg) {
            let vstr = cache.ver_str(ver).unwrap_or("");
            let marker = if cur != 0 && ver == cur {
                " *** "
            } else {
                "     "
            };
            let prio = prefs.version_priority(&cache, ver);
            let phased = cache.ver_phased(ver);
            if phased != 100 {
                println!("{marker}{vstr} {prio} (phased {phased}%)");
            } else {
                println!("{marker}{vstr} {prio}");
            }
            for (pf, _off) in cache.ver_files(ver) {
                println!(
                    "       {:4} {}",
                    prefs.file_priority(&cache, pf),
                    version_origin(&cache, pf, &origins)
                );
            }
        }
    }
    dispatch_exit(true)
}

/// pkgCache::CompType — relation symbol for a raw CompareOp byte.
fn comp_type(op: u8) -> &'static str {
    const OPS: [&str; 7] = ["", "<=", ">=", "<", ">", "=", "!="];
    OPS.get((op & 0x0F) as usize).copied().unwrap_or("")
}

/// apt DepType strings (pkgCache::DepType) — note `PreDepends` has
/// no hyphen, unlike the `depends` display names.
fn dep_type_name(t: u8) -> &'static str {
    const TYPES: [&str; 10] = [
        "",
        "Depends",
        "PreDepends",
        "Suggests",
        "Recommends",
        "Conflicts",
        "Replaces",
        "Obsoletes",
        "Breaks",
        "Enhances",
    ];
    TYPES.get(t as usize).copied().unwrap_or("")
}

/// `pkgPolicy::GetCandidateVer` — first version in VersionList order
/// whose pin priority strictly beats all earlier ones; versions older
/// than the installed one are skipped unless their priority is >= 1000.
fn get_candidate_ver(
    cache: &sigmaos_apt_cache::cache::Cache,
    prefs: &sigmaos_apt_cache::preferences::Preferences,
    pkg: u32,
) -> u32 {
    let cur = cache.pkg_cur_ver(pkg);
    let mut cand = 0u32;
    let mut cand_prio: i32 = -1;
    for ver in cache.pkg_versions(pkg) {
        let prio = prefs.version_priority(cache, ver);
        if prio == 0 || prio <= cand_prio {
            continue;
        }
        if cur != 0 && prio < 1000 {
            let older = matches!(
                sigmaos_apt_cache::debian_version_cmp(
                    cache.ver_str(ver).unwrap_or(""),
                    cache.ver_str(cur).unwrap_or("")
                ),
                Some(std::cmp::Ordering::Less)
            );
            if older {
                continue;
            }
        }
        cand_prio = prio;
        cand = ver;
    }
    cand
}

/// Candidate version of a package under the given preferences —
/// highest pin priority, ties broken by newest version (the same
/// ordering `policy` uses for its `***` marker).
fn candidate_version(
    cache: &sigmaos_apt_cache::cache::Cache,
    prefs: &sigmaos_apt_cache::preferences::Preferences,
    pkg: u32,
) -> u32 {
    cache
        .pkg_versions(pkg)
        .iter()
        .filter(|v| cache.ver_str(**v).is_some())
        .map(|v| (*v, prefs.version_priority(cache, *v)))
        .filter(|(_, p)| *p > 0)
        .max_by(|(va, pa), (vb, pb)| {
            pa.cmp(pb).then_with(|| {
                sigmaos_apt_cache::debian_version_cmp(
                    cache.ver_str(*va).unwrap_or(""),
                    cache.ver_str(*vb).unwrap_or(""),
                )
                .unwrap_or(std::cmp::Ordering::Equal)
            })
        })
        .map(|(v, _)| v)
        .unwrap_or(0)
}

/// `apt-cache pkgnames [prefix]` — ShowPkgNames port: group names in
/// pkgCache order, optional prefix match, skipping groups whose first
/// package has no versions (unless APT::Cache::AllNames).
fn cmd_pkgnames(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch, pos) = (o.pkgcache, o.arch, o.pos);
    let prefix = pos.first().map(String::as_str).unwrap_or("");
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let all_names = config::system_config().find_b("APT::Cache::AllNames", false);
    for grp in cache.all_groups() {
        if !all_names {
            let pkg = cache.grp_first_pkg(grp);
            if pkg == 0 || cache.pkg_versions(pkg).is_empty() {
                continue;
            }
        }
        let name = cache.grp_name(grp).unwrap_or("");
        if prefix.is_empty() || name.starts_with(prefix) {
            println!("{name}");
        }
    }
    ExitCode::SUCCESS
}

/// `apt-cache showauto` — ShowAuto port: sorted names of packages
/// flagged auto-installed in extended_states (duplicates preserved
/// for arch variants, like upstream's per-PkgIterator push).
fn cmd_showauto(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch) = (o.pkgcache, o.arch);
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    // ShowAuto() always builds the depcache — BuildDepCache fails when
    // BuildPolicy queued an error (bad pin files), leaving no depcache.
    let pb = build_policy(&cache, &o.prefs);
    if !pb.depcache_ok {
        return dispatch_exit(false);
    }
    let cfg = config::system_config();
    let auto = load_auto_installed(&cfg, &cache);
    let mut names: Vec<String> = Vec::new();
    for pkg in cache.all_pkgs() {
        if auto.contains(&pkg) {
            if let Some(n) = cache.pkg_name(pkg) {
                names.push(n.to_string());
            }
        }
    }
    names.sort();
    for n in names {
        println!("{n}");
    }
    ExitCode::SUCCESS
}

/// `apt-cache unmet [pkg...]` — ShowUnMet port: reports or-groups
/// with no satisfying target. No args scans every version of every
/// package; with args only each package's candidate version.
fn cmd_unmet(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch, pos) = (o.pkgcache, o.arch, o.pos);
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let important = config::system_config().find_b("APT::Cache::Important", false);
    // (pkg, version) pairs to inspect.
    let mut vers: Vec<(u32, u32)> = Vec::new();
    if pos.is_empty() {
        for pkg in cache.all_pkgs() {
            for ver in cache.pkg_versions(pkg) {
                vers.push((pkg, ver));
            }
        }
    } else {
        // UnMet() resolves args via VersionList::FromCommandLine
        // (CANDIDATE fallback). PackageFromString's stages run without
        // policy except TASK (GetDepCache) and the unimplemented
        // PATTERN stage; matched packages then hit GetPolicy for
        // candidate selection. Pin files are therefore read lazily —
        // only once resolution actually needs the policy.
        let cfg = config::system_config();
        let empty = sigmaos_apt_cache::preferences::Preferences::default();
        let mut probe = DepResolver::new(&cache, &cfg, &empty);
        probe.task_ok = false;
        probe.policy_ok = false;
        struct ArgPkgs {
            pkgpart: String,
            ver: String,
            ver_is_rel: bool,
            has_vertag: bool,
            pkgs: Vec<u32>,
            /// The arg reached the TASK stage (deferred until the real
            /// policy exists — upstream tries it before FNMATCH/REGEX).
            task_arg: bool,
            /// `?`/`~` arg — resolved by the full PackageFromString
            /// chain once the depcache exists (PATTERN stage first).
            pattern_arg: bool,
            /// Per-stage queued messages + `canNotFind*` notices
            /// (index = stage-1), replayed in stage order when the
            /// arg matches nothing (upstream MergeWithStack).
            stage_msgs: [Vec<(err::MsgType, String)>; 4],
        }
        let mut argpkgs: Vec<ArgPkgs> = Vec::new();
        let mut policy_needed = false;
        for name in &pos {
            let mut pkg = name.clone();
            let mut ver = String::new();
            let mut ver_is_rel = false;
            let mut has_vertag = false;
            if let Some(p) = pkg.rfind(['/', '=']) {
                ver = pkg[p + 1..].to_string();
                ver_is_rel = pkg.as_bytes()[p] == b'/';
                pkg.truncate(p);
                has_vertag = true;
            }
            let (r1, mut m1) = probe.packages_from_string_stage_capture(&pkg, 1);
            let s1 = r1.pkgs;
            let task_arg = s1.is_empty() && is_task_pattern(&pkg);
            let pattern_arg = pkg.starts_with('?') || pkg.starts_with('~');
            let mut stage_msgs: [Vec<(err::MsgType, String)>; 4] = Default::default();
            if let Some(n) = r1.notice {
                m1.push((err::MsgType::Notice, n));
            }
            stage_msgs[0] = m1;
            // FNMATCH/REGEX fallback — for TASK args these stand in
            // until the real TASK stage runs (or fails) below.
            let mut pkgs = if !s1.is_empty() {
                s1
            } else {
                let (r3, mut m3) = probe.packages_from_string_stage_capture(&pkg, 3);
                if let Some(n) = r3.notice {
                    m3.push((err::MsgType::Notice, n));
                }
                stage_msgs[2] = m3;
                if !r3.pkgs.is_empty() {
                    r3.pkgs
                } else {
                    let (r4, mut m4) = probe.packages_from_string_stage_capture(&pkg, 4);
                    if let Some(n) = r4.notice {
                        m4.push((err::MsgType::Notice, n));
                    }
                    stage_msgs[3] = m4;
                    r4.pkgs
                }
            };
            pkgs.sort_unstable();
            pkgs.dedup();
            if task_arg || pattern_arg || (!pkgs.is_empty() && (!has_vertag || ver == "candidate"))
            {
                policy_needed = true;
            }
            argpkgs.push(ArgPkgs {
                pkgpart: pkg,
                ver,
                ver_is_rel,
                has_vertag,
                pkgs,
                task_arg,
                pattern_arg,
                stage_msgs,
            });
        }
        let pb = if policy_needed {
            Some(build_policy(&cache, &o.prefs))
        } else {
            None
        };
        // TASK stage against the real policy — only yields matches
        // when the depcache built cleanly (BuildDepCache fails on pin
        // errors); otherwise the FNMATCH/REGEX fallback stands.
        // PATTERN args resolve through the full PackageFromString
        // chain (PATTERN → PACKAGENAME → TASK → FNMATCH → REGEX).
        if let Some(b) = &pb {
            if b.depcache_ok {
                let mut resolver = DepResolver::new(&cache, &cfg, &b.prefs);
                resolver.task_ok = true;
                resolver.policy_ok = b.policy_ok;
                for a in argpkgs.iter_mut() {
                    if a.pattern_arg {
                        let (_, mut t) = resolver.packages_from_string(&a.pkgpart);
                        t.sort_unstable();
                        t.dedup();
                        a.pkgs = t;
                        continue;
                    }
                    if !a.task_arg {
                        continue;
                    }
                    let (r2, mut m2) = resolver.packages_from_string_stage_capture(&a.pkgpart, 2);
                    if let Some(n) = r2.notice {
                        m2.push((err::MsgType::Notice, n));
                    }
                    a.stage_msgs[1] = m2;
                    if !r2.pkgs.is_empty() {
                        let mut t = r2.pkgs;
                        t.sort_unstable();
                        t.dedup();
                        a.pkgs = t;
                    }
                }
            }
        }
        // Args that matched no package merge PackageFromString's
        // error stack upstream — replay the collected stage messages
        // in stage order (PATTERN args self-report).
        for a in &argpkgs {
            if a.pattern_arg || !a.pkgs.is_empty() {
                continue;
            }
            for msgs in &a.stage_msgs {
                for (ty, text) in msgs {
                    err::insert(*ty, text.clone());
                }
            }
        }
        for a in &argpkgs {
            for &p in &a.pkgs {
                let v = if !a.has_vertag {
                    // FromPackage(CANDIDATE) → getCandidateVer →
                    // GetPolicy; a null policy yields no version.
                    match &pb {
                        Some(b) if b.policy_ok => {
                            let c = candidate_version(&cache, &b.prefs, p);
                            (c != 0).then_some(c)
                        }
                        _ => None,
                    }
                } else {
                    match a.ver.as_str() {
                        "installed" => {
                            let c = cache.pkg_cur_ver(p);
                            (c != 0).then_some(c)
                        }
                        "candidate" => match &pb {
                            Some(b) if b.policy_ok => {
                                let c = candidate_version(&cache, &b.prefs, p);
                                (c != 0).then_some(c)
                            }
                            _ => None,
                        },
                        "newest" => {
                            let c = cache.pkg_first_version(p);
                            (c != 0).then_some(c)
                        }
                        _ => probe.version_match_find(p, &a.ver, a.ver_is_rel),
                    }
                };
                if let Some(v) = v {
                    vers.push((p, v));
                }
            }
        }
    }
    for (pkg, ver) in vers {
        let vstr = cache.ver_str(ver).unwrap_or("");
        if vstr.is_empty() {
            continue;
        }
        let mut header = false;
        for (end_type, alts) in cache.ver_dep_or_groups(ver) {
            // Important-only mode keeps Depends/PreDepends.
            if important && end_type != 1 && end_type != 2 {
                continue;
            }
            // Skip negative deps (Conflicts/Obsoletes/Breaks) and Replaces.
            if matches!(end_type, 5 | 7 | 8) || end_type == 6 {
                continue;
            }
            let ok = alts.iter().any(|a| {
                cache.dep_has_target(a.target_pkg, a.compare_op, a.target_version.as_deref())
            });
            if ok {
                continue;
            }
            if !header {
                println!(
                    "Package {} version {} has an unmet dep:",
                    pkg_fullname(&cache, pkg),
                    vstr
                );
                header = true;
            }
            let rendered = alts
                .iter()
                .map(|a| match &a.target_version {
                    Some(tv) => format!(
                        "{} ({} {})",
                        pkg_fullname(&cache, a.target_pkg),
                        comp_type(a.compare_op),
                        tv
                    ),
                    None => pkg_fullname(&cache, a.target_pkg),
                })
                .collect::<Vec<_>>()
                .join(" | ");
            println!(" {}: {}", dep_type_name(end_type), rendered);
        }
    }
    ExitCode::SUCCESS
}

/// `apt-cache dump` — Dump port: versioning-system label, every
/// package/version with first index file, dep targets, description
/// languages, then the PackageFile table. Arguments are ignored,
/// matching apt.
fn cmd_dump(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    fn dn(s: Option<&str>) -> &str {
        s.unwrap_or("(null)")
    }
    println!("Using Versioning System: {}", cache.ver_sys_label);
    for pkg in cache.all_pkgs() {
        println!("Package: {}", pkg_fullname(&cache, pkg));
        for ver in cache.pkg_versions(pkg) {
            println!(" Version: {}", dn(cache.ver_str(ver)));
            let vfs = cache.ver_files(ver);
            let vf_name = vfs
                .first()
                .map(|(pf, _)| dn(cache.pf_file_name(*pf)))
                .unwrap_or("(null)");
            println!("     File: {vf_name}");
            for (_dep, dd) in cache.ver_deps(ver) {
                println!(
                    "  Depends: {} {}",
                    pkg_fullname(&cache, cache.dd_package(dd)),
                    dn(cache.dd_version(dd))
                );
            }
            for desc in cache.ver_descs(ver) {
                println!(" Description Language: {}", dn(cache.desc_lang(desc)));
                let dfs = cache.desc_files(desc);
                let df_name = dfs
                    .first()
                    .map(|(pf, _)| dn(cache.pf_file_name(*pf)))
                    .unwrap_or("(null)");
                println!("                 File: {df_name}");
                println!("                  MD5: {}", dn(cache.desc_md5(desc)));
            }
        }
    }
    for pf in cache.pkg_files() {
        let rls = cache.pf_release(pf);
        // PkgFileIterator accessors fall back to Component()/NULL when
        // the file has no ReleaseFile.
        let archive = if rls == 0 {
            cache.pf_component(pf)
        } else {
            cache.rls_archive(rls)
        };
        let rls_field = |f: fn(&sigmaos_apt_cache::cache::Cache, u32) -> Option<&str>| {
            if rls == 0 {
                None
            } else {
                f(&cache, rls)
            }
        };
        println!("File: {}", dn(cache.pf_file_name(pf)));
        println!(" Type: {}", dn(cache.pf_index_type(pf)));
        println!(" Size: {}", cache.pf_size(pf));
        println!(" ID: {}", cache.pf_id(pf));
        // map_flags_t is uint8_t — iostream prints it as a raw char.
        println!(" Flags: {}", (cache.pf_flags(pf) as char));
        println!(
            " Time: {}",
            sigmaos_apt_cache::util::time_rfc1123(cache.pf_mtime(pf))
        );
        println!(" Archive: {}", dn(archive));
        println!(" Component: {}", dn(cache.pf_component(pf)));
        println!(" Version: {}", dn(rls_field(|c, r| c.rls_version(r))));
        println!(" Origin: {}", dn(rls_field(|c, r| c.rls_origin(r))));
        println!(" Site: {}", dn(rls_field(|c, r| c.rls_site(r))));
        println!(" Label: {}", dn(rls_field(|c, r| c.rls_label(r))));
        println!(" Architecture: {}", dn(cache.pf_arch(pf)));
    }
    ExitCode::SUCCESS
}

/// First VerFile of `ver` whose package file lacks the NotSource
/// flag — the VFList selection scan in DumpAvail.
fn first_non_notsource_vf(cache: &sigmaos_apt_cache::cache::Cache, ver: u32) -> Option<(u32, u64)> {
    cache
        .ver_files(ver)
        .into_iter()
        .find(|(pf, _)| cache.pf_flags(*pf) & sigmaos_apt_cache::cache::flag::NOT_SOURCE == 0)
}

/// Raw stanza bytes at `offset`, excluding the blank-line separator —
/// the span `pkgTagSection::GetSection` covers before its trailing
/// newline trim.
fn raw_stanza(bytes: &[u8], offset: u64) -> Option<&[u8]> {
    let start = offset as usize;
    if start >= bytes.len() {
        return None;
    }
    let end = bytes[start..]
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|i| start + i)
        .unwrap_or(bytes.len());
    let mut e = end;
    while e > start && matches!(bytes[e - 1], b'\n' | b'\r') {
        e -= 1;
    }
    Some(&bytes[start..e])
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `pkgTagSection::Scan` section bounds for `GetRec`: bytes from
/// `offset` through the whole `\n`/`\r` run that terminates the stanza
/// (the separator before the next record). Returns `None` when no
/// record terminator exists — upstream `Scan` fails the same way.
fn record_section(bytes: &[u8], offset: u64) -> Option<&[u8]> {
    let start = offset as usize;
    if start >= bytes.len() {
        return None;
    }
    let len = bytes.len();
    let mut pos = start;
    while let Some(nl) = bytes[pos..]
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| pos + i)
    {
        // Double-newline check: '\n', then any '\r's, then '\n'.
        let mut q = nl;
        while q + 1 < len && bytes[q + 1] == b'\r' {
            q += 1;
        }
        if q + 1 < len && bytes[q + 1] == b'\n' {
            // TrimRecord(false): consume the entire newline run.
            let mut stop = q;
            while stop < len && matches!(bytes[stop], b'\n' | b'\r') {
                stop += 1;
            }
            return Some(&bytes[start..stop]);
        }
        pos = nl + 1;
    }
    None
}

/// `findDescriptionField` — index of the 'D' in the next
/// `\nDescription` occurrence at/after `from`. Prefix match, so it
/// also hits `Description-md5`, `Description-en`, etc.
fn find_desc_field(buf: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 12 <= buf.len() {
        if buf[i] == b'\n' && &buf[i + 1..i + 12] == b"Description" {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// `skipDescription` — index just past the '\n' ending the description
/// block. Continuation lines start with ' '; with `fields`, any later
/// `Description*` field is skipped as well. `None` mirrors the C++
/// nullptr return when no terminating newline exists.
fn skip_description(buf: &[u8], pos: usize, fields: bool) -> Option<usize> {
    let mut p = pos;
    loop {
        let nl = buf[p..].iter().position(|&b| b == b'\n').map(|i| p + i)?;
        p = nl;
        if p + 1 < buf.len() && buf[p + 1] == b' ' {
            p += 2;
            continue;
        }
        if fields && p + 12 <= buf.len() && &buf[p..p + 12] == b"\nDescription" {
            p += 12;
            continue;
        }
        return Some(p + 1);
    }
}

/// `skipColonSpaces` — skip whitespace, require ':', skip whitespace;
/// returns the value start or `None`.
fn skip_colon_spaces(buf: &[u8], pos: usize) -> Option<usize> {
    let mut p = pos;
    while p < buf.len() && is_space(buf[p]) {
        p += 1;
    }
    if p >= buf.len() || buf[p] != b':' {
        return None;
    }
    p += 1;
    while p < buf.len() && is_space(buf[p]) {
        p += 1;
    }
    Some(p)
}

/// Whether the stanza has a field whose key is exactly `key` (matched
/// at a line start, `key` followed by optional blanks then ':').
/// `Description-md5` does not count as `Description`.
fn stanza_has_field(buf: &[u8], key: &[u8]) -> bool {
    stanza_field_exists(buf, key)
}

fn stanza_field_exists(buf: &[u8], key: &[u8]) -> bool {
    let mut start = 0usize;
    while start < buf.len() {
        if buf[start..].starts_with(key) {
            let mut p = start + key.len();
            while p < buf.len() && (buf[p] == b' ' || buf[p] == b'\t') {
                p += 1;
            }
            if p < buf.len() && buf[p] == b':' {
                return true;
            }
        }
        match buf[start..].iter().position(|&b| b == b'\n') {
            Some(i) => start += i + 1,
            None => break,
        }
    }
    false
}

/// First `key: value` field's raw value bytes (unfolded, trailing
/// whitespace trimmed) or `None`.
fn stanza_field_value(buf: &[u8], key: &[u8]) -> String {
    let mut start = 0usize;
    while start < buf.len() {
        if buf[start..].starts_with(key) {
            let mut p = start + key.len();
            while p < buf.len() && (buf[p] == b' ' || buf[p] == b'\t') {
                p += 1;
            }
            if p < buf.len() && buf[p] == b':' {
                p += 1;
                while p < buf.len() && is_space(buf[p]) && buf[p] != b'\n' {
                    p += 1;
                }
                let mut e = p;
                while e < buf.len() && buf[e] != b'\n' {
                    e += 1;
                }
                while e > p && is_space(buf[e - 1]) {
                    e -= 1;
                }
                return String::from_utf8_lossy(&buf[p..e]).into_owned();
            }
        }
        match buf[start..].iter().position(|&b| b == b'\n') {
            Some(i) => start += i + 1,
            None => break,
        }
    }
    String::new()
}

/// `DisplayRecordV1`'s in-file description extraction: scan the
/// stanza's `Description*` fields for `desctag` and write its folded
/// value.
fn write_infile_description(
    buf: &[u8],
    descp: usize,
    desctag: &str,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    let mut start = descp;
    loop {
        if buf[start..].starts_with(desctag.as_bytes()) {
            if let Some(v) = skip_colon_spaces(buf, start + desctag.len()) {
                if let Some(e) = skip_description(buf, v, false) {
                    out.write_all(&buf[v..e - 1])?;
                    break;
                }
            }
        }
        match find_desc_field(buf, start) {
            Some(p) => start = p,
            None => break,
        }
    }
    Ok(())
}

/// `DisplayRecordV1` — emit a version's raw stanza with its
/// `Description` field replaced by the translated description plus a
/// `Description-md5` line (apt-private/private-show.cc). Returns
/// `Ok(false)` on the upstream internal-error paths.
/// A volatile `.deb` record — one version of package `name`/`arch`
/// sourced from the `.deb` at `deb_path` (its realpath). `stanza` is
/// the synthesized index record (`deb::deb_record` output).
struct VolatileRec {
    stanza: Vec<u8>,
    name: String,
    version: String,
    arch: String,
    deb_path: String,
}

/// Volatile packages grouped like pkgCache packages: `(name, arch)`
/// with `vers` indexing the flat record list in .deb argument order.
struct VolatilePkg {
    name: String,
    arch: String,
    vers: Vec<u32>,
}

/// One `show` output item in argument order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ShowItem {
    /// A pkgcache version index.
    Ver(u32),
    /// Index into the volatile record list.
    Volatile(u32),
}

/// A virtual (versionless) package hit for `ShowVirtuals` — a set
/// like upstream's `helper.virtualPkgs`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VirtItem {
    Real(u32),
    /// Index into `VolatileWorld::pkgs`.
    VolPkg(usize),
}

/// One volatile index "file" — the `.deb`/`.ddeb` at `abs_path`,
/// registered under `by_provide[arg]` (the arg string upstream uses
/// for `FindPkg`). `recs` are indices into `VolatileWorld::recs`
/// (one per version the file carries — always 1 for `.deb`).
struct VolatileFile {
    abs_path: String,
    recs: Vec<u32>,
}

/// The volatile half of the in-memory cache `GetAllPackagesAsPseudo` +
/// `debDebPkgFileIndex` build for `show`: parsed `.deb` records grouped
/// into `(name, arch)` packages like pkgCache groups.
struct VolatileWorld {
    recs: Vec<VolatileRec>,
    /// `(name, arch)` packages in creation order.
    pkgs: Vec<VolatilePkg>,
    /// `(name, arch)` -> index into `pkgs`.
    by_key: HashMap<(String, String), usize>,
    /// Volatile files keyed by realpath (upstream `FindInCache`
    /// dedup); `provide_name` resolves a pseudo-arg to its file.
    files: Vec<VolatileFile>,
    /// `provide_name` -> index into `files`.
    by_provide: HashMap<String, usize>,
    /// `.changes` arg -> file indices of its verified entries, in
    /// `Files()` order — upstream expands the arg into one pseudo
    /// package per listed file (`AddVolatileFile`'s `VolatileCmdL`).
    changes_args: HashMap<String, Vec<usize>>,
}

impl VolatileWorld {
    fn new() -> Self {
        Self {
            recs: Vec::new(),
            pkgs: Vec::new(),
            by_key: HashMap::new(),
            files: Vec::new(),
            by_provide: HashMap::new(),
            changes_args: HashMap::new(),
        }
    }

    /// `(name, arch)` lookup-or-create, mirroring pkgCache group+pkg
    /// creation for the volatile package name.
    fn pkg_for(&mut self, name: &str, arch: &str) -> usize {
        let key = (name.to_string(), arch.to_string());
        if let Some(&i) = self.by_key.get(&key) {
            return i;
        }
        let i = self.pkgs.len();
        self.pkgs.push(VolatilePkg {
            name: name.to_string(),
            arch: arch.to_string(),
            vers: Vec::new(),
        });
        self.by_key.insert(key, i);
        i
    }
}

/// `AddVolatileBinaryFile` + `pkgSourceList::AddVolatileFile` for one
/// existing `.deb`/`.ddeb`: extract the control record and register
/// it. Returns upstream error lines on failure.
fn volatile_add_deb(world: &mut VolatileWorld, arg: &str, abs: &str, native: &str) -> Vec<String> {
    let size = std::fs::metadata(abs).map(|m| m.len()).unwrap_or(0);
    let rec = match deb::deb_record(abs, size) {
        deb::DebRecord::Ok(s) => s,
        deb::DebRecord::Err(lines) => return lines,
    };
    // debListParser::UsePackage — the stanza must carry Package and
    // Version; a missing Architecture falls back to the native arch.
    let name = stanza_field_value(&rec, b"Package");
    let version = stanza_field_value(&rec, b"Version");
    if name.is_empty() || version.is_empty() {
        return vec!["The package lists or status file could not be parsed or opened.".to_string()];
    }
    let arch = {
        let a = stanza_field_value(&rec, b"Architecture");
        if a.is_empty() {
            native.to_string()
        } else {
            a
        }
    };
    let rec_idx = world.recs.len() as u32;
    world.recs.push(VolatileRec {
        stanza: rec,
        name: name.clone(),
        version,
        arch: arch.clone(),
        deb_path: abs.to_string(),
    });
    let pkg_idx = world.pkg_for(&name, &arch);
    world.pkgs[pkg_idx].vers.push(rec_idx);
    let file_idx = world.files.len();
    world.files.push(VolatileFile {
        abs_path: abs.to_string(),
        recs: vec![rec_idx],
    });
    world.by_provide.insert(arg.to_string(), file_idx);
    Vec::new()
}

/// Inner `pkgSourceList::AddVolatileFile(name)` for `.changes`
/// entries: registers `.deb`/`.ddeb` files (same dedup and error
/// cascade as the command-line path), recurses into nested
/// `.changes`, and returns the file indices upstream would append
/// to `VolatileCmdL` — the pseudo args `ShowPackage` resolves.
/// `dsc`/source-dir/`Packages` index types are not modeled; those
/// entries are still hash-verified by the caller.
fn volatile_add_inner(
    world: &mut VolatileWorld,
    name: &str,
    native: &str,
    cfg: &config::Config,
) -> Vec<usize> {
    let mut out = Vec::new();
    if !deb::file_exists(name) {
        // `FileExists == false` → AddVolatileFile returns false
        // silently; nothing is pushed to VolatileCmdL.
        return out;
    }
    let ext = deb::fl_extension(name);
    if ext == "changes" {
        volatile_add_changes_into(world, name, native, cfg, &mut out);
        return out;
    }
    if ext != "deb" && ext != "ddeb" {
        // dsc / source dir / Packages|Sources index types — not
        // modeled for `show`; upstream would still push the name.
        return out;
    }
    let abs = deb::abs_path(name).unwrap_or_else(|| name.to_string());
    if let Some(fi) = world.files.iter().position(|f| f.abs_path == abs) {
        // FindInCache dedup → warning; upstream still pushes the
        // pseudo arg, which resolves to the already-merged package.
        err::warning(format!(
            "Duplicate sources.list entry {}",
            world.files[fi].abs_path
        ));
        out.push(fi);
        return out;
    }
    let errs = volatile_add_deb(world, name, &abs, native);
    if !errs.is_empty() {
        for e in errs {
            err::error(e);
        }
        err::error("The package lists or status file could not be parsed or opened.".to_string());
        return out;
    }
    out.push(world.files.len() - 1);
    out
}

/// `pkgSourceList::AddVolatileFile` `changes` branch +
/// `debSrcRecordParser::Files` + per-file `VerifyFile`, appending
/// pseudo file indices to `out`. Parse failure or an empty file
/// list returns quietly (upstream returns false and
/// `AddVolatileBinaryFile` ignores it — no "Unsupported file").
/// Verification runs after each file is registered, so a mismatch
/// leaves earlier registrations in place and aborts the rest.
fn volatile_add_changes_into(
    world: &mut VolatileWorld,
    arg: &str,
    native: &str,
    cfg: &config::Config,
    out: &mut Vec<usize>,
) {
    let raw = match std::fs::read(arg) {
        Ok(r) => r,
        Err(_) => return,
    };
    let text = String::from_utf8_lossy(&raw);
    let Some(parsed) = sigmaos_apt_cache::changes::parse_files(&text) else {
        return;
    };
    if parsed.entries.is_empty() {
        return;
    }
    // `basedir = flNotFile(File)` then `flCombine(basedir, file.Path)`
    // per entry — file.Path already carries the `Directory:` prefix.
    let basedir = genutil::fl_not_file(arg);
    for entry in &parsed.entries {
        let name = genutil::fl_combine(&basedir, &entry.path);
        let fis = volatile_add_inner(world, &name, native, cfg);
        out.extend(fis);
        if !sigmaos_apt_cache::changes::verify_file(&name, entry, cfg) {
            err::error(format!(
                "The file {name} does not match with the hashes in the {arg} file!"
            ));
            return;
        }
    }
}

/// `AddVolatileFile` `changes` branch for a command-line arg —
/// records the pseudo file indices under `world.changes_args`.
fn volatile_add_changes(world: &mut VolatileWorld, arg: &str, native: &str, cfg: &config::Config) {
    let mut out = Vec::new();
    volatile_add_changes_into(world, arg, native, cfg, &mut out);
    world.changes_args.insert(arg.to_string(), out);
}

/// `GetAllPackagesAsPseudo` + `AddIfVolatile` for `show`: walk the
/// positional args, registering volatile `.deb`/`.ddeb`/`.changes`
/// files into `world` (upstream merges them into the cache before
/// resolution). Volatile-record failures queue `_error->Error`
/// upstream-style and the pseudo package is simply skipped —
/// resolution continues and the pending error decides the exit code
/// later.
fn volatile_scan_args(args: &[String], native: &str, cfg: &config::Config) -> VolatileWorld {
    let mut world = VolatileWorld::new();
    for arg in args {
        if !is_volatile_arg(arg) {
            continue;
        }
        if deb::file_exists(arg) {
            let ext = deb::fl_extension(arg);
            if ext != "deb" && ext != "ddeb" && ext != "changes" {
                err::error(format!("Unsupported file {arg} given on commandline"));
                continue;
            }
            if ext == "changes" {
                volatile_add_changes(&mut world, arg, native, cfg);
                continue;
            }
            let abs = deb::abs_path(arg).unwrap_or_else(|| arg.clone());
            if let Some(existing) = world.files.iter().find(|f| f.abs_path == abs) {
                // FindInCache dedup → "Duplicate sources.list entry"
                // naming the already-registered (real)path; the arg
                // still resolves only if its spelling matches a
                // registered provide name.
                err::warning(format!(
                    "Duplicate sources.list entry {}",
                    existing.abs_path
                ));
                continue;
            }
            let errs = volatile_add_deb(&mut world, arg, &abs, native);
            if !errs.is_empty() {
                for e in errs {
                    err::error(e);
                }
                err::error(
                    "The package lists or status file could not be parsed or opened.".to_string(),
                );
            }
            continue;
        }
        // Nonexistent path-like arg: `name/release` split at the last
        // '/'. Upstream still calls AddVolatileFile on the head: a
        // missing `.deb`/`.ddeb`/`.changes` yields no files and is
        // silently dropped (Add returns true), while a present head is
        // registered with `release` selecting the candidate release.
        let found = arg.rfind('/');
        let first = arg.find('/');
        let mut done = false;
        if found != first {
            if let Some(pos) = found {
                let head = &arg[..pos];
                let ext = deb::fl_extension(head);
                if ext == "deb" || ext == "ddeb" || ext == "changes" {
                    if deb::file_exists(head) {
                        if ext == "changes" {
                            volatile_add_changes(&mut world, head, native, cfg);
                            // The `name/release` pseudo args carry the
                            // release, which is a no-op for volatile
                            // files — key the expansion under the
                            // full arg spelling for resolution.
                            if let Some(fis) = world.changes_args.remove(head) {
                                world.changes_args.insert(arg.clone(), fis);
                            }
                        } else {
                            let abs = deb::abs_path(head).unwrap_or_else(|| head.to_string());
                            if !world.files.iter().any(|f| f.abs_path == abs) {
                                let errs = volatile_add_deb(&mut world, head, &abs, native);
                                let failed_add = !errs.is_empty();
                                for e in errs {
                                    err::error(e);
                                }
                                if failed_add {
                                    err::error(
                                        "The package lists or status file could not be parsed or opened."
                                            .to_string(),
                                    );
                                } else if let Some(&fi) = world.by_provide.get(head) {
                                    // FindPkg resolves the full
                                    // `file/release` spelling through
                                    // the same provide.
                                    world.by_provide.insert(arg.clone(), fi);
                                }
                            }
                        }
                    }
                    // Missing head: silently dropped upstream.
                    done = true;
                }
            }
        }
        if !done {
            err::error(format!("Unsupported file {arg} given on commandline"));
        }
    }
    world
}

fn display_record_v1(
    resolver: &mut DepResolver,
    langs: &[String],
    ver: u32,
    vf_pf: u32,
    buf: &[u8],
    volatile: Option<&VolatileRec>,
    out: &mut impl std::io::Write,
) -> std::io::Result<bool> {
    if buf.len() < 4 {
        return Ok(false);
    }
    let cache = resolver.cache;
    // Volatile records carry their description in the stanza itself
    // (desc file == the record); upstream creates the Desc record only
    // when a `Description` field exists, else dumps the record verbatim.
    enum V1Desc {
        None,
        Cache(u32),
        Volatile,
    }
    let v1desc = if volatile.is_some() {
        if stanza_has_field(buf, b"Description") {
            V1Desc::Volatile
        } else {
            V1Desc::None
        }
    } else {
        match translated_description(cache, langs, ver) {
            0 => V1Desc::None,
            d => V1Desc::Cache(d),
        }
    };
    if matches!(v1desc, V1Desc::None) {
        // No description whatsoever: dump the record verbatim.
        out.write_all(buf)?;
        if volatile.is_some() {
            // Volatile stanzas end in a single '\n'; upstream's
            // section view still terminates the record, yielding one
            // more blank line than the generic rule below.
            out.write_all(b"\n\n")?;
            return Ok(true);
        }
        let l = buf.len();
        let crlf = l >= 4 && &buf[l - 4..] == b"\r\n\r\n";
        let lf = l >= 2 && &buf[l - 2..] == b"\n\n";
        if !crlf && !lf {
            out.write_all(b"\n")?;
        }
        return Ok(true);
    }

    // Get a pointer to the start of the Description field ('D' index).
    let descp = find_desc_field(buf, 0).unwrap_or(buf.len());

    // Write all but Description.
    out.write_all(&buf[..descp])?;

    // Show the right description.
    let (lang, md5) = match v1desc {
        V1Desc::Cache(d) => (
            cache.desc_lang(d).unwrap_or("").to_string(),
            cache.desc_md5(d).unwrap_or("").to_string(),
        ),
        // The volatile Desc record's language is "" and its md5 is the
        // stanza's own `Description-md5` field (usually empty).
        V1Desc::Volatile => (String::new(), stanza_field_value(buf, b"Description-md5")),
        V1Desc::None => unreachable!(),
    };
    let desctag = if lang.is_empty() {
        "Description".to_string()
    } else {
        format!("Description-{lang}")
    };
    out.write_all(desctag.as_bytes())?;
    out.write_all(b": ")?;
    match v1desc {
        V1Desc::Volatile => {
            // The description lives in this very record: find the
            // matching Description field inside the stanza.
            write_infile_description(buf, descp, &desctag, out)?;
        }
        V1Desc::Cache(_) => {
            let d = match v1desc {
                V1Desc::Cache(d) => d,
                _ => unreachable!(),
            };
            if let Some(&(dpf, doff)) = cache.desc_files(d).first() {
                if dpf == vf_pf {
                    // The description lives in this very index file:
                    // find the matching Description-* field inside the
                    // stanza.
                    write_infile_description(buf, descp, &desctag, out)?;
                } else if let Some(dbytes) = resolver.index_bytes(dpf) {
                    // Translation-* index: print that record's LongDesc.
                    if let Some(dsec) = record_section(&dbytes, doff) {
                        let stanza = String::from_utf8_lossy(dsec);
                        out.write_all(record_long_desc(&stanza, langs).as_bytes())?;
                    }
                }
            }
        }
        V1Desc::None => unreachable!(),
    }
    out.write_all(b"\n")?;
    out.write_all(b"Description-md5: ")?;
    out.write_all(md5.as_bytes())?;
    out.write_all(b"\n")?;

    // Find the first field after the description (if there is any).
    let mut descp = skip_description(buf, descp, true);

    // Write the rest of the buffer, skipping mixed-in Description* fields.
    while let Some(start) = descp {
        let (end, next) = match find_desc_field(buf, start) {
            Some(e) => (e, skip_description(buf, e + "Description".len(), true)),
            None => {
                // Last chunk: trim trailing newlines the way apt does.
                let mut e = buf.len() as isize - 1;
                let mut endings = 0i64;
                while e >= 0 && buf[e as usize] == b'\n' {
                    e -= 1;
                    if e >= 0 && buf[e as usize] == b'\r' {
                        e -= 1;
                    }
                    endings += 1;
                }
                if endings >= 1 {
                    e += 1;
                    if e >= 0 && (e as usize) < buf.len() && buf[e as usize] == b'\r' {
                        e += 1;
                    }
                }
                e += 1;
                (e.max(0) as usize, None)
            }
        };
        if end > start {
            out.write_all(&buf[start..end])?;
        }
        descp = next;
    }
    // Write a final newline after the last field.
    out.write_all(b"\n")?;
    Ok(true)
}

// ---- pkgTagSection port (apt-pkg/tagfile.cc, tagfile-order.c) ----
//
// `DisplayRecordV2` rewrites a stanza through `Tags.Write` with the
// `TFRewritePackageOrder` field order and a rewrite/remove list. The
// pieces below port `Scan` (tag table), `Find`/`FindRaw`/`Exists`/
// `FindULL`, `WriteTag`, `RewriteTags`, and `Write`'s three passes.

/// `iTFRewritePackageOrder` — field order for the first Write pass.
const TAG_ORDER: &[&str] = &[
    "Package",
    "Package-Type",
    "Architecture",
    "Architecture-Variant",
    "Subarchitecture",
    "Version",
    "Kernel-Version",
    "Built-Using",
    "Static-Built-Using",
    "Built-For-Profiles",
    "Auto-Built-Package",
    "Multi-Arch",
    "Status",
    "Priority",
    "Build-Essential",
    "Protected",
    "Important",
    "Essential",
    "Installer-Menu-Item",
    "Section",
    "Source",
    "Origin",
    "Phased-Update-Percentage",
    "Maintainer",
    "Original-Maintainer",
    "Bugs",
    "Config-Version",
    "Conffiles",
    "Triggers-Awaited",
    "Triggers-Pending",
    "Installed-Size",
    "Provides",
    "Pre-Depends",
    "Depends",
    "Recommends",
    "Suggests",
    "Conflicts",
    "Breaks",
    "Replaces",
    "Enhances",
    "Filename",
    "MSDOS-Filename",
    "Size",
    "MD5sum",
    "SHA1",
    "SHA256",
    "SHA512",
    "Homepage",
    "Description",
    "Description-md5",
    "Tag",
    "Task",
];

/// `HashString::_SupportedHashes` — fields stripped unless
/// `APT::Cache::ShowFull` is set.
const SUPPORTED_HASHES: &[&str] = &["SHA512", "SHA256", "SHA1", "MD5Sum", "Checksum-FileSize"];

/// `pkgTagHash` known keys (apt-pkg/tagfile-keys.list): lookups for
/// these names match field names byte-exactly (case-sensitive); all
/// other names match case-insensitively.
fn is_known_tag_key(name: &str) -> bool {
    matches!(
        name,
        "Architecture"
            | "Auto-Built-Package"
            | "Binary"
            | "Breaks"
            | "Build-Conflicts"
            | "Build-Conflicts-Arch"
            | "Build-Conflicts-Indep"
            | "Build-Depends"
            | "Build-Depends-Arch"
            | "Build-Depends-Indep"
            | "Build-Essential"
            | "Built-For-Profiles"
            | "Built-Using"
            | "Checksums-Md5"
            | "Checksums-Sha1"
            | "Checksums-Sha256"
            | "Checksums-Sha512"
            | "Conffiles"
            | "Config-Version"
            | "Conflicts"
            | "Depends"
            | "Description"
            | "Description-md5"
            | "Directory"
            | "Enhances"
            | "Essential"
            | "Filename"
            | "Files"
            | "Format"
            | "Homepage"
            | "Important"
            | "Installed-Size"
            | "Maintainer"
            | "MD5sum"
            | "Multi-Arch"
            | "Origin"
            | "Original-Maintainer"
            | "Package"
            | "Package-List"
            | "Package-Type"
            | "Phased-Update-Percentage"
            | "Pre-Depends"
            | "Priority"
            | "Protected"
            | "Provides"
            | "Recommends"
            | "Replaces"
            | "Section"
            | "SHA1"
            | "SHA256"
            | "SHA512"
            | "Size"
            | "Source"
            | "Source-Version"
            | "Standards-Version"
            | "Static-Built-Using"
            | "Status"
            | "Suggests"
            | "Tag"
            | "Task"
            | "Testsuite"
            | "Testsuite-Triggers"
            | "Uploaders"
            | "Vcs-Arch"
            | "Vcs-Browser"
            | "Vcs-Bzr"
            | "Vcs-Cvs"
            | "Vcs-Darcs"
            | "Vcs-Git"
            | "Vcs-Hg"
            | "Vcs-Mtn"
            | "Vcs-Svn"
            | "Version"
            | "Architecture-Variant"
    )
}

/// One parsed tag (`pkgTagSectionPrivate::TagData`): name span, value
/// start, and the boundary where the next tag (or the record sentinel)
/// begins — the end used by `FindInternal`/`FindRawInternal`.
struct TagEntry {
    name_start: usize,
    name_end: usize,
    value_start: usize,
    boundary: usize,
}

/// `pkgTagSection::Scan` over an in-memory record: collect every field
/// header up to the first blank-line terminator. Returns the entries
/// and the sentinel offset (the `\r`/`\n` position `TrimRecord`
/// recorded). `None` mirrors upstream `Scan` failure.
fn parse_tag_section(buf: &[u8]) -> Option<(Vec<TagEntry>, usize)> {
    let len = buf.len();
    let mut pos = 0usize;
    let mut raw: Vec<(usize, usize, usize)> = Vec::new(); // (name_start, name_end, value_start)
    let sentinel;
    loop {
        if pos >= len {
            return None;
        }
        if !is_space(buf[pos]) {
            // Field line: find ':' anywhere ahead (upstream memchr's
            // to End, not just the line end).
            let colon = buf[pos..]
                .iter()
                .position(|&b| b == b':')
                .map(|i| pos + i)?;
            // EndTag: last non-space before the colon, exclusive.
            let mut name_end = colon;
            while name_end > pos && is_space(buf[name_end - 1]) {
                name_end -= 1;
            }
            // Beginning of the value: skip whitespace; a '\n' not
            // followed by ' ' stops the skip (value starts at '\n').
            let mut vs = colon + 1;
            while vs < len && is_space(buf[vs]) {
                if buf[vs] == b'\n' && (vs + 1 >= len || buf[vs + 1] != b' ') {
                    break;
                }
                vs += 1;
            }
            if vs >= len {
                return None;
            }
            raw.push((pos, name_end, vs));
            pos = vs;
        }
        // Advance to the next line, then past any '\r's; a '\n'
        // following that is the record terminator.
        let nl = buf[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i)?;
        let mut stop = nl;
        while stop + 1 < len && buf[stop + 1] == b'\r' {
            stop += 1;
        }
        if stop + 1 < len && buf[stop + 1] == b'\n' {
            sentinel = stop;
            break;
        }
        pos = stop + 1;
    }
    let mut entries = Vec::with_capacity(raw.len());
    for (i, &(ns, ne, vs)) in raw.iter().enumerate() {
        let boundary = if i + 1 < raw.len() {
            raw[i + 1].0
        } else {
            sentinel
        };
        entries.push(TagEntry {
            name_start: ns,
            name_end: ne,
            value_start: vs,
            boundary,
        });
    }
    Some((entries, sentinel))
}

impl TagEntry {
    fn name<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.name_start..self.name_end]
    }
}

/// `pkgTagSection::Find` position lookup: last matching tag wins.
/// Known keys compare byte-exact; extension keys case-insensitively.
fn tag_find_pos(entries: &[TagEntry], buf: &[u8], name: &[u8]) -> Option<usize> {
    let known = std::str::from_utf8(name)
        .map(is_known_tag_key)
        .unwrap_or(false);
    entries.iter().rposition(|t| {
        let tn = t.name(buf);
        if known {
            tn == name
        } else {
            tn.eq_ignore_ascii_case(name)
        }
    })
}

/// `FindInternal` — folded value `[StartValue, boundary)` with
/// trailing whitespace trimmed.
fn tag_find<'a>(entries: &[TagEntry], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let pos = tag_find_pos(entries, buf, name)?;
    let t = &entries[pos];
    let mut end = t.boundary;
    while end > t.value_start && is_space(buf[end - 1]) {
        end -= 1;
    }
    Some(&buf[t.value_start..end])
}

/// `FindRawInternal` — raw value starting right after the ':' (leading
/// whitespace kept), trailing whitespace trimmed.
fn tag_find_raw<'a>(entries: &[TagEntry], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let pos = tag_find_pos(entries, buf, name)?;
    let t = &entries[pos];
    // memchr ':' in [EndTag, StartValue): the field colon.
    let colon = buf[t.name_end..t.value_start]
        .iter()
        .position(|&b| b == b':')
        .map(|i| t.name_end + i)?;
    let start = colon + 1;
    let mut end = t.boundary;
    while end > start && is_space(buf[end - 1]) {
        end -= 1;
    }
    if start > end {
        return None;
    }
    Some(&buf[start..end])
}

/// `FindULL` — strtoull over the folded value (<100 bytes), 0 default.
fn tag_find_ull(entries: &[TagEntry], buf: &[u8], name: &[u8]) -> u64 {
    let Some(v) = tag_find(entries, buf, name) else {
        return 0;
    };
    if v.len() >= 100 {
        return 0;
    }
    // strtoull: skip isspace, optional sign, decimal digits; partial
    // parses allowed, overflow saturates at ULLONG_MAX.
    let mut i = 0usize;
    while i < v.len() && is_space(v[i]) {
        i += 1;
    }
    let neg = match v.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let mut val: u128 = 0;
    let mut any = false;
    while i < v.len() && v[i].is_ascii_digit() {
        any = true;
        val = (val * 10 + u128::from(v[i] - b'0')).min(u128::from(u64::MAX));
        i += 1;
    }
    if !any {
        return 0;
    }
    let v = val.min(u128::from(u64::MAX)) as u64;
    if neg {
        0u64.wrapping_sub(v)
    } else {
        v
    }
}

/// `Tag::Rewrite` — empty data degrades to a removal.
#[derive(Clone)]
enum RwAction {
    Remove,
    Rewrite,
}

struct RwTag {
    action: RwAction,
    name: String,
    data: String,
}

impl RwTag {
    fn remove(name: &str) -> Self {
        Self {
            action: RwAction::Remove,
            name: name.to_string(),
            data: String::new(),
        }
    }
    fn rewrite(name: &str, data: &str) -> Self {
        if data.is_empty() {
            Self::remove(name)
        } else {
            Self {
                action: RwAction::Rewrite,
                name: name.to_string(),
                data: data.to_string(),
            }
        }
    }
}

/// Resolved `APT::Color` state for `color()`/`WriteTag`.
struct ShowColor {
    on: bool,
    field: Vec<u8>,
    package: Vec<u8>,
    neutral: Vec<u8>,
}

/// `InitOutput` color gate: tty + `APT::Color` + no NO_COLOR env.
fn show_color(cfg: &config::Config) -> ShowColor {
    let on = std::io::stdout().is_terminal()
        && cfg.find_b("APT::Color", true)
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("APT_NO_COLOR").is_none();
    let resolve = |name: &str| -> Vec<u8> {
        if !on {
            return Vec::new();
        }
        cfg_color(cfg, name).into_bytes()
    };
    ShowColor {
        on,
        field: resolve("Show::Field"),
        package: resolve("Show::Package"),
        neutral: resolve("Neutral"),
    }
}

/// `Configuration::color(name)` — resolve `APT::Color::<name>` with
/// the CndSet defaults apt installs when color is enabled.
fn cfg_color(cfg: &config::Config, name: &str) -> String {
    fn lookup(cfg: &config::Config, name: &str) -> Option<String> {
        let v = cfg.find(&format!("APT::Color::{name}"), "");
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    }
    fn resolve(cfg: &config::Config, name: &str, depth: u32) -> String {
        if depth > 8 {
            return String::new();
        }
        let Some(color) = lookup(cfg, name).or_else(|| {
            let d = match name {
                "Show::Field" => "\x1B[1m",
                "Show::Package" => "\x1B[32m",
                "Neutral" => "\x1B[0m",
                "Highlight" | "Green" => "\x1B[32m",
                "Bold" => "\x1B[1m",
                "Red" => "\x1B[31m",
                "Yellow" => "\x1B[33m",
                "Blue" => "\x1B[34m",
                "Magenta" => "\x1B[35m",
                "Cyan" => "\x1B[36m",
                "White" => "\x1B[37m",
                _ => "",
            };
            if d.is_empty() {
                None
            } else {
                Some(d.to_string())
            }
        }) else {
            return String::new();
        };
        if color.contains(' ') {
            color
                .split(' ')
                .map(|p| resolve(cfg, p, depth + 1))
                .collect()
        } else if let Some(stripped) = color.strip_prefix("\\x1B") {
            format!("\x1B{stripped}")
        } else if color.starts_with('\x1B') {
            color
        } else {
            resolve(cfg, &color, depth + 1)
        }
    }
    resolve(cfg, name, 0)
}

/// `color(name, content)` — prefix + content + Neutral reset.
fn color_wrap(cx: &ShowColor, code: &[u8], content: &[u8]) -> Vec<u8> {
    if !cx.on {
        return content.to_vec();
    }
    let mut out = Vec::with_capacity(code.len() + content.len() + cx.neutral.len());
    out.extend_from_slice(code);
    out.extend_from_slice(content);
    out.extend_from_slice(&cx.neutral);
    out
}

/// `WriteTag` — `Name: value` (or `Name:value` for empty/space-led
/// values), field name wrapped in `Show::Field` color.
fn write_tag(
    out: &mut impl Write,
    name: &[u8],
    value: &[u8],
    cx: &ShowColor,
) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(name.len() + 2);
    if cx.on {
        head.extend_from_slice(&cx.field);
    }
    head.extend_from_slice(name);
    if value.is_empty() || is_space(value[0]) {
        head.push(b':');
    } else {
        head.extend_from_slice(b": ");
    }
    if cx.on {
        head.extend_from_slice(&cx.neutral);
    }
    out.write_all(&head)?;
    out.write_all(value)?;
    out.write_all(b"\n")
}

/// `RewriteTags` — scan the rewrite list for the first entry naming
/// `tag` (case-insensitive). On a rewrite match the tag is emitted
/// with the replacement data; on a remove match nothing is written.
/// Returns `true` when a rewrite/remove consumed the tag.
fn rewrite_tags(
    out: &mut impl Write,
    tag: &[u8],
    rw: &[RwTag],
    cx: &ShowColor,
) -> std::io::Result<bool> {
    for r in rw {
        if r.name.len() == tag.len() && r.name.as_bytes().eq_ignore_ascii_case(tag) {
            if let RwAction::Rewrite = r.action {
                return write_tag(out, tag, r.data.as_bytes(), cx).map(|_| true);
            }
            return Ok(true);
        }
    }
    Ok(false)
}

/// `pkgTagSection::Write` — ordered pass, unordered pass, then
/// remaining rewrites.
fn tags_write(
    out: &mut impl Write,
    entries: &[TagEntry],
    buf: &[u8],
    rw: &[RwTag],
    cx: &ShowColor,
) -> std::io::Result<()> {
    // Pass 1: fields in TFRewritePackageOrder.
    for &order in TAG_ORDER {
        if rewrite_tags(out, order.as_bytes(), rw, cx)? {
            continue;
        }
        if tag_find_pos(entries, buf, order.as_bytes()).is_none() {
            continue;
        }
        let raw = tag_find_raw(entries, buf, order.as_bytes()).unwrap_or(&[]);
        write_tag(out, order.as_bytes(), raw, cx)?;
    }
    // Pass 2: stanza fields missing from the order, in stanza order.
    for t in entries {
        let name = t.name(buf);
        let in_order = TAG_ORDER
            .iter()
            .any(|o| o.len() == name.len() && o.as_bytes().eq_ignore_ascii_case(name));
        if in_order {
            continue;
        }
        if rewrite_tags(out, name, rw, cx)? {
            continue;
        }
        let raw = tag_find_raw(entries, buf, name).unwrap_or(&[]);
        write_tag(out, name, raw, cx)?;
    }
    // Pass 3: rewrites for fields the stanza lacks and the order
    // doesn't cover (APT-* additions, Download-Size).
    for r in rw {
        if let RwAction::Remove = r.action {
            continue;
        }
        if tag_find_pos(entries, buf, r.name.as_bytes()).is_some() {
            continue;
        }
        if TAG_ORDER.iter().any(|o| {
            o.len() == r.name.len() && o.as_bytes().eq_ignore_ascii_case(r.name.as_bytes())
        }) {
            continue;
        }
        write_tag(out, r.name.as_bytes(), r.data.as_bytes(), cx)?;
    }
    Ok(())
}

/// `PkgFileIterator::RelStr` — `v=,o=,a=,n=,l=` release conditions,
/// `c=` component (or `a=` when no release file), `b=` architecture.
fn pf_relstr(cache: &sigmaos_apt_cache::cache::Cache, pf: u32) -> String {
    let rls = cache.pf_release(pf);
    let mut res = String::new();
    if rls == 0 {
        if let Some(comp) = cache.pf_component(pf) {
            if !comp.is_empty() {
                res.push_str("a=");
                res.push_str(comp);
            }
        }
    } else {
        let mut rel = String::new();
        for (key, val) in [
            ("v", cache.rls_version(rls)),
            ("o", cache.rls_origin(rls)),
            ("a", cache.rls_archive(rls)),
            ("n", cache.rls_codename(rls)),
            ("l", cache.rls_label(rls)),
        ] {
            if let Some(v) = val {
                if !v.is_empty() {
                    if !rel.is_empty() {
                        rel.push(',');
                    }
                    rel.push_str(key);
                    rel.push('=');
                    rel.push_str(v);
                }
            }
        }
        res.push_str(&rel);
        if let Some(comp) = cache.pf_component(pf) {
            if !comp.is_empty() {
                if !res.is_empty() {
                    res.push(',');
                }
                res.push_str("c=");
                res.push_str(comp);
            }
        }
    }
    if let Some(arch) = cache.pf_arch(pf) {
        if !arch.is_empty() {
            if !res.is_empty() {
                res.push(',');
            }
            res.push_str("b=");
            res.push_str(arch);
        }
    }
    res
}

/// depCache `ReadState` — parse `Dir::State::extended_states` and
/// collect package indices flagged `Auto-Installed` (pkgCache
/// `Flag::Auto` equivalents).
fn load_auto_installed(
    cfg: &config::Config,
    cache: &sigmaos_apt_cache::cache::Cache,
) -> HashSet<u32> {
    let mut out = HashSet::new();
    let path = cfg.find_file(
        "Dir::State::extended_states",
        "/var/lib/apt/extended_states",
    );
    let Ok(text) = std::fs::read_to_string(&path) else {
        return out;
    };
    for stanza in text.split("\n\n") {
        let reason: i64 = stanza_field(stanza, "Auto-Installed", true)
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        if reason <= 0 {
            continue;
        }
        let Some(name) = stanza_field(stanza, "Package", false) else {
            continue;
        };
        let arch = stanza_field(stanza, "Architecture", false)
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| "any".to_string());
        let grp = cache.find_grp(&name);
        if grp == 0 {
            continue;
        }
        let mut pkg = cache.grp_find_pkg(grp, &arch);
        if pkg == 0 || cache.pkg_versions(pkg).is_empty() {
            continue;
        }
        out.insert(pkg);
        if arch == "any" {
            while let Some(next) = {
                let n = cache.grp_next_pkg(grp, pkg);
                (n != 0).then_some(n)
            } {
                if !cache.pkg_versions(next).is_empty() {
                    out.insert(next);
                }
                pkg = next;
            }
        }
    }
    out
}

/// `SrcList->FindIndex`/`_system->FindIndex` + `Index->Describe(true)`
/// for a version's index file: sources.list Describe, the dpkg-status
/// path for the status "index", else `None` (upstream error path).
fn index_describe(
    cfg: &config::Config,
    cache: &sigmaos_apt_cache::cache::Cache,
    origins: &std::collections::HashMap<String, String>,
    pf: u32,
) -> Option<String> {
    let fname = cache.pf_file_name(pf)?;
    if let Some(d) = sigmaos_apt_cache::sources::describe(origins, fname) {
        return Some(d);
    }
    // debSystem::FindIndex — the dpkg status file describes as its
    // own path (pkgDebianIndexRealFile::Describe).
    let status = cfg.find_file("Dir::State::status", "/var/lib/dpkg/status");
    if fname == status {
        return Some(fname.to_string());
    }
    None
}

/// `DisplayRecordV2` — `pkgTagSection::Write` rewrite of the stanza
/// plus the translated `Description:` trailer. `volatile` selects the
/// `.deb` record path (synthetic VerFile: component `local-deb`, no
/// release, `APT-Sources` = the .deb path); `apt_candidate` is the
/// `Policy->GetCandidateVer` result precomputed by the caller.
#[allow(clippy::too_many_arguments)]
fn display_record_v2(
    resolver: &mut DepResolver,
    cfg: &config::Config,
    prefs: &sigmaos_apt_cache::preferences::Preferences,
    origins: &std::collections::HashMap<String, String>,
    auto: &HashSet<u32>,
    langs: &[String],
    ver: u32,
    vf_pf: u32,
    buf: &[u8],
    volatile: Option<&VolatileRec>,
    apt_candidate: bool,
    out: &mut impl Write,
) -> std::io::Result<bool> {
    let cache = resolver.cache;
    let show_full = cfg.find_b("APT::Cache::ShowFull", false);
    let cx = show_color(cfg);

    // Volatile stanzas end in a single '\n'; upstream's section view
    // still sees a record terminator, so append one for the tag scan.
    let owned_buf;
    let buf = if volatile.is_some() {
        owned_buf = [buf, b"\n"].concat();
        owned_buf.as_slice()
    } else {
        buf
    };

    // Index->Describe(true) for APT-Sources — volatile files describe
    // as their own (real) path.
    let source_index_file = match volatile {
        Some(rec) => rec.deb_path.clone(),
        None => {
            let pkg = cache.ver_parent_pkg(ver);
            let Some(d) = index_describe(cfg, cache, origins, vf_pf) else {
                eprintln!(
                    "E: Can not find indexfile for Package {} ({})",
                    cache.pkg_name(pkg).unwrap_or("?"),
                    cache.ver_str(ver).unwrap_or("")
                );
                return Ok(false);
            };
            d
        }
    };

    let Some((entries, _sentinel)) = parse_tag_section(buf) else {
        eprintln!("E: Internal Error, Unable to parse a package record");
        return Ok(false);
    };

    let installed_size = {
        let v = tag_find_ull(&entries, buf, b"Installed-Size");
        if v > 0 {
            format!("{}B", util::size_to_str(v as f64 * 1024.0))
        } else {
            "unknown".to_string()
        }
    };
    let package_size = {
        let v = tag_find_ull(&entries, buf, b"Size");
        if v > 0 {
            format!("{}B", util::size_to_str(v as f64))
        } else {
            "unknown".to_string()
        }
    };
    let manual_installed = if volatile.is_none() {
        let pkg = cache.ver_parent_pkg(ver);
        if cache.pkg_cur_ver(pkg) == ver {
            Some(if auto.contains(&pkg) { "no" } else { "yes" })
        } else {
            None
        }
    } else {
        None
    };

    let mut rw: Vec<RwTag> = Vec::new();
    if !show_full {
        for h in SUPPORTED_HASHES {
            rw.push(RwTag::remove(h));
        }
        rw.push(RwTag::remove("Filename"));
        rw.push(RwTag::remove("Multi-Arch"));
        rw.push(RwTag::remove("Conffiles"));
    }
    rw.push(RwTag::remove("Architecture"));
    rw.push(RwTag::remove("Description"));
    rw.push(RwTag::remove("Description-md5"));
    let pkg_full = match volatile {
        Some(rec) => {
            if rec.arch == "all" || rec.arch == "any" || rec.arch == cache.native_arch() {
                rec.name.clone()
            } else {
                format!("{}:{}", rec.name, rec.arch)
            }
        }
        None => pkg_fullname(cache, cache.ver_parent_pkg(ver)),
    };
    let pkg_name = color_wrap(&cx, &cx.package, pkg_full.as_bytes());
    rw.push(RwTag::rewrite(
        "Package",
        &String::from_utf8_lossy(&pkg_name),
    ));
    rw.push(RwTag::rewrite("Installed-Size", &installed_size));
    rw.push(RwTag::remove("Size"));
    rw.push(RwTag::rewrite("Download-Size", &package_size));
    if let Some(m) = manual_installed {
        rw.push(RwTag::rewrite("APT-Manual-Installed", m));
    }
    rw.push(RwTag::rewrite("APT-Sources", &source_index_file));
    if show_full {
        let pin = match volatile {
            Some(rec) => {
                prefs.volatile_priority(&rec.name, &rec.version, &rec.arch, cache.native_arch())
            }
            None => prefs.version_priority(cache, ver),
        };
        rw.push(RwTag::rewrite("APT-Pin", &pin.to_string()));
        if apt_candidate {
            rw.push(RwTag::rewrite("APT-Candidate", "yes"));
        }
        let rel = match volatile {
            // PkgFileIterator::RelStr with no ReleaseFile: component
            // `local-deb`, empty architecture → "a=local-deb".
            Some(_) => "a=local-deb".to_string(),
            None => {
                let r = pf_relstr(cache, vf_pf);
                if cache.pf_flags(vf_pf) & sigmaos_apt_cache::cache::flag::NOT_SOURCE != 0 {
                    String::new()
                } else {
                    r
                }
            }
        };
        if !rel.is_empty() {
            rw.push(RwTag::rewrite("APT-Release", &rel));
        }
    }

    tags_write(out, &entries, buf, &rw, &cx)?;

    // Description trailer — volatile records carry their description
    // in the stanza itself (desc file == the record).
    if volatile.is_some() {
        if stanza_has_field(buf, b"Description") {
            let stanza = String::from_utf8_lossy(buf);
            let long = record_long_desc(&stanza, langs);
            let head = color_wrap(&cx, &cx.field, b"Description: ");
            out.write_all(&head)?;
            out.write_all(long.as_bytes())?;
        }
    } else {
        let desc = translated_description(cache, langs, ver);
        if desc != 0 {
            if let Some(&(dpf, doff)) = cache.desc_files(desc).first() {
                if let Some(dbytes) = resolver.index_bytes(dpf) {
                    if let Some(dsec) = record_section(&dbytes, doff) {
                        let stanza = String::from_utf8_lossy(dsec);
                        let long = record_long_desc(&stanza, langs);
                        let head = color_wrap(&cx, &cx.field, b"Description: ");
                        out.write_all(&head)?;
                        out.write_all(long.as_bytes())?;
                    }
                }
            }
        }
    }
    out.write_all(b"\n\n")?;
    Ok(true)
}

/// `AddIfVolatile` path test — args starting with '/', or exactly
/// "."/".." or "./"/"../" prefixes, are file specs, not package names.
fn is_volatile_arg(s: &str) -> bool {
    let b = s.as_bytes();
    if b.first() == Some(&b'/') {
        return true;
    }
    if b.first() != Some(&b'.') {
        return false;
    }
    match b.get(1).copied() {
        None => true,
        Some(b'/') => true,
        Some(b'.') => matches!(b.get(2).copied(), None | Some(b'/')),
        _ => false,
    }
}

/// `apt-cache show` — `ShowPackage` + `DisplayRecordV1` port.
fn cmd_show(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let cfg = config::system_config();
    let all_versions = cfg.find_b("APT::Cache::AllVersions", true);
    let show_virtuals = cfg.find_b("APT::Cache::ShowVirtuals", false);
    let show_ver = cfg.find_i("APT::Cache::Show::Version", 1);
    let langs = util::get_languages(&cfg, false);
    // DisplayRecordV2 inputs, loaded lazily for Show::Version >= 2.
    let origins = if show_ver >= 2 {
        load_origin_map(o.sources_dir.as_ref())
    } else {
        std::collections::HashMap::new()
    };
    let auto = if show_ver >= 2 {
        load_auto_installed(&cfg, &cache)
    } else {
        HashSet::new()
    };

    // GetAllPackagesAsPseudo + AddIfVolatile: path-like args are
    // registered as volatile index files up front (upstream merges
    // them into the cache before name resolution).
    let native = cache.native_arch().to_string();
    let world = volatile_scan_args(&o.pos, &native, &cfg);
    // Upstream builds the policy lazily: GetDepCache runs up front
    // only for CANDIDATE selection (!AllVersions) or volatile `.deb`
    // args in ALL mode; `=candidate` vertags, TASK selectors and
    // DisplayRecordV2 (Show::Version >= 2) reach GetPolicy/GetDepCache
    // mid-run — pin files are read only then.
    let depcache_needed = !all_versions || !world.files.is_empty();
    let mut early_policy = depcache_needed;
    if !early_policy {
        let empty = sigmaos_apt_cache::preferences::Preferences::default();
        let mut probe = DepResolver::new(&cache, &cfg, &empty);
        probe.task_ok = false;
        probe.policy_ok = false;
        early_policy = o
            .pos
            .iter()
            .any(|a| !is_volatile_arg(a) && probe.arg_touches_policy(a));
    }
    // Owned (not borrowed from a PolicyBuild) so a deferred
    // DisplayRecordV2 build can replace it before the display
    // resolver is created.
    let mut prefs = sigmaos_apt_cache::preferences::Preferences::default();
    let mut policy_ok = true;
    let mut depcache_ok = false;
    if early_policy {
        let pb = build_policy(&cache, &o.prefs);
        policy_ok = pb.policy_ok;
        depcache_ok = pb.depcache_ok;
        prefs = pb.prefs;
    }
    // GetDepCache → BuildDepCache → BuildPolicy: any queued error
    // (bad pin files or volatile-record errors included) leaves no
    // depcache and ShowPackage bails before printing.
    if depcache_needed && !depcache_ok {
        return dispatch_exit(false);
    }

    let mut items: Vec<ShowItem> = Vec::new();
    let mut virt: Vec<VirtItem> = Vec::new();
    // Depcache candidate overrides (SetCandidateVersion) keyed by
    // (package name, arch), accumulated in argument order.
    let mut cand: HashMap<(String, String), u32> = HashMap::new();
    {
        let mut resolver = DepResolver::new(&cache, &cfg, &prefs);
        resolver.task_ok = depcache_ok;
        resolver.policy_ok = policy_ok;
        for arg in &o.pos {
            if is_volatile_arg(arg) {
                // ShowPackage volatile branch: FindPkg(arg) resolves the
                // self-provide; each providing version becomes the
                // package's candidate and joins the verset. `.changes`
                // args expand to one pseudo package per listed file.
                let fis: Vec<usize> = if let Some(fis) = world.changes_args.get(arg.as_str()) {
                    fis.clone()
                } else {
                    world
                        .by_provide
                        .get(arg.as_str())
                        .map(|&fi| vec![fi])
                        .unwrap_or_default()
                };
                for fi in fis {
                    let recs = world.files[fi].recs.clone();
                    for ri in recs {
                        let rec = &world.recs[ri as usize];
                        cand.insert((rec.name.clone(), rec.arch.clone()), ri);
                        items.push(ShowItem::Volatile(ri));
                    }
                }
                continue;
            }
            resolver.versions_from_arg_show(
                &mut items,
                &mut virt,
                arg,
                all_versions,
                &world,
                &mut cand,
            );
        }
    }

    if items.is_empty() && virt.is_empty() {
        // `_error->Error` — queued so earlier policy errors dump first.
        err::error("No packages found".to_string());
        return dispatch_exit(false);
    }
    // verset empty + virtuals non-empty: upstream emits only an
    // _error->Notice("No packages found"), which is silent by default.
    // (Virtuals print after the version records — see below.)

    // DisplayRecordV2 calls GetPolicy() on the first printed record —
    // the policy (and its pin files) is built only when there is
    // something to display, and a null policy aborts the command.
    if show_ver >= 2 && !items.is_empty() {
        if !early_policy {
            let pb = build_policy(&cache, &o.prefs);
            if !pb.policy_ok {
                return dispatch_exit(false);
            }
            prefs = pb.prefs;
            policy_ok = pb.policy_ok;
            depcache_ok = pb.depcache_ok;
        } else if !policy_ok {
            return dispatch_exit(false);
        }
    }

    let mut resolver = DepResolver::new(&cache, &cfg, &prefs);
    resolver.task_ok = depcache_ok;
    resolver.policy_ok = policy_ok;

    // Real package index for each (name, arch) key, for candidate
    // checks on volatile items.
    let real_for_key = |name: &str, arch: &str| -> Option<u32> {
        let grp = cache.find_grp(name);
        if grp == 0 {
            return None;
        }
        let p = cache.grp_find_pkg(grp, arch);
        (p != 0).then_some(p)
    };
    let entity_of = |item: ShowItem| -> (Option<u32>, Option<usize>, (String, String)) {
        match item {
            ShowItem::Ver(v) => {
                let p = cache.ver_parent_pkg(v);
                let name = cache.grp_name(cache.pkg_group(p)).unwrap_or("").to_string();
                let arch = cache.pkg_arch(p).unwrap_or("").to_string();
                let vp = world.by_key.get(&(name.clone(), arch.clone())).copied();
                (Some(p), vp, (name, arch))
            }
            ShowItem::Volatile(i) => {
                let rec = &world.recs[i as usize];
                let key = (rec.name.clone(), rec.arch.clone());
                let rp = real_for_key(&rec.name, &rec.arch);
                let vp = world.by_key.get(&key).copied();
                (rp, vp, key)
            }
        }
    };

    let stdout = std::io::stdout();
    let mut out = SigpipeWriter::new(std::io::BufWriter::new(stdout.lock()));
    for &item in &items {
        match item {
            ShowItem::Ver(ver) => {
                // LookupParser: first non-NotSource VerFile, else the
                // head VerFile.
                let vfs = cache.ver_files(ver);
                let vf = vfs
                    .iter()
                    .copied()
                    .find(|(pf, _)| {
                        cache.pf_flags(*pf) & sigmaos_apt_cache::cache::flag::NOT_SOURCE == 0
                    })
                    .or_else(|| vfs.first().copied());
                let Some((pf, off)) = vf else {
                    continue;
                };
                let Some(bytes) = resolver.index_bytes(pf) else {
                    return fail(format!(
                        "cannot read index file {}",
                        cache.pf_file_name(pf).unwrap_or("?")
                    ));
                };
                let Some(section) = record_section(&bytes, off) else {
                    return fail("Internal Error, Unable to parse a package record");
                };
                let (rp, vp, key) = entity_of(item);
                let apt_cand =
                    resolver.policy_candidate_merged(rp, vp, &world).as_ref() == Some(&item);
                let _ = key;
                if show_ver <= 1 {
                    match display_record_v1(&mut resolver, &langs, ver, pf, section, None, &mut out)
                    {
                        Ok(true) => {}
                        Ok(false) => return ExitCode::from(100),
                        Err(_) => return fail("failed writing output"),
                    }
                } else {
                    // DisplayRecordV2 calls GetDepCache when the
                    // record's version is the installed one —
                    // BuildDepCache fails when policy construction
                    // queued an error, aborting the command there
                    // (earlier records stay printed).
                    let parent = cache.ver_parent_pkg(ver);
                    if cache.pkg_cur_ver(parent) == ver && err::pending_error() {
                        return dispatch_exit(false);
                    }
                    match display_record_v2(
                        &mut resolver,
                        &cfg,
                        &prefs,
                        &origins,
                        &auto,
                        &langs,
                        ver,
                        pf,
                        section,
                        None,
                        apt_cand,
                        &mut out,
                    ) {
                        Ok(true) => {}
                        Ok(false) => return ExitCode::from(100),
                        Err(_) => return fail("failed writing output"),
                    }
                }
            }
            ShowItem::Volatile(ri) => {
                let rec = &world.recs[ri as usize];
                let (rp, vp, _key) = entity_of(item);
                let apt_cand =
                    resolver.policy_candidate_merged(rp, vp, &world).as_ref() == Some(&item);
                if show_ver <= 1 {
                    match display_record_v1(
                        &mut resolver,
                        &langs,
                        0,
                        0,
                        &rec.stanza,
                        Some(rec),
                        &mut out,
                    ) {
                        Ok(true) => {}
                        Ok(false) => return ExitCode::from(100),
                        Err(_) => return fail("failed writing output"),
                    }
                } else {
                    match display_record_v2(
                        &mut resolver,
                        &cfg,
                        &prefs,
                        &origins,
                        &auto,
                        &langs,
                        0,
                        0,
                        &rec.stanza,
                        Some(rec),
                        apt_cand,
                        &mut out,
                    ) {
                        Ok(true) => {}
                        Ok(false) => return ExitCode::from(100),
                        Err(_) => return fail("failed writing output"),
                    }
                }
            }
        }
    }
    // ShowVirtuals — upstream prints these after all version records.
    if show_virtuals {
        for v in &virt {
            match v {
                VirtItem::Real(p) => {
                    let _ = writeln!(out, "Package: {}", pkg_fullname(&cache, *p));
                }
                VirtItem::VolPkg(i) => {
                    let p = &world.pkgs[*i];
                    if p.arch == "all" || p.arch == "any" || p.arch == cache.native_arch() {
                        let _ = writeln!(out, "Package: {}", p.name);
                    } else {
                        let _ = writeln!(out, "Package: {}:{}", p.name, p.arch);
                    }
                }
            }
            let _ = writeln!(out, "State: not a real package (virtual)");
        }
    }
    if out.flush().is_err() {
        return fail("failed writing output");
    }
    // Queued `_error->Error`s (e.g. "Unsupported file") still let the
    // resolved packages print; the pending error forces exit 100 in
    // the dispatch tail.
    ExitCode::SUCCESS
}

/// `pkgTagSection::Write(File, NULL, {Remove Status, Remove
/// Config-Version})` — re-emit a stanza's fields in order, dropping
/// Status/Config-Version, normalizing "Name: value" spacing exactly
/// like apt's WriteTag.
fn emit_not_source_stanza(raw: &[u8], out: &mut impl std::io::Write) -> std::io::Result<()> {
    // Field start offsets: line 0 plus every line whose first byte is
    // not space/tab (continuation lines extend the previous value).
    let mut starts: Vec<usize> = Vec::new();
    let mut ls = 0usize;
    while ls < raw.len() {
        if !matches!(raw[ls], b' ' | b'\t') {
            starts.push(ls);
        }
        match raw[ls..].iter().position(|&b| b == b'\n') {
            Some(i) => ls += i + 1,
            None => break,
        }
    }
    for (i, &fs) in starts.iter().enumerate() {
        let fend = starts.get(i + 1).copied().unwrap_or(raw.len());
        // first line of the field
        let line_end = raw[fs..fend]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| fs + i)
            .unwrap_or(fend);
        let Some(colon) = raw[fs..line_end].iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &raw[fs..fs + colon];
        if name.eq_ignore_ascii_case(b"Status") || name.eq_ignore_ascii_case(b"Config-Version") {
            continue;
        }
        let vstart = fs + colon + 1;
        let mut vend = fend;
        while vend > vstart && is_space(raw[vend - 1]) {
            vend -= 1;
        }
        let value = &raw[vstart..vend];
        out.write_all(name)?;
        if value.is_empty() || is_space(value[0]) {
            out.write_all(b":")?;
        } else {
            out.write_all(b": ")?;
        }
        out.write_all(value)?;
        out.write_all(b"\n")?;
    }
    out.write_all(b"\n")
}

/// C++ iostream default formatting (`cout << double`) — 6 significant
/// digits, `%g`-style.
fn fmt_g6(v: f64) -> String {
    if v == 0.0 {
        return "0".to_string();
    }
    let exp = v.abs().log10().floor() as i32;
    let decimals = (5 - exp).max(0) as usize;
    let mut s = format!("{:.*}", decimals, v);
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    s
}

fn print_hash_stats(label: &str, h: &sigmaos_apt_cache::cache::HashTableStats) {
    println!("Total buckets in {label}: {}", h.buckets);
    println!("  Unused: {}", h.unused);
    println!("  Used: {}", h.used);
    println!("  Utilization: {}%", fmt_g6(h.utilization));
    println!("  Average entries: {}", fmt_g6(h.avg_entries));
    println!("  Longest: {}", h.longest);
    println!("  Shortest: {}", h.shortest);
}

/// Resolve a dotty-style package pattern to package indices — a port
/// of `CacheSetHelper::PackageFromPackageName`: `name`, `name:arch`
/// (with `all`/`native` mapping to APT::Architecture), arch specs via
/// ArchSpec, `*` arch globs matching every arch variant. Empty on no
/// match (caller reports the error like `canNotFindPkgName`).
fn pkgs_from_pkgname(
    cache: &sigmaos_apt_cache::cache::Cache,
    cfg: &config::Config,
    pattern: &str,
) -> Vec<u32> {
    let mut name = pattern.to_string();
    let mut arch = String::new();
    if let Some(pos) = name.rfind(':') {
        arch = name[pos + 1..].to_string();
        name.truncate(pos);
        if arch == "all" || arch == "native" {
            arch = cfg.find("APT::Architecture", "");
        }
    }
    let grp = cache.find_grp(&name);
    if grp == 0 {
        return Vec::new();
    }
    if arch.is_empty() {
        let archs = sigmaos_apt_cache::util::get_architectures(cfg);
        let barbarian: Vec<String> = cfg
            .find_vector("APT::BarbarianArchitectures", "", false)
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let p = cache.grp_find_preferred_pkg(grp, true, &archs, &barbarian);
        return if p == 0 { Vec::new() } else { vec![p] };
    }
    let spec = sigmaos_apt_cache::util::ArchSpec::new(cfg, &arch, true);
    let is_global = arch.contains('*');
    let mut out = Vec::new();
    let mut pkg = cache.grp_find_pkg(grp, "any");
    while pkg != 0 {
        if cache.pkg_arch(pkg).is_some_and(|a| spec.matches(a)) {
            out.push(pkg);
            if !is_global {
                break;
            }
        }
        pkg = cache.grp_next_pkg(grp, pkg);
    }
    out
}

/// `apt-cache dotty` — GraphViz digraph of the pkgCache dependency
/// graph. Port of cmdline/apt-cache.cc Dotty: a fixpoint pass marks
/// packages ToShow/ToShowNR/DoneNR/Done emitting critical-dep edges
/// (colored by dep type), then node shapes for finished packages.
/// Args: plain names, `name,` (group 0), `name^` (group 1 = show but
/// do not recurse); no args graphs the whole cache.
fn cmd_dotty(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let cfg = config::system_config();
    // States: None=0, ToShow=1, ToShowNR=2, DoneNR=3, Done=4.
    const NONE: u8 = 0;
    const TO_SHOW: u8 = 1;
    const TO_SHOW_NR: u8 = 2;
    const DONE_NR: u8 = 3;
    const DONE: u8 = 4;
    const FORCE_NR: u8 = 1;
    const SHAPES: [&str; 4] = ["hexagon", "triangle", "box", "diamond"];
    let given_only = cfg.find_b("APT::Cache::GivenOnly", false);
    let pkgs = cache.all_pkgs();
    let n = cache.package_count as usize;
    let mut show = vec![NONE; n];
    let mut flags = vec![0u8; n];
    let mut shape = vec![0u8; n];
    for &p in &pkgs {
        let id = cache.pkg_id(p) as usize;
        shape[id] = match (cache.pkg_has_versions(p), cache.pkg_has_provides(p)) {
            (false, false) => 0,
            (false, true) => 1,
            (true, false) => 2,
            (true, true) => 3,
        };
    }
    if o.pos.is_empty() {
        for &p in &pkgs {
            show[cache.pkg_id(p) as usize] = TO_SHOW;
        }
    } else {
        for arg in &o.pos {
            // PkgModifier postfixes, checked in order: "," -> group 0,
            // "^" -> group 1 (ForceNR).
            let mut group = 0u8;
            let mut stripped = arg.as_str();
            let mut modified = false;
            for (id, suffix) in [(0u8, ","), (1u8, "^")] {
                if stripped.ends_with(suffix) {
                    stripped = &stripped[..stripped.len() - suffix.len()];
                    group = id;
                    modified = true;
                    break;
                }
            }
            if modified {
                // A literal package named with the suffix wins and
                // reverts to the fallback group.
                let mut found = false;
                for p in pkgs_from_pkgname(&cache, &cfg, arg) {
                    show[cache.pkg_id(p) as usize] = TO_SHOW;
                    found = true;
                }
                if found {
                    continue;
                }
            }
            // Unresolvable names are a NOTICE-level error upstream —
            // silent by default, matching apt.
            for p in pkgs_from_pkgname(&cache, &cfg, stripped) {
                let id = cache.pkg_id(p) as usize;
                show[id] = TO_SHOW;
                if group == 1 {
                    flags[id] |= FORCE_NR;
                }
            }
        }
    }
    println!("digraph packages {{");
    println!("concentrate=true;");
    println!("size=\"30,40\";");
    let mut act = true;
    while act {
        act = false;
        for &pkg in &pkgs {
            let id = cache.pkg_id(pkg) as usize;
            if show[id] == NONE || show[id] >= DONE_NR {
                continue;
            }
            if show[id] == TO_SHOW_NR || flags[id] & FORCE_NR != 0 {
                // Pure provides and missing packages have no deps.
                show[id] = if shape[id] == 0 || shape[id] == 1 {
                    DONE
                } else {
                    DONE_NR
                };
            } else {
                show[id] = DONE;
            }
            act = true;
            if !cache.pkg_has_versions(pkg) || show[id] == DONE_NR {
                continue;
            }
            let ver = cache.pkg_first_version(pkg);
            for (_dep, dd) in cache.ver_deps(ver) {
                let d_type = cache.dd_type(dd);
                // IsNegative: Conflicts/Obsoletes/DpkgBreaks; critical
                // adds Depends/PreDepends (DepIterator::IsCritical).
                let is_negative = matches!(d_type, 5 | 7 | 8);
                if !(is_negative || matches!(d_type, 1 | 2)) {
                    continue;
                }
                let target = cache.dd_package(dd);
                let tid = cache.pkg_id(target) as usize;
                let op = cache.dd_compare_op(dd);
                let dver = cache.dd_version(dd);
                // Hit: any target version satisfies the constraint, or
                // any provide-version FAILS it (apt's inverted check).
                let mut hit = false;
                for v in cache.pkg_versions(target) {
                    if cache.check_dep(cache.ver_str(v).unwrap_or(""), op, dver) {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    for prv in cache.pkg_provides(target) {
                        if !cache.check_dep(cache.prv_provide_version(prv).unwrap_or(""), op, dver)
                        {
                            hit = true;
                            break;
                        }
                    }
                }
                let color = match d_type {
                    5 | 7 | 8 => "[color=springgreen];",
                    2 => "[color=blue];",
                    _ => ";",
                };
                println!(
                    "\"{}\" -> \"{}\"{}",
                    pkg_fullname(&cache, pkg),
                    pkg_fullname(&cache, target),
                    color
                );
                if show[tid] <= DONE_NR {
                    if !hit && is_negative {
                        // Unsatisfiable conflicts show the edge but do
                        // not recurse.
                        if show[tid] == NONE && show[tid] != TO_SHOW {
                            show[tid] = TO_SHOW_NR;
                        }
                    } else if given_only && show[tid] != TO_SHOW {
                        show[tid] = TO_SHOW_NR;
                    } else {
                        show[tid] = TO_SHOW;
                    }
                }
            }
        }
    }
    for &pkg in &pkgs {
        let id = cache.pkg_id(pkg) as usize;
        if show[id] < DONE_NR {
            continue;
        }
        let name = pkg_fullname(&cache, pkg);
        if show[id] == DONE_NR {
            println!(
                "\"{name}\" [color=orange,shape={}];",
                SHAPES[shape[id] as usize]
            );
        } else {
            println!("\"{name}\" [shape={}];", SHAPES[shape[id] as usize]);
        }
    }
    println!("}}");
    ExitCode::SUCCESS
}

/// `apt-cache xvcg` — XVcg port: same package-state machine as
/// `dotty`, emitting xvcg graph syntax (edge/node records, shapes
/// ellipse/triangle/box/rhomb).
fn cmd_xvcg(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let cfg = config::system_config();
    // States: None=0, ToShow=1, ToShowNR=2, DoneNR=3, Done=4.
    const NONE: u8 = 0;
    const TO_SHOW: u8 = 1;
    const TO_SHOW_NR: u8 = 2;
    const DONE_NR: u8 = 3;
    const DONE: u8 = 4;
    const FORCE_NR: u8 = 1;
    const SHAPES: [&str; 4] = ["ellipse", "triangle", "box", "rhomb"];
    let given_only = cfg.find_b("APT::Cache::GivenOnly", false);
    let pkgs = cache.all_pkgs();
    let n = cache.package_count as usize;
    let mut show = vec![NONE; n];
    let mut flags = vec![0u8; n];
    let mut shape = vec![0u8; n];
    for &p in &pkgs {
        let id = cache.pkg_id(p) as usize;
        shape[id] = match (cache.pkg_has_versions(p), cache.pkg_has_provides(p)) {
            (false, false) => 0,
            (false, true) => 1,
            (true, false) => 2,
            (true, true) => 3,
        };
    }
    if o.pos.is_empty() {
        for &p in &pkgs {
            show[cache.pkg_id(p) as usize] = TO_SHOW;
        }
    } else {
        for arg in &o.pos {
            // PkgModifier postfixes, checked in order: "," -> group 0,
            // "^" -> group 1 (ForceNR).
            let mut group = 0u8;
            let mut stripped = arg.as_str();
            let mut modified = false;
            for (id, suffix) in [(0u8, ","), (1u8, "^")] {
                if stripped.ends_with(suffix) {
                    stripped = &stripped[..stripped.len() - suffix.len()];
                    group = id;
                    modified = true;
                    break;
                }
            }
            if modified {
                // A literal package named with the suffix wins and
                // reverts to the fallback group.
                let mut found = false;
                for p in pkgs_from_pkgname(&cache, &cfg, arg) {
                    show[cache.pkg_id(p) as usize] = TO_SHOW;
                    found = true;
                }
                if found {
                    continue;
                }
            }
            // Unresolvable names are a NOTICE-level error upstream —
            // silent by default, matching apt.
            for p in pkgs_from_pkgname(&cache, &cfg, stripped) {
                let id = cache.pkg_id(p) as usize;
                show[id] = TO_SHOW;
                if group == 1 {
                    flags[id] |= FORCE_NR;
                }
            }
        }
    }
    println!("graph: {{ title: \"packages\"");
    println!("xmax: 700 ymax: 700 x: 30 y: 30");
    println!("layout_downfactor: 8");
    let mut act = true;
    while act {
        act = false;
        for &pkg in &pkgs {
            let id = cache.pkg_id(pkg) as usize;
            if show[id] == NONE || show[id] >= DONE_NR {
                continue;
            }
            if show[id] == TO_SHOW_NR || flags[id] & FORCE_NR != 0 {
                // Pure provides and missing packages have no deps.
                show[id] = if shape[id] == 0 || shape[id] == 1 {
                    DONE
                } else {
                    DONE_NR
                };
            } else {
                show[id] = DONE;
            }
            act = true;
            if !cache.pkg_has_versions(pkg) || show[id] == DONE_NR {
                continue;
            }
            let ver = cache.pkg_first_version(pkg);
            for (_dep, dd) in cache.ver_deps(ver) {
                let d_type = cache.dd_type(dd);
                // IsCritical: IsNegative or Depends/PreDepends.
                let is_negative = matches!(d_type, 5 | 7 | 8);
                if !(is_negative || matches!(d_type, 1 | 2)) {
                    continue;
                }
                let target = cache.dd_package(dd);
                let tid = cache.pkg_id(target) as usize;
                let op = cache.dd_compare_op(dd);
                let dver = cache.dd_version(dd);
                // Hit: any target version satisfies the constraint, or
                // any provide-version FAILS it (apt's inverted check).
                let mut hit = false;
                for v in cache.pkg_versions(target) {
                    if cache.check_dep(cache.ver_str(v).unwrap_or(""), op, dver) {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    for prv in cache.pkg_provides(target) {
                        if !cache.check_dep(cache.prv_provide_version(prv).unwrap_or(""), op, dver)
                        {
                            hit = true;
                            break;
                        }
                    }
                }
                print!(
                    "edge: {{ sourcename: \"{}\" targetname: \"{}\" class: 2 ",
                    pkg_fullname(&cache, pkg),
                    pkg_fullname(&cache, target)
                );
                if show[tid] <= DONE_NR {
                    if !hit && is_negative {
                        // Unsatisfiable conflicts show the edge but do
                        // not recurse.
                        if show[tid] == NONE && show[tid] != TO_SHOW {
                            show[tid] = TO_SHOW_NR;
                        }
                    } else if given_only && show[tid] != TO_SHOW {
                        show[tid] = TO_SHOW_NR;
                    } else {
                        show[tid] = TO_SHOW;
                    }
                }
                match d_type {
                    5 => println!("label: \"conflicts\" color: lightgreen }}"),
                    8 => println!("label: \"breaks\" color: lightgreen }}"),
                    7 => println!("label: \"obsoletes\" color: lightgreen }}"),
                    2 => println!("label: \"predepends\" color: blue }}"),
                    _ => println!("}}"),
                }
            }
        }
    }
    for &pkg in &pkgs {
        let id = cache.pkg_id(pkg) as usize;
        if show[id] < DONE_NR {
            continue;
        }
        let name = pkg_fullname(&cache, pkg);
        if show[id] == DONE_NR {
            println!(
                "node: {{ title: \"{name}\" label: \"{name}\" color: orange shape: {} }}",
                SHAPES[shape[id] as usize]
            );
        } else {
            println!(
                "node: {{ title: \"{name}\" label: \"{name}\" shape: {} }}",
                SHAPES[shape[id] as usize]
            );
        }
    }
    println!("}}");
    ExitCode::SUCCESS
}

/// `apt-cache dumpavail` — DumpAvail port: for every package with
/// versions emit the candidate version's stanza (the installed version
/// when there is no candidate), locality-sorted by (package file,
/// offset) and streamed from the index files. Stanzas from NotSource
/// files (e.g. dpkg status) are re-emitted with Status and
/// Config-Version removed, matching pkgTagSection::Write.
fn cmd_dumpavail(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    // DumpAvail() calls BuildPolicy() explicitly — it fails when
    // policy construction queued an error (e.g. bad pin files).
    let pb = build_policy(&cache, &o.prefs);
    if !pb.depcache_ok {
        return dispatch_exit(false);
    }
    let prefs = pb.prefs;
    let n = cache.package_count as usize;
    let mut vflist: Vec<Option<(u32, u64)>> = vec![None; n];
    for pkg in cache.all_pkgs() {
        if !cache.pkg_has_versions(pkg) {
            continue;
        }
        let mut v = get_candidate_ver(&cache, &prefs, pkg);
        if v == 0 {
            let cur = cache.pkg_cur_ver(pkg);
            if cur == 0 {
                continue;
            }
            v = cur;
        }
        let mut vf = first_non_notsource_vf(&cache, v);
        if vf.is_none() {
            // Emit something for the status file only when some
            // version of the package exists in a real index —
            // otherwise dselect would mark it obsolete.
            let any_indexed = cache
                .pkg_versions(pkg)
                .iter()
                .any(|cv| first_non_notsource_vf(&cache, *cv).is_some());
            if any_indexed {
                vf = cache.ver_files(v).into_iter().next();
            }
        }
        vflist[cache.pkg_id(pkg) as usize] = vf;
    }
    let mut entries: Vec<(u32, u64)> = vflist.into_iter().flatten().collect();
    entries.sort_unstable();
    let stdout = std::io::stdout();
    let mut out = SigpipeWriter::new(std::io::BufWriter::new(stdout.lock()));
    let mut i = 0usize;
    while i < entries.len() {
        let pf = entries[i].0;
        let name = cache.pf_file_name(pf).unwrap_or("");
        let bytes = match sigmaos_apt_cache::lists::decompress(std::path::Path::new(name)) {
            Ok(b) => b,
            Err(e) => return fail(format!("cannot read {name}: {e}")),
        };
        let not_source = cache.pf_flags(pf) & sigmaos_apt_cache::cache::flag::NOT_SOURCE != 0;
        let mut j = i;
        while j < entries.len() && entries[j].0 == pf {
            if let Some(raw) = raw_stanza(&bytes, entries[j].1) {
                if not_source {
                    if emit_not_source_stanza(raw, &mut out).is_err() {
                        return fail("failed writing stanza");
                    }
                } else if out
                    .write_all(raw)
                    .and_then(|()| out.write_all(b"\n\n"))
                    .is_err()
                {
                    return fail("failed writing stanza");
                }
            }
            j += 1;
        }
        i = j;
    }
    if out.flush().is_err() {
        return fail("failed writing output");
    }
    ExitCode::SUCCESS
}

/// `apt-cache stats` — Stats port over the decoded pkgcache.
fn cmd_stats(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if !o.pos.is_empty() {
        return fail("apt-cache stats does not take any arguments");
    }
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let st = cache.stats();
    use sigmaos_apt_cache::cache::*;
    use sigmaos_apt_cache::util::size_to_str;
    println!(
        "Total package names: {} ({})",
        st.group_count,
        size_to_str(st.group_count as f64 * GRP_SZ as f64)
    );
    println!(
        "Total package structures: {} ({})",
        st.package_count,
        size_to_str(st.package_count as f64 * PKG_SZ as f64)
    );
    println!("  Normal packages: {}", st.normal);
    println!("  Pure virtual packages: {}", st.pure_virtual);
    println!("  Single virtual packages: {}", st.single_virtual);
    println!("  Mixed virtual packages: {}", st.mixed_virtual);
    println!("  Missing: {}", st.missing);
    println!(
        "Total distinct source versions: {} ({})",
        st.source_version_count,
        size_to_str(st.source_version_count as f64 * SRCVER_SZ as f64)
    );
    println!(
        "Total distinct versions: {} ({})",
        st.version_count,
        size_to_str(st.version_count as f64 * (VER_SZ + EXTRA_SZ) as f64)
    );
    println!(
        "Total distinct descriptions: {} ({})",
        st.description_count,
        size_to_str(st.description_count as f64 * DESC_SZ as f64)
    );
    println!(
        "Total dependencies: {}/{} ({})",
        st.depends_count,
        st.depends_data_count,
        size_to_str(
            st.depends_count as f64 * DEP_SZ as f64
                + st.depends_data_count as f64 * DEPDATA_SZ as f64
        )
    );
    println!(
        "Total ver/file relations: {} ({})",
        st.ver_file_count,
        size_to_str(st.ver_file_count as f64 * VERFILE_SZ as f64)
    );
    println!(
        "Total Desc/File relations: {} ({})",
        st.desc_file_count,
        size_to_str(st.desc_file_count as f64 * DESCFILE_SZ as f64)
    );
    println!(
        "Total Provides mappings: {} ({})",
        st.provides_count,
        size_to_str(st.provides_count as f64 * PRV_SZ as f64)
    );
    println!(
        "Total globbed strings: {} ({})",
        st.globbed_strings,
        size_to_str(st.globbed_bytes as f64)
    );
    println!("Total slack space: {}", size_to_str(st.slack as f64));
    println!(
        "Total space accounted for: {}",
        size_to_str(st.total as f64)
    );
    print_hash_stats("PkgHashTable", &st.pkg_hash);
    print_hash_stats("GrpHashTable", &st.grp_hash);
    ExitCode::SUCCESS
}

/// pkgCache::PkgIterator::FullName(Pretty=true) — bare name for
/// all/any/native arch, `name:arch` otherwise.
fn pkg_fullname(cache: &sigmaos_apt_cache::cache::Cache, pkg: u32) -> String {
    let name = cache.pkg_name(pkg).unwrap_or("?");
    let arch = cache.pkg_arch(pkg).unwrap_or("");
    if arch == "all" || arch == "any" || arch == cache.native_arch() {
        name.to_string()
    } else {
        format!("{name}:{arch}")
    }
}

/// `apt-cache showpkg <pkg> [<pkg>...]` — DumpPackage port: version
/// table with index files, description languages, reverse deps,
/// dependencies, provides, and reverse provides.
fn cmd_showpkg(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch, pos) = (o.pkgcache, o.arch, o.pos);
    if pos.is_empty() {
        return usage_code();
    }
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    // PackageList::FromCommandLine resolves each arg via
    // PackageFromString (PACKAGENAME → TASK → FNMATCH → REGEX). Only
    // the TASK stage — and the unimplemented PATTERN stage — reaches
    // GetDepCache, so pin files are read lazily: exact names never
    // touch preferences at all.
    let cfg = config::system_config();
    let empty = sigmaos_apt_cache::preferences::Preferences::default();
    let mut probe = DepResolver::new(&cache, &cfg, &empty);
    probe.task_ok = false;
    probe.policy_ok = false;
    let mut need_policy = false;
    for name in &pos {
        let s1 = probe.packages_from_string_stage_probe(name, 1).pkgs;
        if (s1.is_empty() && is_task_pattern(name))
            || name.starts_with('?')
            || name.starts_with('~')
        {
            need_policy = true;
            break;
        }
    }
    let pb = if need_policy {
        Some(build_policy(&cache, &o.prefs))
    } else {
        None
    };
    let fallback = sigmaos_apt_cache::preferences::Preferences::default();
    let prefs = pb.as_ref().map_or(&fallback, |b| &b.prefs);
    let mut resolver = DepResolver::new(&cache, &cfg, prefs);
    resolver.task_ok = pb.as_ref().is_some_and(|b| b.depcache_ok);
    resolver.policy_ok = pb.as_ref().is_none_or(|b| b.policy_ok);
    for name in &pos {
        // apt's PackageList::FromCommandLine silently skips names
        // that match nothing.
        for pkg in resolver.packages_from_string(name).1 {
            println!("Package: {}", pkg_fullname(&cache, pkg));
            println!("Versions: ");
            for ver in cache.pkg_versions(pkg) {
                let vstr = cache.ver_str(ver).unwrap_or("");
                if vstr.is_empty() {
                    continue;
                }
                print!("{vstr}");
                for (pf, _off) in cache.ver_files(ver) {
                    print!(" ({})", cache.pf_file_name(pf).unwrap_or(""));
                }
                println!();
                for desc in cache.ver_descs(ver) {
                    println!(
                        " Description Language: {}",
                        cache.desc_lang(desc).unwrap_or("")
                    );
                    for (pf, _off) in cache.desc_files(desc) {
                        println!(
                            "                 File: {}",
                            cache.pf_file_name(pf).unwrap_or("")
                        );
                    }
                    println!(
                        "                  MD5: {}",
                        cache.desc_md5(desc).unwrap_or("")
                    );
                }
                println!();
            }
            println!();
            println!("Reverse Depends: ");
            for (dep, dd) in cache.pkg_rev_deps(pkg) {
                let parent_ver = cache.dep_parent_ver(dep);
                let parent_pkg = if parent_ver != 0 {
                    cache.ver_parent_pkg(parent_ver)
                } else {
                    0
                };
                let target_pkg = cache.dd_package(dd);
                print!(
                    "  {},{}",
                    pkg_fullname(&cache, parent_pkg),
                    pkg_fullname(&cache, target_pkg)
                );
                if let Some(tv) = cache.dd_version(dd) {
                    println!(" {tv}");
                } else {
                    println!();
                }
            }
            println!("Dependencies: ");
            for ver in cache.pkg_versions(pkg) {
                let vstr = cache.ver_str(ver).unwrap_or("");
                if vstr.is_empty() {
                    continue;
                }
                print!("{vstr} - ");
                for (_dep, dd) in cache.ver_deps(ver) {
                    print!(
                        "{} ({} {}) ",
                        pkg_fullname(&cache, cache.dd_package(dd)),
                        cache.dd_compare_op(dd),
                        cache.dd_version(dd).unwrap_or("(null)")
                    );
                }
                println!();
            }
            println!("Provides: ");
            for ver in cache.pkg_versions(pkg) {
                let vstr = cache.ver_str(ver).unwrap_or("");
                if vstr.is_empty() {
                    continue;
                }
                print!("{vstr} - ");
                for prv in cache.ver_provides(ver) {
                    print!(
                        "{} (= {}) ",
                        pkg_fullname(&cache, cache.prv_parent_pkg(prv)),
                        cache.prv_provide_version(prv).unwrap_or("")
                    );
                }
                println!();
            }
            println!("Reverse Provides: ");
            for prv in cache.pkg_provides(pkg) {
                let owner_ver = cache.prv_version(prv);
                let owner_pkg = if owner_ver != 0 {
                    cache.ver_parent_pkg(owner_ver)
                } else {
                    0
                };
                println!(
                    "{} {} (= {})",
                    pkg_fullname(&cache, owner_pkg),
                    cache.ver_str(owner_ver).unwrap_or(""),
                    cache.prv_provide_version(prv).unwrap_or("")
                );
            }
        }
    }
    ExitCode::SUCCESS
}

// ---- CommandLine::Parse port ---------------------------------------
//
// Faithful port of apt's `CommandLine`/`ParseCommandLine` for
// `apt-cache`: `GetCommand` picks the option set, `Parse` walks argv
// filling `FileList` and applying `Conf->Set` effects (config-file
// loads and sets replayed in argv order via `config::cli_*`), then the
// first `FileList` entry selects the dispatch handler.

/// `CommandLine::Args` flag kinds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OptKind {
    /// flags == 0 → boolean (with optional `=yes/no/...` sense).
    Bool,
    /// `HasArg` — requires a value (`--opt=v`, `--opt v`, `-ov`, `-o v`).
    HasArg,
    /// `IntLevel` — optional integer value, else increment.
    IntLevel,
    /// `ConfigFile` (`HasArg`) — `-c`/`--config-file`.
    ConfigFile,
    /// `ArbItem` (`HasArg`) — `-o`/`--option` `name=value`.
    ArbItem,
}

struct OptSpec {
    short: Option<char>,
    long: &'static str,
    kind: OptKind,
    /// Config key receiving `Conf->Set`; `""` for `-c`/`-o` which have
    /// no `ConfName` upstream.
    conf: &'static str,
}

const fn b(short: Option<char>, long: &'static str, conf: &'static str) -> OptSpec {
    OptSpec {
        short,
        long,
        kind: OptKind::Bool,
        conf,
    }
}
const fn h(short: Option<char>, long: &'static str, conf: &'static str) -> OptSpec {
    OptSpec {
        short,
        long,
        kind: OptKind::HasArg,
        conf,
    }
}
const fn il(short: Option<char>, long: &'static str, conf: &'static str) -> OptSpec {
    OptSpec {
        short,
        long,
        kind: OptKind::IntLevel,
        conf,
    }
}

/// `getCommandArgs(APT_CMD::APT_CACHE, Cmd)` — command-specific options
/// first, then the shared apt-cache options, then the general ones.
/// Upstream appends general options last so first match wins for the
/// duplicated `q`/`t` short options. `help` and a missing command get
/// general options only (no common block).
fn command_specs(cmd: Option<&str>) -> Vec<OptSpec> {
    let mut v: Vec<OptSpec> = Vec::new();
    let c = cmd.unwrap_or("");
    if !c.is_empty() && c != "help" {
        match c {
            // CmdMatches("depends", "rdepends")
            "depends" | "rdepends" => {
                v.push(b(Some('i'), "important", "APT::Cache::Important"));
                v.push(b(None, "installed", "APT::Cache::Installed"));
                v.push(b(None, "pre-depends", "APT::Cache::ShowPre-Depends"));
                v.push(b(None, "depends", "APT::Cache::ShowDepends"));
                v.push(b(None, "recommends", "APT::Cache::ShowRecommends"));
                v.push(b(None, "suggests", "APT::Cache::ShowSuggests"));
                v.push(b(None, "replaces", "APT::Cache::ShowReplaces"));
                v.push(b(None, "breaks", "APT::Cache::ShowBreaks"));
                v.push(b(None, "conflicts", "APT::Cache::ShowConflicts"));
                v.push(b(None, "enhances", "APT::Cache::ShowEnhances"));
                v.push(b(None, "recurse", "APT::Cache::RecurseDepends"));
                v.push(b(None, "implicit", "APT::Cache::ShowImplicit"));
            }
            // CmdMatches("search")
            "search" => {
                v.push(b(Some('n'), "names-only", "APT::Cache::NamesOnly"));
                v.push(b(Some('f'), "full", "APT::Cache::ShowFull"));
            }
            // CmdMatches("show") — "info" never reaches dispatch.
            "show" => {
                v.push(b(Some('a'), "all-versions", "APT::Cache::AllVersions"));
            }
            // CmdMatches("pkgnames")
            "pkgnames" => {
                v.push(b(None, "all-names", "APT::Cache::AllNames"));
            }
            // CmdMatches("unmet")
            "unmet" => {
                v.push(b(Some('i'), "important", "APT::Cache::Important"));
            }
            // CmdMatches("showsrc")
            "showsrc" => {
                v.push(b(None, "only-source", "APT::Cache::Only-Source"));
            }
            // gencaches/showpkg/stats/dump/dumpavail/showauto/
            // policy/madison take no command-specific options.
            _ => {}
        }
        // Shared apt-cache options (the upstream "FIXME" block).
        v.push(b(Some('g'), "generate", "APT::Cache::Generate"));
        v.push(h(Some('t'), "target-release", "APT::Default-Release"));
        v.push(h(Some('t'), "default-release", "APT::Default-Release"));
        v.push(h(Some('S'), "snapshot", "APT::Snapshot"));
        v.push(h(Some('p'), "pkg-cache", "Dir::Cache::pkgcache"));
        v.push(h(Some('s'), "src-cache", "Dir::Cache::srcpkgcache"));
        v.push(h(None, "with-source", "APT::Sources::With::"));
    }
    // General options — present for every command, `help`, and no
    // command at all.
    v.push(b(Some('h'), "help", "help"));
    v.push(b(Some('v'), "version", "version"));
    v.push(b(None, "color", "APT::Color"));
    v.push(il(Some('q'), "quiet", "quiet"));
    v.push(b(None, "audit", "APT::Audit"));
    v.push(il(Some('q'), "silent", "quiet"));
    v.push(OptSpec {
        short: Some('c'),
        long: "config-file",
        kind: OptKind::ConfigFile,
        conf: "",
    });
    v.push(OptSpec {
        short: Some('o'),
        long: "option",
        kind: OptKind::ArbItem,
        conf: "",
    });
    v.push(h(None, "cli-version", "APT::Version"));
    // SigmaOS extensions (not part of the upstream option set): kept
    // as HasArg/Bool options so they flow through the same `Conf->Set`
    // path and handlers read them from the config.
    v.push(h(None, "lists", "SigmaOS::Lists"));
    v.push(h(None, "pkgcache", "SigmaOS::Pkgcache"));
    v.push(h(None, "arch", "SigmaOS::Arch"));
    v.push(h(None, "apt-version", "SigmaOS::AptVersion"));
    // Repeatable — the trailing `::` makes each Set append a list item.
    v.push(h(None, "preferences", "SigmaOS::Preferences::"));
    v.push(b(None, "no-preferences", "SigmaOS::NoPreferences"));
    v.push(h(None, "sources", "SigmaOS::Sources"));
    v
}

/// `CommandLine::GetCommand` — the first non-dash argv token matching
/// a command name selects the option set; a `--` restricts matches to
/// before it or the token immediately after.
fn get_command(args: &[String]) -> Option<String> {
    const COMMANDS: &[&str] = &[
        "help",
        "gencaches",
        "showsrc",
        "showpkg",
        "stats",
        "dump",
        "dumpavail",
        "unmet",
        "search",
        "depends",
        "rdepends",
        "dotty",
        "xvcg",
        "show",
        "pkgnames",
        "showauto",
        "policy",
        "madison",
    ];
    if let Some(d) = args.iter().position(|a| a == "--") {
        for a in &args[..d] {
            if COMMANDS.contains(&a.as_str()) {
                return Some(a.clone());
            }
        }
        return args
            .get(d + 1)
            .filter(|a| COMMANDS.contains(&a.as_str()))
            .cloned();
    }
    args.iter()
        .find(|a| !a.starts_with('-') && COMMANDS.contains(&a.as_str()))
        .cloned()
}

/// `strtol`-full-string check used by `IntLevel` (leading whitespace
/// and sign allowed, entire remainder must be digits).
fn parse_int_level(s: &str) -> Option<i64> {
    let t = s.trim_start();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: i64 = digits.parse().ok()?;
    Some(if neg { -v } else { v })
}

/// `StringToBool` — 1 for true-ish, 0 for false-ish, `None` otherwise.
fn string_to_bool(s: &str) -> Option<i64> {
    if let Some(v) = parse_int_level(s) {
        if (0..=1).contains(&v) {
            return Some(v);
        }
    }
    let l = s.to_ascii_lowercase();
    match l.as_str() {
        "no" | "false" | "without" | "off" | "disable" => Some(0),
        "yes" | "true" | "with" | "on" | "enable" => Some(1),
        _ => None,
    }
}

/// `CommandLine::Parse` — walks argv filling `FileList` (returned
/// here) and applying `Conf->Set` effects via `config::cli_*`.
/// Reports the exact upstream diagnostics on bad options.
fn parse_command_line(args: &[String], specs: &[OptSpec]) -> Result<Vec<String>, ExitCode> {
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let argv_i = args[i].as_str();
        let tok = argv_i.as_bytes();
        // Non-option (including the empty string) is a file upstream.
        if tok.first() != Some(&b'-') {
            files.push(argv_i.to_string());
            i += 1;
            continue;
        }
        let opt = &argv_i[1..];
        // Double dash ends option processing; the rest are literal.
        if opt == "-" {
            i += 1;
            break;
        }
        if !opt.starts_with('-') {
            // Single-dash option cluster.
            let cluster = opt.as_bytes();
            let mut ci = 0usize;
            while ci < cluster.len() {
                let c = cluster[ci] as char;
                let Some(spec) = specs.iter().find(|s| s.short == Some(c)) else {
                    err::error(format!(
                        "Command line option '{c}' [from {argv_i}] is not understood in combination with the other options."
                    ));
                    return Err(ExitCode::from(100));
                };
                let opt_slice = &opt[ci..];
                match handle_opt(spec, opt_slice, argv_i, &mut i, args, false)? {
                    HandleFlow::NextChar => ci += 1,
                    HandleFlow::DoneToken => break,
                }
            }
            i += 1;
            continue;
        }
        // Long option: `--name`, `--name=value`, `--no-name`.
        let name_src = &opt[1..];
        let eq = name_src.find('=');
        let name_end = eq.unwrap_or(name_src.len());
        let name = &name_src[..name_end];
        let mut spec = specs.iter().find(|s| s.long.eq_ignore_ascii_case(name));
        let mut preceed = false;
        if spec.is_none() {
            // `--no-` fallback: first '-' inside the name part.
            if let Some(dash) = name.find('-') {
                let sub = &name[dash + 1..];
                spec = specs.iter().find(|s| s.long.eq_ignore_ascii_case(sub));
                if spec.is_none() && sub.len() != 1 {
                    err::error(format!(
                        "Command line option {argv_i} is not understood in combination with the other options"
                    ));
                    return Err(ExitCode::from(100));
                }
                if spec.is_none() {
                    let c = sub.as_bytes()[0] as char;
                    spec = specs.iter().find(|s| s.short == Some(c));
                    if spec.is_none() {
                        err::error(format!(
                            "Command line option {argv_i} is not understood in combination with the other options"
                        ));
                        return Err(ExitCode::from(100));
                    }
                }
                let s = spec.unwrap();
                if s.kind != OptKind::Bool {
                    err::error(format!("Command line option {argv_i} is not boolean"));
                    return Err(ExitCode::from(100));
                }
                preceed = true;
            } else {
                err::error(format!(
                    "Command line option {argv_i} is not understood in combination with the other options"
                ));
                return Err(ExitCode::from(100));
            }
        }
        let spec = spec.unwrap();
        // `OptEnd--`: HandleOpt sees the last name char (or the char
        // before `=`), so Opt[1] is '=' or the string end.
        let opt_slice = &name_src[name_end - 1..];
        handle_opt(spec, opt_slice, argv_i, &mut i, args, preceed)?;
        i += 1;
    }
    // Remaining argv after `--` are literal files.
    if i < args.len() {
        files.extend(args[i..].iter().cloned());
    }
    Ok(files)
}

enum HandleFlow {
    /// Short cluster: advance to the next character.
    NextChar,
    /// Consumed through end of token (`Opt += strlen(Opt)` upstream).
    DoneToken,
}

/// `CommandLine::HandleOpt` for one matched option. `opt` starts at
/// the option character (short cluster) or the last name character
/// (long option), mirroring upstream's pointer arithmetic.
fn handle_opt(
    spec: &OptSpec,
    opt: &str,
    argv_i: &str,
    i: &mut usize,
    args: &[String],
    preceed: bool,
) -> Result<HandleFlow, ExitCode> {
    let ob = opt.as_bytes();
    // Determine the tentative argument exactly like upstream.
    let mut argument: Option<&str> = None;
    let mut certain = false;
    let mut inci = 0usize;
    if ob.len() == 1 {
        // Opt[1] == 0 — value may be the next argv when it isn't an option.
        if *i + 1 < args.len() && !args[*i + 1].starts_with('-') {
            argument = Some(args[*i + 1].as_str());
        }
        inci = 1;
    } else if ob[1] == b'=' {
        certain = true;
        argument = Some(&opt[2..]);
    } else {
        argument = Some(&opt[1..]);
    }
    // The argv token upstream would report after `I += IncI`.
    let cur_argv = if inci == 1 {
        args.get(*i + 1).map(String::as_str).unwrap_or(argv_i)
    } else {
        argv_i
    };

    match spec.kind {
        OptKind::HasArg | OptKind::ConfigFile | OptKind::ArbItem => {
            let Some(arg) = argument else {
                err::error(format!("Option {argv_i} requires an argument."));
                return Err(ExitCode::from(100));
            };
            *i += inci;
            match spec.kind {
                OptKind::ConfigFile => {
                    // `ReadConfigFile` — unreadable file is a warning
                    // and fails the parse.
                    if std::fs::File::open(arg).is_err() {
                        let e = std::fs::File::open(arg).unwrap_err();
                        let errno = e.raw_os_error().unwrap_or(0);
                        let msg = e.to_string();
                        let strerror = msg
                            .rsplit_once(" (os error ")
                            .map(|(s, _)| s.to_string())
                            .unwrap_or(msg);
                        err::warning(format!("Unable to read {arg} - open ({errno}: {strerror})"));
                        return Err(ExitCode::from(100));
                    }
                    config::cli_config_file(arg);
                }
                OptKind::ArbItem => {
                    let Some((name, val)) = arg.split_once('=') else {
                        err::error(format!(
                            "Option {cur_argv}: Configuration item specification must have an =<val>."
                        ));
                        return Err(ExitCode::from(100));
                    };
                    config::cli_override(name, val);
                }
                _ => config::cli_override(spec.conf, arg),
            }
            Ok(HandleFlow::DoneToken)
        }
        OptKind::IntLevel => {
            if let Some(arg) = argument {
                if let Some(v) = parse_int_level(arg) {
                    *i += inci;
                    // `unsigned long Value = strtol(...)` — negatives
                    // wrap like the C++ conversion.
                    config::cli_override(spec.conf, &(v as u64).to_string());
                    return Ok(HandleFlow::DoneToken);
                }
                if certain {
                    err::error(format!(
                        "Option {argv_i} requires an integer argument, not '{arg}'"
                    ));
                    return Err(ExitCode::from(100));
                }
                // Not a number and not `=arg`: falls through to
                // increment without consuming the next argv.
            }
            let cur = config::system_config().find_i(spec.conf, 0) + 1;
            config::cli_override(spec.conf, &cur.to_string());
            Ok(HandleFlow::NextChar)
        }
        OptKind::Bool => {
            // Boolean sense loop: explicit `=sense`, attached sense,
            // space-separated sense, then `--no-` prefix extraction.
            let mut sense: Option<i64> = None;
            let mut arg = argument;
            let mut consumed = false;
            loop {
                if let Some(a) = arg {
                    if let Some(s) = string_to_bool(a) {
                        sense = Some(s);
                        // `Argument != Buffer` — a real argv argument
                        // is eaten (`Opt += strlen`, `I += IncI`).
                        consumed = true;
                        *i += inci;
                        break;
                    }
                    if certain {
                        err::error(format!("Sense {a} is not understood, try true or false."));
                        return Err(ExitCode::from(100));
                    }
                    arg = None;
                    continue;
                }
                if !preceed {
                    break;
                }
                // `--no-x`: extract the text between the dashes and the
                // next '-' as the sense ("no"/"yes"/...).
                if argv_i.len() >= 300 {
                    err::error(format!("Option '{argv_i}' is too long"));
                    return Err(ExitCode::from(100));
                }
                let j = argv_i.trim_start_matches('-');
                let Some(d) = j.find('-') else { break };
                let prefix = &j[..d];
                match string_to_bool(prefix) {
                    Some(s) => {
                        sense = Some(s);
                        break;
                    }
                    None => {
                        err::error(format!(
                            "Sense {prefix} is not understood, try true or false."
                        ));
                        return Err(ExitCode::from(100));
                    }
                }
            }
            let value = sense.unwrap_or(1).to_string();
            config::cli_override(spec.conf, &value);
            if consumed {
                Ok(HandleFlow::DoneToken)
            } else {
                Ok(HandleFlow::NextChar)
            }
        }
    }
}

/// `apt-cache showsrc <pkg> [<pkg>...]` — `ShowSrcPackage` port.
///
/// Reads the source list (`sources.list`/`sourceparts`/`APT::Sources::With`
/// via the config system, so `-o` overrides apply) and scans every
/// `Sources` index file live through `pkgSrcRecords` semantics — no
/// pkgcache involved, matching upstream.
fn cmd_showsrc(args: &[String]) -> ExitCode {
    use sigmaos_apt_cache::err::{self, MsgType};
    use sigmaos_apt_cache::srcrecords::SrcRecords;
    use std::io::Write as _;

    // `args` is `CmdL.FileList + 1` — options were consumed by
    // `parse_command_line` in `main`.
    let cfg = config::system_config();
    let mut returned = true;

    // pkgCacheFile::GetSourceList → BuildSourceList (skipped when the
    // command line already failed, like upstream's early exit(100)).
    let mut list = sigmaos_apt_cache::gensrc::SourceList::new();
    if returned && !list.read_main_list(&cfg) {
        err::error("The list of sources could not be read.".to_string());
        returned = false;
    }

    // pkgSrcRecords SrcRecs(*List) — ctor queues open-time errors.
    let mut recs = if returned {
        match SrcRecords::build(&list, &cfg) {
            Some(r) => Some(r),
            None => {
                returned = false;
                None
            }
        }
    } else {
        None
    };

    // `if (_error->PendingError()) return false;` — checked before the
    // deferred (read-time) errors are queued, like upstream where they
    // only surface during iteration.
    if returned && err::pending_error() {
        returned = false;
    }

    let mut found = false;
    if let Some(recs) = recs.as_mut() {
        let only_source_cfg = cfg.find_b("APT::Cache::Only-Source", false);
        let mut seen: HashSet<String> = HashSet::new();
        let mut out = SigpipeWriter::new(std::io::stdout().lock());
        for arg in args {
            // CommandLine already rejected unknown options; remaining
            // args are package names.
            let mut only_source = only_source_cfg;
            let mut name = arg.as_str();
            if let Some(n) = name.strip_prefix("src:") {
                only_source = true;
                name = n;
            }
            recs.restart();
            let mut found_this = false;
            while let Some(pi) = recs.find(name, false) {
                // SrcRecs.Find() matches binary names too; with
                // only_source the record is skipped unless its
                // Package() equals the query.
                if only_source && recs.package(pi) != name {
                    continue;
                }
                let record = recs.as_str(pi);
                let sha1str = sigmaos_apt_cache::srcrecords::sha1_hex(record);
                if seen.contains(&sha1str) {
                    continue;
                }
                sigmaos_apt_cache::srcrecords::write_record(&mut out, record);
                found = true;
                found_this = true;
                seen.insert(sha1str);
            }
            if !found_this {
                // apt reports this as a W: warning, not a hard error.
                err::warning(format!("Unable to locate package {arg}"));
            }
        }
        let _ = out.flush();
        if !found {
            err::notice("No packages found".to_string());
        }
    }

    // DispatchCommandLine tail: dump queued messages (threshold depends
    // on quiet/APT::Audit), exit 100 on failure or pending error.
    let errors = err::pending_error();
    if cfg.find_b("APT::Audit", false) {
        err::dump_errors(MsgType::Audit);
    } else if cfg.find_i("quiet", 0) > 0 {
        err::dump_errors(MsgType::Warning);
    } else {
        err::dump_errors(MsgType::Notice);
    }
    if !returned || errors {
        ExitCode::from(100)
    } else {
        ExitCode::SUCCESS
    }
}

// ---- depends / rdepends — ShowDepends port --------------------------

/// pkgCache::DepType in the C locale — note "PreDepends" has no hyphen
/// (the l10n string is not the deb822 field name).
const DEP_TYPE_APT: [&str; 10] = [
    "",
    "Depends",
    "PreDepends",
    "Suggests",
    "Recommends",
    "Conflicts",
    "Replaces",
    "Obsoletes",
    "Breaks",
    "Enhances",
];

/// Result of `VersionSet::FromCommandLine` + the virtual-package set —
/// a port of `CacheSetHelperVirtuals` state.
#[derive(Default)]
struct DepQuery {
    /// Versions to display — `APT::VersionList` is a `std::list`
    /// work-queue: `FromCommandLine` appends each argument's
    /// pkg-index-ordered candidate versions, recursion appends at the
    /// back, and `ShowDepends` pops from the front. Duplicates are
    /// preserved.
    vers: std::collections::VecDeque<u32>,
    /// Packages that produced no version (pure virtuals / failed
    /// selectors) — `helper.virtualPkgs`, a PackageSet ordered by
    /// package index, printed as `<name>` at the end.
    virtuals: std::collections::BTreeSet<u32>,
}

/// Outcome of one `PackageFrom*` selector stage.
#[derive(Default)]
struct StageOut {
    /// Upstream `PackageFrom*` return — true once the stage matched
    /// (for PATTERN even with zero matches; stages 1-4 imply non-empty).
    found: bool,
    pkgs: Vec<u32>,
    /// `canNotFind*` notice text when the stage ran and matched
    /// nothing (queued only when `ShowError` is set).
    notice: Option<String>,
}

/// Selector/matcher state for `depends`/`rdepends` argument
/// resolution — the `CacheSetHelperVirtuals` + `pkgVersionMatch` port.
struct DepResolver<'a> {
    cache: &'a sigmaos_apt_cache::cache::Cache,
    cfg: &'a config::Config,
    prefs: &'a sigmaos_apt_cache::preferences::Preferences,
    /// Decompressed index files keyed by pkgfile index (TASK selector).
    index_files: std::collections::HashMap<u32, Option<std::rc::Rc<Vec<u8>>>>,
    /// `GetDepCache()` would return non-null — gates the TASK stage
    /// (`PackageFromTask` returns false when the depcache failed to
    /// build, e.g. on pin-file errors) and `ParsePattern`'s
    /// `file->BuildDepCache()`.
    task_ok: bool,
    /// `GetPolicy()` would return non-null — gates candidate lookups
    /// (`getCandidateVer` yields no version when the policy is null,
    /// e.g. on an invalid `APT::Default-Release`).
    policy_ok: bool,
    /// Lazily-built read-only depcache for the PATTERN stage
    /// (`?automatic`/`?broken`/`?garbage`/`?phasing`/`?upgradable`).
    depcache: Option<Box<sigmaos_apt_cache::depcache::DepCache<'a>>>,
    /// `CacheSetHelper::ShowError` — depends/rdepends pass `helper(false)`
    /// upstream, suppressing every canNotFind* notice.
    show_pkg_errors: bool,
}

impl<'a> DepResolver<'a> {
    fn new(
        cache: &'a sigmaos_apt_cache::cache::Cache,
        cfg: &'a config::Config,
        prefs: &'a sigmaos_apt_cache::preferences::Preferences,
    ) -> Self {
        Self {
            cache,
            cfg,
            prefs,
            index_files: std::collections::HashMap::new(),
            task_ok: true,
            policy_ok: true,
            depcache: None,
            show_pkg_errors: true,
        }
    }

    /// `pkgCacheFile::BuildDepCache` — builds the read-only depcache
    /// once; `None` when `GetDepCache()` would be null (policy/pin
    /// errors). Mirrors upstream: `ParsePattern` calls it before
    /// parsing, so even `?true` requires a viable depcache.
    fn depcache(&mut self) -> Option<&sigmaos_apt_cache::depcache::DepCache<'a>> {
        if self.depcache.is_none() {
            if !self.task_ok {
                return None;
            }
            let auto = load_auto_installed(self.cfg, self.cache);
            self.depcache = Some(Box::new(sigmaos_apt_cache::depcache::DepCache::new(
                self.cache, self.cfg, self.prefs, &auto,
            )));
        }
        self.depcache.as_deref()
    }

    /// `CacheSetHelper::PackageFromPattern` — `Some(matches)` once the
    /// pattern parses (even with zero matches), `None` on parse
    /// failure or depcache-build failure.
    fn packages_from_pattern(&mut self, s: &str) -> Option<Vec<u32>> {
        let cache = self.cache;
        let cfg = self.cfg;
        let dc = self.depcache()?;
        let ctx = sigmaos_apt_cache::patterns::Ctx {
            cache,
            cfg,
            dc: Some(dc),
        };
        let matcher = sigmaos_apt_cache::patterns::parse_pattern(s, &ctx)?;
        let mut out = Vec::new();
        for pkg in cache.all_pkgs() {
            if matcher.eval_pkg(&ctx, pkg) {
                out.push(pkg);
            }
        }
        Some(out)
    }

    /// `getCandidateVer` gated on `GetPolicy()` — returns 0 (the
    /// upstream empty `VerIterator`) when the policy is null.
    fn cand_ver(&self, pkg: u32) -> u32 {
        if !self.policy_ok {
            return 0;
        }
        get_candidate_ver(self.cache, self.prefs, pkg)
    }

    /// `VersionContainerInterface::FromPackage` with the CANDIDATE
    /// selector used by ShowDepends — inserts the candidate version,
    /// or records the package as virtual when it has none.
    fn insert_candidate(&mut self, out: &mut DepQuery, pkg: u32) {
        let v = self.cand_ver(pkg);
        if v == 0 {
            out.virtuals.insert(pkg);
        } else {
            out.vers.push_back(v);
        }
    }

    /// Decompressed bytes of a pkgfile's index (memoized).
    fn index_bytes(&mut self, pf: u32) -> Option<std::rc::Rc<Vec<u8>>> {
        if !self.index_files.contains_key(&pf) {
            let bytes = self
                .cache
                .pf_file_name(pf)
                .and_then(|n| sigmaos_apt_cache::lists::decompress(std::path::Path::new(n)).ok())
                .map(std::rc::Rc::new);
            self.index_files.insert(pf, bytes);
        }
        self.index_files.get(&pf).cloned().flatten()
    }

    /// `PackageFromTask` — groups whose native-arch package's candidate
    /// version record matches `^Task:.*[, ]NAME([, ]|$)` (REG_NEWLINE,
    /// case-sensitive). `pattern` already has the `^` suffix stripped.
    /// `None` when the stage does not run (no depcache) or regcomp
    /// fails — the latter queues `Failed to compile task regexp` and
    /// returns before `canNotFindTask` upstream.
    fn packages_from_task(&mut self, pattern: &str, arch: &str) -> Option<Vec<u32>> {
        // PackageFromTask bails when GetDepCache() is null — before
        // the regexp is even compiled.
        if !self.task_ok {
            return None;
        }
        let re = format!("^Task:.*[, ]{pattern}([, ]|$)");
        // Upstream regcomp(REG_EXTENDED|REG_NOSUB|REG_NEWLINE) —
        // case-sensitive.
        let ere = match sigmaos_apt_cache::ere::Ere::compile(&re, false) {
            Ok(e) => e,
            Err(_) => {
                err::error("Failed to compile task regexp".to_string());
                return None;
            }
        };
        let mut out = Vec::new();
        for grp in self.cache.all_groups() {
            let pkg = self.cache.grp_find_pkg(grp, arch);
            if pkg == 0 {
                continue;
            }
            let ver = self.cand_ver(pkg);
            if ver == 0 {
                continue;
            }
            let Some((pf, off)) = self.cache.ver_files(ver).into_iter().next() else {
                continue;
            };
            let Some(bytes) = self.index_bytes(pf) else {
                continue;
            };
            let Some(raw) = raw_stanza(&bytes, off) else {
                continue;
            };
            let text = String::from_utf8_lossy(raw);
            if ere.is_match(
                &text,
                sigmaos_apt_cache::ere::EreOpts {
                    icase: false,
                    newline_anchors: true,
                },
            ) {
                out.push(pkg);
            }
        }
        Some(out)
    }

    /// `PackageFromFnmatch`/`PackageFromRegEx` shared shape: `APT::Cmd::
    /// Pattern-Only` and charset gates, `:arch` suffix split (unless the
    /// suffix itself is a pattern), group-name filter, arch-package
    /// resolution. `Some((pkgs, stripped_pattern))` once the stage runs
    /// (pkgs may be empty); `None` when upstream returns early.
    fn packages_from_glob(&self, pattern: &str, is_regex: bool) -> Option<(Vec<u32>, String)> {
        // APT::Cmd::Pattern-Only (Version::2.0::, on for modern apt).
        if self.cfg.find_b("APT::Cmd::Pattern-Only", false) {
            if is_regex {
                let b = pattern.as_bytes();
                if b.is_empty() || (b[0] != b'^' && b[b.len() - 1] != b'$') {
                    return None;
                }
            } else {
                // isfnmatch_strict — whitelist of plain pattern chars.
                const STRICT: &[u8] =
                    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.:*";
                if pattern.bytes().any(|c| !STRICT.contains(&c)) {
                    return None;
                }
            }
        }
        let meta: &[char] = if is_regex {
            &['.', '?', '+', '*', '|', '[', '^', '$']
        } else {
            &['.', '?', '*', '[', ']', '!']
        };
        if !pattern.chars().any(|c| meta.contains(&c)) {
            return None;
        }
        let mut pat = pattern.to_string();
        let mut arch = "native".to_string();
        let mut archfound = false;
        if let Some(pos) = pat.rfind(':') {
            let suffix = &pat[pos + 1..];
            arch = suffix.to_string();
            if !suffix.chars().any(|c| meta.contains(&c)) {
                pat.truncate(pos);
            } else {
                arch = "native".to_string();
            }
            archfound = true;
        }
        // `PackageNameMatchesRegEx` — regcomp(REG_EXTENDED|REG_ICASE|
        // REG_NOSUB) once; a failure queues `Regex compilation error`
        // and the matcher never matches (upstream pattern=NULL), but
        // the stage still runs and reports canNotFindRegEx.
        let ere = if is_regex {
            match sigmaos_apt_cache::ere::Ere::compile(&pat, true) {
                Ok(e) => Some(e),
                Err(msg) => {
                    err::error(format!("Regex compilation error - {msg}"));
                    None
                }
            }
        } else {
            None
        };
        let regex_dead = is_regex && ere.is_none();
        let archs = sigmaos_apt_cache::util::get_architectures(self.cfg);
        let barbarian: Vec<String> = self
            .cfg
            .find_vector("APT::BarbarianArchitectures", "", false)
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let mut out = Vec::new();
        for grp in self.cache.all_groups() {
            let gname = self.cache.grp_name(grp).unwrap_or("");
            let matched = if regex_dead {
                false
            } else if let Some(e) = &ere {
                e.is_match(
                    gname,
                    sigmaos_apt_cache::ere::EreOpts {
                        icase: true,
                        newline_anchors: false,
                    },
                )
            } else {
                sigmaos_apt_cache::util::fnmatch(&pat, gname)
            };
            if !matched {
                continue;
            }
            let mut pkg = self.cache.grp_find_pkg(grp, &arch);
            if pkg == 0 && !archfound {
                pkg = self
                    .cache
                    .grp_find_preferred_pkg(grp, true, &archs, &barbarian);
            }
            if pkg != 0 {
                out.push(pkg);
            }
        }
        Some((out, pat))
    }

    /// `CacheSetHelper::PackageFromString` — `(found, packages)`.
    /// First successful selector in PATTERN → PACKAGENAME → TASK →
    /// FNMATCH → REGEX order; `found` mirrors the upstream return
    /// (a parsed pattern with zero matches still counts as found).
    /// The whole chain runs inside the error stack: success reverts
    /// it, total failure merges it. Failed stages queue their
    /// `canNotFind*` notices (gated on `ShowError`).
    fn packages_from_string(&mut self, s: &str) -> (bool, Vec<u32>) {
        err::push_to_stack();
        if s.starts_with('?') || s.starts_with('~') {
            if let Some(v) = self.packages_from_pattern(s) {
                err::revert_to_stack();
                return (true, v);
            }
        }
        for stage in 1..=4u8 {
            let r = self.packages_from_string_stage(s, stage);
            if r.found {
                err::revert_to_stack();
                return (true, r.pkgs);
            }
            if self.show_pkg_errors {
                if let Some(n) = r.notice {
                    err::notice(n);
                }
            }
        }
        err::merge_with_stack();
        (false, Vec::new())
    }

    /// One `PackageFromString` selector stage: 1=PACKAGENAME,
    /// 2=TASK, 3=FNMATCH, 4=REGEX.
    fn packages_from_string_stage(&mut self, s: &str, stage: u8) -> StageOut {
        match stage {
            // PACKAGENAME — `canNotFindPkgName` queues
            // "Unable to locate package %s" (pkgstring = raw arg).
            1 => {
                let pkgs = pkgs_from_pkgname(self.cache, self.cfg, s);
                StageOut {
                    found: !pkgs.is_empty(),
                    notice: pkgs
                        .is_empty()
                        .then(|| format!("Unable to locate package {s}")),
                    pkgs,
                }
            }
            // TASK: optional :arch suffix, then a trailing '^'.
            2 => {
                let mut task = s.to_string();
                let mut arch = "native".to_string();
                if let Some(pos) = task.rfind(':') {
                    arch = task[pos + 1..].to_string();
                    task.truncate(pos);
                }
                if task.is_empty() || !task.ends_with('^') {
                    return StageOut::default();
                }
                task.pop();
                let Some(pkgs) = self.packages_from_task(&task, &arch) else {
                    return StageOut::default();
                };
                StageOut {
                    found: !pkgs.is_empty(),
                    notice: pkgs
                        .is_empty()
                        .then(|| format!("Couldn't find task '{task}'")),
                    pkgs,
                }
            }
            // FNMATCH then REGEX — canNotFind* reports the
            // arch-stripped pattern.
            3 | 4 => {
                let is_regex = stage == 4;
                let Some((pkgs, pat)) = self.packages_from_glob(s, is_regex) else {
                    return StageOut::default();
                };
                let kind = if is_regex { "regex" } else { "glob" };
                StageOut {
                    found: !pkgs.is_empty(),
                    notice: pkgs
                        .is_empty()
                        .then(|| format!("Couldn't find any package by {kind} '{pat}'")),
                    pkgs,
                }
            }
            _ => StageOut::default(),
        }
    }

    /// Stage probe for lazy-policy checks — discards any errors the
    /// stage queues (regex/task compile failures), matching upstream
    /// short-circuit probes that never reach compilation.
    fn packages_from_string_stage_probe(&mut self, s: &str, stage: u8) -> StageOut {
        err::push_to_stack();
        let r = self.packages_from_string_stage(s, stage);
        err::revert_to_stack();
        r
    }

    /// Stage probe that also returns the errors the stage queued —
    /// `unmet`'s phased resolution replays them only when the arg
    /// matches nothing (upstream MergeWithStack on total failure).
    fn packages_from_string_stage_capture(
        &mut self,
        s: &str,
        stage: u8,
    ) -> (StageOut, Vec<(err::MsgType, String)>) {
        err::push_to_stack();
        let r = self.packages_from_string_stage(s, stage);
        let msgs = err::revert_to_stack_capture();
        (r, msgs)
    }

    /// Would resolving `arg` (a `name[=ver|/rel|…]` selector) reach a
    /// code path that builds the policy upstream? True when the arg
    /// reaches the TASK stage (GetDepCache), when a `=candidate`
    /// vertag resolves at least one package (getCandidateVer →
    /// GetPolicy), or when it starts with `?`/`~` (PackageFromPattern
    /// builds the depcache before reporting no match). Used by `show`
    /// in ALL mode to decide whether pin files are read at all.
    /// Call on a resolver with `task_ok == false`.
    fn arg_touches_policy(&mut self, arg: &str) -> bool {
        let mut pkg = arg.to_string();
        let mut ver = String::new();
        let mut has_vertag = false;
        if let Some(pos) = pkg.rfind(['/', '=']) {
            ver = pkg[pos + 1..].to_string();
            pkg.truncate(pos);
            has_vertag = true;
        }
        let s1 = self.packages_from_string_stage_probe(&pkg, 1).pkgs;
        if s1.is_empty() && is_task_pattern(&pkg) {
            return true;
        }
        if pkg.starts_with('?') || pkg.starts_with('~') {
            return true;
        }
        if has_vertag && ver == "candidate" {
            if !s1.is_empty() {
                return true;
            }
            let s3 = self.packages_from_string_stage_probe(&pkg, 3).pkgs;
            if !s3.is_empty() {
                return true;
            }
            return !self
                .packages_from_string_stage_probe(&pkg, 4)
                .pkgs
                .is_empty();
        }
        false
    }

    /// `pkgVersionMatch::MatchVer` — case-insensitive prefix/equality.
    fn match_ver(&self, text: Option<&str>, pat: &str, prefix: bool) -> bool {
        let Some(text) = text else {
            return false;
        };
        if text.len() < pat.len() || (!prefix && text.len() != pat.len()) {
            return false;
        }
        text.get(..pat.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(pat))
    }

    /// `pkgVersionMatch::ExpressionMatches` — `/re/` ERE (icase) or
    /// fnmatch casefold.
    fn expr_matches(&self, pattern: &str, text: Option<&str>) -> bool {
        let Some(text) = text else {
            return false;
        };
        if pattern.len() >= 2 && pattern.starts_with('/') && pattern.ends_with('/') {
            return sigmaos_apt_cache::ere::expression_match(
                &pattern[1..pattern.len() - 1],
                text,
                sigmaos_apt_cache::ere::EreOpts {
                    icase: true,
                    newline_anchors: false,
                },
            );
        }
        sigmaos_apt_cache::util::fnmatch(pattern, text)
    }

    /// `pkgVersionMatch::Find` — first version (then self-provide)
    /// matching a `=version` or `/release` selector.
    fn version_match_find(&self, pkg: u32, data: &str, is_release: bool) -> Option<u32> {
        if !is_release {
            let (pat, prefix) = match data.strip_suffix('*') {
                Some(p) => (p, true),
                None => (data, false),
            };
            for ver in self.cache.pkg_versions(pkg) {
                let vs = self.cache.ver_str(ver).unwrap_or("");
                if self.match_ver(Some(vs), pat, prefix) || self.expr_matches(pat, Some(vs)) {
                    return Some(ver);
                }
            }
            // Self-provides with a matching provide-version.
            for prv in self.cache.pkg_provides(pkg) {
                let pv = self.cache.prv_provide_version(prv).unwrap_or("");
                if self.match_ver(Some(pv), pat, prefix) || self.expr_matches(pat, Some(pv)) {
                    return Some(self.cache.prv_version(prv));
                }
            }
            return None;
        }
        for ver in self.cache.pkg_versions(pkg) {
            for (pf, _) in self.cache.ver_files(ver) {
                if sigmaos_apt_cache::preferences::release_selector_match(self.cache, pf, data) {
                    return Some(ver);
                }
            }
        }
        None
    }

    /// `VersionContainerInterface::FromPackage` — CANDIDATE inserts the
    /// candidate version, ALL inserts the whole `VersionList` (head to
    /// tail); either records the package as virtual when it yields no
    /// version (`canNotGetVersion`/`canNotFindVersion`).
    fn insert_versions(&mut self, out: &mut DepQuery, pkg: u32, all: bool) {
        if all {
            let vers = self.cache.pkg_versions(pkg);
            if vers.is_empty() {
                out.virtuals.insert(pkg);
            }
            for v in vers {
                out.vers.push_back(v);
            }
        } else {
            self.insert_candidate(out, pkg);
        }
    }

    /// `VersionContainerInterface::FromString` — resolve one
    /// `name[=ver|/rel|=installed|=candidate|=newest]` argument into
    /// verset/virtuals. `all` selects the ALL vs CANDIDATE fallback.
    fn versions_from_arg(&mut self, out: &mut DepQuery, arg: &str, all: bool) {
        let mut pkg = arg.to_string();
        let mut ver = String::new();
        let mut ver_is_rel = false;
        let mut has_vertag = false;
        if let Some(pos) = pkg.rfind(['/', '=']) {
            ver = pkg[pos + 1..].to_string();
            ver_is_rel = pkg.as_bytes()[pos] == b'/';
            pkg.truncate(pos);
            has_vertag = true;
        }
        // PackageFrom(STRING) — errors are suppressed (helper ShowError
        // is false for ShowDepends).
        let mut pkgs = self.packages_from_string(&pkg).1;
        pkgs.sort_unstable();
        pkgs.dedup();
        for p in pkgs {
            if !has_vertag {
                self.insert_versions(out, p, all);
                continue;
            }
            let v = match ver.as_str() {
                "installed" => {
                    let c = self.cache.pkg_cur_ver(p);
                    (c != 0).then_some(c)
                }
                "candidate" => {
                    let c = self.cand_ver(p);
                    (c != 0).then_some(c)
                }
                "newest" => {
                    let c = self.cache.pkg_first_version(p);
                    (c != 0).then_some(c)
                }
                _ => self.version_match_find(p, &ver, ver_is_rel),
            };
            match v {
                Some(v) => {
                    out.vers.push_back(v);
                }
                None => {
                    out.virtuals.insert(p);
                }
            }
        }
    }

    // ---- volatile (.deb) aware resolution for `show` ----

    /// `pkgVersionMatch`-equivalent check for one merged item.
    fn show_item_matches(
        &self,
        item: ShowItem,
        vols: &VolatileWorld,
        data: &str,
        is_rel: bool,
    ) -> bool {
        match item {
            ShowItem::Ver(v) => {
                if !is_rel {
                    let (pat, prefix) = match data.strip_suffix('*') {
                        Some(p) => (p, true),
                        None => (data, false),
                    };
                    let vs = self.cache.ver_str(v).unwrap_or("");
                    self.match_ver(Some(vs), pat, prefix) || self.expr_matches(pat, Some(vs))
                } else {
                    self.cache.ver_files(v).iter().any(|&(pf, _)| {
                        sigmaos_apt_cache::preferences::release_selector_match(self.cache, pf, data)
                    })
                }
            }
            ShowItem::Volatile(i) => {
                let rec = &vols.recs[i as usize];
                if !is_rel {
                    let (pat, prefix) = match data.strip_suffix('*') {
                        Some(p) => (p, true),
                        None => (data, false),
                    };
                    self.match_ver(Some(&rec.version), pat, prefix)
                        || self.expr_matches(pat, Some(&rec.version))
                } else {
                    sigmaos_apt_cache::preferences::release_selector_match_volatile(data)
                }
            }
        }
    }

    /// Merged `VersionList` for one `(real pkg, volatile pkg)` entity —
    /// real versions then volatile records, stable-sorted descending
    /// by Debian version (real entries win exact ties, matching the
    /// cache's index order).
    fn merged_versions(
        &self,
        real: Option<u32>,
        vol: Option<usize>,
        vols: &VolatileWorld,
    ) -> Vec<ShowItem> {
        let mut items: Vec<ShowItem> = Vec::new();
        if let Some(p) = real {
            items.extend(self.cache.pkg_versions(p).into_iter().map(ShowItem::Ver));
        }
        if let Some(i) = vol {
            let mut vs: Vec<u32> = vols.pkgs[i].vers.clone();
            vs.sort_by(|&a, &b| {
                sigmaos_apt_cache::debian_version_cmp(
                    &vols.recs[b as usize].version,
                    &vols.recs[a as usize].version,
                )
                .unwrap_or(std::cmp::Ordering::Equal)
            });
            items.extend(vs.into_iter().map(ShowItem::Volatile));
        }
        items.sort_by(|a, b| {
            let (va, vb) = (
                self.show_item_version(*a, vols),
                self.show_item_version(*b, vols),
            );
            sigmaos_apt_cache::debian_version_cmp(&vb, &va).unwrap_or(std::cmp::Ordering::Equal)
        });
        items
    }

    fn show_item_version(&self, item: ShowItem, vols: &VolatileWorld) -> String {
        match item {
            ShowItem::Ver(v) => self.cache.ver_str(v).unwrap_or("").to_string(),
            ShowItem::Volatile(i) => vols.recs[i as usize].version.clone(),
        }
    }

    /// `pkgPolicy::GetCandidateVer` over the merged version list:
    /// first version (in descending order) with strictly-maximal pin
    /// priority, with the installed-version downgrade guard. Ignores
    /// depcache candidate overrides (`SetCandidateVersion`).
    fn policy_candidate_merged(
        &self,
        real: Option<u32>,
        vol: Option<usize>,
        vols: &VolatileWorld,
    ) -> Option<ShowItem> {
        let native = self.cache.native_arch().to_string();
        let cur = real.map(|p| self.cache.pkg_cur_ver(p)).unwrap_or(0);
        let cur_str = if cur != 0 {
            self.cache
                .ver_str(cur)
                .map(|s| s.to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let mut best: Option<ShowItem> = None;
        let mut best_prio = -1i32;
        for item in self.merged_versions(real, vol, vols) {
            let (prio, vs) = match item {
                ShowItem::Ver(v) => (
                    self.prefs.version_priority(self.cache, v),
                    self.cache.ver_str(v).unwrap_or("").to_string(),
                ),
                ShowItem::Volatile(i) => {
                    let r = &vols.recs[i as usize];
                    (
                        self.prefs
                            .volatile_priority(&r.name, &r.version, &r.arch, &native),
                        r.version.clone(),
                    )
                }
            };
            if prio == 0 || prio <= best_prio {
                continue;
            }
            if cur != 0 && prio < 1000 {
                let older = matches!(
                    sigmaos_apt_cache::debian_version_cmp(&vs, &cur_str),
                    Some(std::cmp::Ordering::Less)
                );
                if older {
                    continue;
                }
            }
            best_prio = prio;
            best = Some(item);
        }
        best
    }

    /// Depcache candidate for verset selection: the
    /// `SetCandidateVersion` override when present, else the policy
    /// candidate over the merged list.
    fn merged_candidate(
        &self,
        real: Option<u32>,
        vol: Option<usize>,
        vols: &VolatileWorld,
        key: &(String, String),
        cand: &HashMap<(String, String), u32>,
    ) -> Option<ShowItem> {
        if let Some(&ri) = cand.get(key) {
            return Some(ShowItem::Volatile(ri));
        }
        self.policy_candidate_merged(real, vol, vols)
    }

    /// `versions_from_arg` for `show` — volatile-aware variant emitting
    /// `ShowItem`s. `cand` carries the depcache candidate overrides
    /// (`SetCandidateVersion`) accumulated in argument order.
    fn versions_from_arg_show(
        &mut self,
        out: &mut Vec<ShowItem>,
        virt: &mut Vec<VirtItem>,
        arg: &str,
        all: bool,
        vols: &VolatileWorld,
        cand: &mut HashMap<(String, String), u32>,
    ) {
        let mut pkg = arg.to_string();
        let mut ver = String::new();
        let mut ver_is_rel = false;
        let mut has_vertag = false;
        if let Some(pos) = pkg.rfind(['/', '=']) {
            ver = pkg[pos + 1..].to_string();
            ver_is_rel = pkg.as_bytes()[pos] == b'/';
            pkg.truncate(pos);
            has_vertag = true;
        }
        // PackageFromString stages over real+volatile packages.
        // PATTERN (`?`/`~`) matches only real cache records — volatile
        // `.deb`s are not in the pkgcache. The whole chain runs inside
        // the error stack like upstream PackageFromString.
        err::push_to_stack();
        let mut real: Vec<u32> = Vec::new();
        let mut vol: Vec<usize> = Vec::new();
        let mut stage_found = false;
        if pkg.starts_with('?') || pkg.starts_with('~') {
            if let Some(v) = self.packages_from_pattern(&pkg) {
                real = v;
                stage_found = true;
            }
        }
        if !stage_found {
            for stage in 1..=4u8 {
                let r = self.packages_from_string_stage(&pkg, stage);
                real = r.pkgs;
                vol = volatile_packages_from_string_stage(vols, self.cache, self.cfg, &pkg, stage);
                real.sort_unstable();
                real.dedup();
                vol.sort_unstable();
                vol.dedup();
                if !real.is_empty() || !vol.is_empty() {
                    stage_found = true;
                    break;
                }
                if self.show_pkg_errors {
                    if let Some(n) = r.notice {
                        err::notice(n);
                    }
                }
            }
        }
        // The local PackageSet is a std::set<PkgIterator> — package
        // index order, deduplicated, regardless of which stage hit.
        real.sort_unstable();
        real.dedup();
        vol.sort_unstable();
        vol.dedup();
        if stage_found {
            err::revert_to_stack();
        } else {
            err::merge_with_stack();
        }
        // Entities: real packages (index order) claim the volatile
        // package sharing their (name, arch); remaining volatile
        // packages follow in creation order (their cache indices are
        // all higher than any real package's).
        let mut claimed = vec![false; vols.pkgs.len()];
        let mut entities: Vec<(Option<u32>, Option<usize>)> = Vec::new();
        for &p in &real {
            let name = self
                .cache
                .grp_name(self.cache.pkg_group(p))
                .unwrap_or("")
                .to_string();
            let arch = self.cache.pkg_arch(p).unwrap_or("").to_string();
            let vp = vols.by_key.get(&(name, arch)).copied();
            if let Some(i) = vp {
                claimed[i] = true;
            }
            entities.push((Some(p), vp));
        }
        for &i in &vol {
            if !claimed[i] {
                entities.push((None, Some(i)));
            }
        }
        for (rp, vp) in entities {
            let (name, arch) = match (rp, vp) {
                (Some(p), _) => (
                    self.cache
                        .grp_name(self.cache.pkg_group(p))
                        .unwrap_or("")
                        .to_string(),
                    self.cache.pkg_arch(p).unwrap_or("").to_string(),
                ),
                (None, Some(i)) => (vols.pkgs[i].name.clone(), vols.pkgs[i].arch.clone()),
                (None, None) => continue,
            };
            let key = (name, arch);
            if !has_vertag {
                if all {
                    let vers = self.merged_versions(rp, vp, vols);
                    if vers.is_empty() {
                        // Versionless package (virtual) — upstream's
                        // FromPackage ALL inserts it into virtualPkgs.
                        let v = match rp {
                            Some(p) => VirtItem::Real(p),
                            None => VirtItem::VolPkg(vp.unwrap()),
                        };
                        if !virt.contains(&v) {
                            virt.push(v);
                        }
                    } else {
                        out.extend(vers);
                    }
                } else if let Some(item) = self.merged_candidate(rp, vp, vols, &key, cand) {
                    out.push(item);
                } else {
                    let v = match rp {
                        Some(p) => VirtItem::Real(p),
                        None => VirtItem::VolPkg(vp.unwrap()),
                    };
                    if !virt.contains(&v) {
                        virt.push(v);
                    }
                }
                continue;
            }
            // Version selectors.
            let item = match ver.as_str() {
                "installed" => rp.and_then(|p| {
                    let c = self.cache.pkg_cur_ver(p);
                    (c != 0).then_some(ShowItem::Ver(c))
                }),
                "candidate" => self.merged_candidate(rp, vp, vols, &key, cand),
                "newest" => self.merged_versions(rp, vp, vols).into_iter().next(),
                _ => {
                    // pkgVersionMatch::Find — version pass over the
                    // merged list, then self-provides (real pkgs only).
                    let merged = self.merged_versions(rp, vp, vols);
                    let mut found = merged
                        .iter()
                        .copied()
                        .find(|&it| self.show_item_matches(it, vols, &ver, ver_is_rel));
                    if found.is_none() {
                        if let Some(p) = rp {
                            let (pat, prefix) = match ver.strip_suffix('*') {
                                Some(pp) => (pp, true),
                                None => (ver.as_str(), false),
                            };
                            if !ver_is_rel {
                                for prv in self.cache.pkg_provides(p) {
                                    let pv = self.cache.prv_provide_version(prv).unwrap_or("");
                                    if self.match_ver(Some(pv), pat, prefix)
                                        || self.expr_matches(pat, Some(pv))
                                    {
                                        found = Some(ShowItem::Ver(self.cache.prv_version(prv)));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    found
                }
            };
            match item {
                Some(it) => out.push(it),
                None => {
                    let v = match rp {
                        Some(p) => VirtItem::Real(p),
                        None => VirtItem::VolPkg(vp.unwrap()),
                    };
                    if !virt.contains(&v) {
                        virt.push(v);
                    }
                }
            }
        }
    }
}

/// `volatile_packages_from_string` stage equivalents over
/// `VolatileWorld` — volatile packages live in the merged cache, so
/// they participate in PACKAGENAME/FNMATCH/REGEX like real groups
/// (TASK membership does not apply).
fn volatile_packages_from_string_stage(
    vols: &VolatileWorld,
    cache: &sigmaos_apt_cache::cache::Cache,
    cfg: &config::Config,
    s: &str,
    stage: u8,
) -> Vec<usize> {
    if vols.pkgs.is_empty() {
        return Vec::new();
    }
    let native = cache.native_arch().to_string();
    match stage {
        // PACKAGENAME — `pkgs_from_pkgname` on (name, arch) keys.
        1 => {
            let mut name = s.to_string();
            let mut arch = String::new();
            if let Some(pos) = name.rfind(':') {
                arch = name[pos + 1..].to_string();
                name.truncate(pos);
                if arch == "all" || arch == "native" {
                    arch = cfg.find("APT::Architecture", "");
                }
            }
            let matches: Vec<usize> = vols
                .pkgs
                .iter()
                .enumerate()
                .filter(|(_, p)| p.name == name)
                .map(|(i, _)| i)
                .collect();
            if matches.is_empty() {
                return Vec::new();
            }
            if arch.is_empty() {
                // FindPreferredPkg: native arch first, else first.
                return vec![matches
                    .iter()
                    .copied()
                    .find(|&i| vols.pkgs[i].arch == native)
                    .unwrap_or(matches[0])];
            }
            let spec = sigmaos_apt_cache::util::ArchSpec::new(cfg, &arch, true);
            let is_global = arch.contains('*');
            let mut out = Vec::new();
            for i in matches {
                if !vols.pkgs[i].arch.is_empty() && spec.matches(&vols.pkgs[i].arch) {
                    out.push(i);
                    if !is_global {
                        break;
                    }
                }
            }
            out
        }
        // FNMATCH / REGEX — `packages_from_glob` tail on group names.
        3 | 4 => {
            let is_regex = stage == 4;
            // Same APT::Cmd::Pattern-Only gates as the real stage.
            if cfg.find_b("APT::Cmd::Pattern-Only", false) {
                if is_regex {
                    let b = s.as_bytes();
                    if b.is_empty() || (b[0] != b'^' && b[b.len() - 1] != b'$') {
                        return Vec::new();
                    }
                } else {
                    const STRICT: &[u8] =
                        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.:*";
                    if s.bytes().any(|c| !STRICT.contains(&c)) {
                        return Vec::new();
                    }
                }
            }
            let meta: &[char] = if is_regex {
                &['.', '?', '+', '*', '|', '[', '^', '$']
            } else {
                &['.', '?', '*', '[', ']', '!']
            };
            let mut pat = s.to_string();
            if !pat.chars().any(|c| meta.contains(&c)) {
                return Vec::new();
            }
            let mut arch = "native".to_string();
            let mut archfound = false;
            if let Some(pos) = pat.rfind(':') {
                let suffix = &pat[pos + 1..];
                arch = suffix.to_string();
                if !suffix.chars().any(|c| meta.contains(&c)) {
                    pat.truncate(pos);
                } else {
                    arch = "native".to_string();
                }
                archfound = true;
            }
            // The real-package stage already queued any regcomp
            // error; a failed compile yields no volatile matches.
            let ere = if is_regex {
                sigmaos_apt_cache::ere::Ere::compile(&pat, true).ok()
            } else {
                None
            };
            if is_regex && ere.is_none() {
                return Vec::new();
            }
            // Name-matched volatile packages, deduped to one pkg per
            // group name like grp_find_pkg does.
            let mut by_name: Vec<(String, Vec<usize>)> = Vec::new();
            for (i, p) in vols.pkgs.iter().enumerate() {
                let matched = if let Some(e) = &ere {
                    e.is_match(
                        &p.name,
                        sigmaos_apt_cache::ere::EreOpts {
                            icase: true,
                            newline_anchors: false,
                        },
                    )
                } else {
                    sigmaos_apt_cache::util::fnmatch(&pat, &p.name)
                };
                if !matched {
                    continue;
                }
                match by_name.iter_mut().find(|(n, _)| *n == p.name) {
                    Some((_, v)) => v.push(i),
                    None => by_name.push((p.name.clone(), vec![i])),
                }
            }
            let resolved = if arch == "native" || arch == "all" {
                native.clone()
            } else {
                arch.clone()
            };
            let mut out = Vec::new();
            for (_, idxs) in by_name {
                let pick = if archfound {
                    idxs.iter()
                        .copied()
                        .find(|&i| vols.pkgs[i].arch == resolved)
                } else {
                    idxs.iter()
                        .copied()
                        .find(|&i| vols.pkgs[i].arch == native)
                        .or_else(|| idxs.first().copied())
                };
                if let Some(i) = pick {
                    out.push(i);
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// `pkgPrioSortList` comparator — Essential/Important-flagged packages
/// sort last, then higher `Version::Priority` first, then package name.
fn prio_compare(cache: &sigmaos_apt_cache::cache::Cache, a: u32, b: u32) -> std::cmp::Ordering {
    use sigmaos_apt_cache::cache::{PKG_FLAG_ESSENTIAL, PKG_FLAG_IMPORTANT};
    let (pa, pb) = (cache.ver_parent_pkg(a), cache.ver_parent_pkg(b));
    let (fa, fb) = (cache.pkg_flags(pa), cache.pkg_flags(pb));
    let (ea, eb) = (fa & PKG_FLAG_ESSENTIAL != 0, fb & PKG_FLAG_ESSENTIAL != 0);
    if ea != eb {
        return if ea {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Less
        };
    }
    let (ia, ib) = (fa & PKG_FLAG_IMPORTANT != 0, fb & PKG_FLAG_IMPORTANT != 0);
    if ia != ib {
        return if ia {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Less
        };
    }
    let (pra, prb) = (cache.ver_priority(a), cache.ver_priority(b));
    if pra != prb {
        return prb.cmp(&pra);
    }
    cache
        .pkg_name(pa)
        .unwrap_or("")
        .cmp(cache.pkg_name(pb).unwrap_or(""))
}

// --- apt-cache search (private-search.cc Search port) --------------------

/// `isspace_ascii` — C locale whitespace.
fn is_isspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `pkgTagSection::FindS`/`FindInternal` — locate `key:` (key match is
/// case-sensitive for known keys like `Description`, case-insensitive
/// for extension keys like `Description-en`, per apt's BetaHash +
/// strncasecmp path) and return the raw field value: leading
/// whitespace after the colon is skipped (crossing newlines only when
/// followed by a space), continuation lines keep their interior
/// whitespace verbatim, and only the value's trailing whitespace is
/// trimmed. Later duplicate fields win, like apt's index overwrite.
fn stanza_field(stanza: &str, key: &str, icase: bool) -> Option<String> {
    let bytes = stanza.as_bytes();
    let mut result: Option<String> = None;
    let mut pos = 0usize;
    while pos < bytes.len() {
        let line_end = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(bytes.len());
        // Only non-indented lines can start a field; indented lines
        // are continuations of the previous value.
        if !is_isspace(bytes[pos]) {
            let line = &bytes[pos..line_end];
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                let name = {
                    let mut e = colon;
                    while e > 0 && is_isspace(line[e - 1]) {
                        e -= 1;
                    }
                    &line[..e]
                };
                let matched = if icase {
                    name.eq_ignore_ascii_case(key.as_bytes())
                } else {
                    name == key.as_bytes()
                };
                if matched {
                    // Skip whitespace after the colon; a newline ends the
                    // value unless the next line continues with ' '.
                    let mut i = pos + colon + 1;
                    let mut empty = false;
                    while i < bytes.len() && is_isspace(bytes[i]) {
                        if bytes[i] == b'\n' && (i + 1 >= bytes.len() || bytes[i + 1] != b' ') {
                            empty = true;
                            break;
                        }
                        i += 1;
                    }
                    if !empty {
                        // Value runs to the next non-indented line.
                        let mut end = bytes.len();
                        let mut scan = i;
                        while let Some(nl) = bytes[scan..].iter().position(|&b| b == b'\n') {
                            let ls = scan + nl + 1;
                            if ls >= bytes.len() {
                                break;
                            }
                            if !is_isspace(bytes[ls]) {
                                end = ls;
                                break;
                            }
                            scan = ls;
                        }
                        let mut e = end;
                        while e > i && is_isspace(bytes[e - 1]) {
                            e -= 1;
                        }
                        result = Some(String::from_utf8_lossy(&bytes[i..e]).into_owned());
                    } else {
                        result = Some(String::new());
                    }
                }
            }
        }
        pos = line_end + 1;
    }
    result
}

/// `debRecordParserBase::LongDesc("")` — resolve the description field:
/// `Description-<lang>` for each configured language (`Description`
/// as fallback for `en`), then bare `Description`.
fn record_long_desc(stanza: &str, langs: &[String]) -> String {
    for l in langs {
        if let Some(v) = stanza_field(stanza, &format!("Description-{l}"), true) {
            if !v.is_empty() {
                return v;
            }
        }
        if l == "en" {
            if let Some(v) = stanza_field(stanza, "Description", false) {
                if !v.is_empty() {
                    return v;
                }
            }
        }
    }
    stanza_field(stanza, "Description", false).unwrap_or_default()
}

/// `VerIterator::TranslatedDescriptionForLanguage`.
fn desc_for_lang(cache: &sigmaos_apt_cache::cache::Cache, ver: u32, lang: &str) -> u32 {
    for d in cache.ver_descs(ver) {
        if cache.desc_lang(d).unwrap_or("") == lang {
            return d;
        }
    }
    if lang == "en" {
        return desc_for_lang(cache, ver, "");
    }
    0
}

/// `VerIterator::TranslatedDescription` — configured languages, then
/// the untranslated record, then the first description record.
fn translated_description(
    cache: &sigmaos_apt_cache::cache::Cache,
    langs: &[String],
    ver: u32,
) -> u32 {
    for l in langs {
        let d = desc_for_lang(cache, ver, l);
        if d != 0 {
            return d;
        }
    }
    let d = desc_for_lang(cache, ver, "");
    if d != 0 {
        return d;
    }
    cache.ver_descs(ver).first().copied().unwrap_or(0)
}

/// `TranslatedDescriptionsList` — one desc per configured language,
/// falling back to `TranslatedDescription` when none matched.
fn translated_descs(
    cache: &sigmaos_apt_cache::cache::Cache,
    langs: &[String],
    ver: u32,
) -> Vec<u32> {
    let mut out = Vec::new();
    for l in langs {
        let d = desc_for_lang(cache, ver, l);
        if d != 0 {
            out.push(d);
        }
    }
    if out.is_empty() {
        let d = translated_description(cache, langs, ver);
        if d != 0 {
            out.push(d);
        }
    }
    out
}

/// Decompressed bytes of a pkgfile's index, memoized per command run.
fn search_file_bytes(
    cache: &sigmaos_apt_cache::cache::Cache,
    files: &mut std::collections::HashMap<u32, Option<std::rc::Rc<Vec<u8>>>>,
    pf: u32,
) -> Option<std::rc::Rc<Vec<u8>>> {
    files.entry(pf).or_insert_with(|| {
        cache
            .pf_file_name(pf)
            .and_then(|n| sigmaos_apt_cache::lists::decompress(std::path::Path::new(n)).ok())
            .map(std::rc::Rc::new)
    });
    files.get(&pf).cloned().flatten()
}

/// DFList slot — mirrors `ExDescFile` (DescFile file+offset, version,
/// group id).
#[derive(Clone, Copy)]
struct SearchEntry {
    pf: u32,
    off: u64,
    ver: u32,
    grp: u32,
}

/// `apt-cache search` — regex (ERE, case-insensitive) over package
/// names and long descriptions, `name - shortdesc` output in
/// DescFile-locality order.
fn cmd_search(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    // Search() builds the policy (GetDepCache + GetPolicy) before the
    // pattern check; a null policy (pending error at ctor time or an
    // invalid APT::Default-Release) aborts immediately. After
    // compiling the patterns it bails on any pending error — bad pin
    // files included — printing nothing.
    let pb = build_policy(&cache, &o.prefs);
    if !pb.policy_ok {
        return dispatch_exit(false);
    }
    let prefs = pb.prefs;
    if o.pos.is_empty() {
        err::error("You must give at least one search pattern".to_string());
        return dispatch_exit(false);
    }
    if err::pending_error() {
        return dispatch_exit(false);
    }
    let cfg = config::system_config();
    let num_patterns = o.pos.len();
    // Upstream compiles every pattern upfront; the first regcomp
    // failure aborts with "Regex compilation error".
    let mut patterns: Vec<sigmaos_apt_cache::ere::Ere> = Vec::with_capacity(o.pos.len());
    for p in &o.pos {
        match sigmaos_apt_cache::ere::Ere::compile(p, true) {
            Ok(e) => patterns.push(e),
            Err(_) => {
                err::error("Regex compilation error".to_string());
                return dispatch_exit(false);
            }
        }
    }
    let ere_opts = sigmaos_apt_cache::ere::EreOpts {
        icase: true,
        newline_anchors: false,
    };
    let names_only = cfg.find_b("APT::Cache::NamesOnly", false);
    let show_full = cfg.find_b("APT::Cache::ShowFull", false);
    let langs = util::get_languages(&cfg, false);
    let archs = util::get_architectures(&cfg);
    let barbarian: Vec<String> = cfg
        .find_vector("APT::BarbarianArchitectures", "", false)
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();

    // Decompressed index-file cache shared by all stanza lookups.
    let mut files: std::collections::HashMap<u32, Option<std::rc::Rc<Vec<u8>>>> =
        std::collections::HashMap::new();

    // Group-count-sized DFList + per-group pattern-match bitmap.
    let slot_count = cache.group_count as usize + 1;
    let mut df_list: Vec<Option<SearchEntry>> = vec![None; slot_count];
    let mut pattern_match = vec![false; slot_count * num_patterns];

    for grp in cache.all_groups() {
        let gid = cache.grp_id(grp) as usize;
        let offset = gid * num_patterns;
        let mut unmatched = 0usize;
        let mut matched = 0usize;
        let gname = cache.grp_name(grp).unwrap_or("");
        for (i, pat) in patterns.iter().enumerate() {
            if pattern_match[offset + i] {
                matched += 1;
            } else if pat.is_match(gname, ere_opts) {
                pattern_match[offset + i] = true;
            } else {
                unmatched += 1;
            }
        }
        if matched == num_patterns {
            continue;
        }
        // Doing names only, drop any that don't match..
        if names_only && unmatched == num_patterns {
            continue;
        }
        let pkg = cache.grp_find_preferred_pkg(grp, true, &archs, &barbarian);
        if pkg == 0 {
            continue;
        }
        let ver = get_candidate_ver(&cache, &prefs, pkg);
        if ver != 0 {
            let d = translated_description(&cache, &langs, ver);
            if d != 0 {
                if let Some(&(pf, off)) = cache.desc_files(d).first() {
                    df_list[gid] = Some(SearchEntry {
                        pf,
                        off,
                        ver,
                        grp: gid as u32,
                    });
                }
            } else {
                continue;
            }
        }
        if unmatched == num_patterns {
            continue;
        }
        // Providers of this group's name inherit its match bits and
        // get their own DFList slots.
        for prv in cache.pkg_provides(pkg) {
            let owner_pkg = cache.ver_parent_pkg(cache.prv_version(prv));
            let pv = get_candidate_ver(&cache, &prefs, owner_pkg);
            if pv == 0 {
                continue;
            }
            let d = translated_description(&cache, &langs, pv);
            if d == 0 {
                continue;
            }
            let Some(&(pf, off)) = cache.desc_files(d).first() else {
                continue;
            };
            let pg = cache.pkg_group(owner_pkg);
            let pid = cache.grp_id(pg) as usize;
            df_list[pid] = Some(SearchEntry {
                pf,
                off,
                ver: pv,
                grp: pid as u32,
            });
            for i in 0..num_patterns {
                pattern_match[pid * num_patterns + i] |= pattern_match[offset + i];
            }
        }
    }

    // LocalitySort: order by (pkgfile, offset); empty slots sort last.
    let mut entries: Vec<SearchEntry> = df_list.into_iter().flatten().collect();
    entries.sort_by_key(|e| (e.pf, e.off));

    // ShowFull records go through DisplayRecordV1 — needs a resolver
    // for index-file access and a buffered stdout like `show`.
    let mut resolver = DepResolver::new(&cache, &cfg, &prefs);
    let stdout = std::io::stdout();
    let mut out = SigpipeWriter::new(std::io::BufWriter::new(stdout.lock()));

    for e in entries {
        let gid = e.grp as usize;
        let offset = gid * num_patterns;
        if !names_only {
            // LongDesc matching for patterns not already satisfied
            // by the package name — with apt's SkipDescription quirk:
            // a description that fails one pattern is skipped for
            // all later patterns.
            let mut desc_texts: Vec<String> = Vec::new();
            let mut skip = Vec::new();
            for d in translated_descs(&cache, &langs, e.ver) {
                let mut text = String::new();
                if let Some(&(pf, off)) = cache.desc_files(d).first() {
                    if let Some(bytes) = search_file_bytes(&cache, &mut files, pf) {
                        if let Some(raw) = raw_stanza(&bytes, off) {
                            text = record_long_desc(&String::from_utf8_lossy(raw), &langs);
                        }
                    }
                }
                desc_texts.push(text);
                skip.push(false);
            }
            let mut all_found = true;
            for i in 0..num_patterns {
                if pattern_match[offset + i] {
                    continue;
                }
                let mut found = false;
                for (k, text) in desc_texts.iter().enumerate() {
                    if !skip[k] {
                        if patterns[i].is_match(text, ere_opts) {
                            found = true;
                            pattern_match[offset + i] = true;
                        } else {
                            skip[k] = true;
                        }
                    }
                }
                if !found {
                    all_found = false;
                    break;
                }
            }
            if !all_found {
                continue;
            }
        }
        let mut matched_all = true;
        for i in 0..num_patterns {
            if !pattern_match[offset + i] {
                matched_all = false;
                break;
            }
        }
        if !matched_all {
            continue;
        }
        if show_full {
            // LookupParser: first non-NotSource VerFile, else the head
            // VerFile; DisplayRecordV1 prints the full stanza.
            let vfs = cache.ver_files(e.ver);
            let vf = vfs
                .iter()
                .copied()
                .find(|(pf, _)| {
                    cache.pf_flags(*pf) & sigmaos_apt_cache::cache::flag::NOT_SOURCE == 0
                })
                .or_else(|| vfs.first().copied());
            let Some((vpf, voff)) = vf else {
                continue;
            };
            let Some(vbytes) = resolver.index_bytes(vpf) else {
                continue;
            };
            let Some(section) = record_section(&vbytes, voff) else {
                continue;
            };
            let _ = display_record_v1(&mut resolver, &langs, e.ver, vpf, section, None, &mut out);
            continue;
        }
        // Name - ShortDesc from the DescFile record.
        let Some(bytes) = search_file_bytes(&cache, &mut files, e.pf) else {
            continue;
        };
        let Some(raw) = raw_stanza(&bytes, e.off) else {
            continue;
        };
        let stanza = String::from_utf8_lossy(raw);
        let name = stanza_field(&stanza, "Package", false).unwrap_or_default();
        let short = record_long_desc(&stanza, &langs)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        println!("{name} - {short}");
    }
    let flushed = out.flush().is_ok() && std::io::stdout().flush().is_ok();
    if !flushed {
        return ExitCode::from(100);
    }
    ExitCode::SUCCESS
}

/// `apt-cache depends` / `apt-cache rdepends` — port of
/// `ShowDepends` in apt-private/private-depends.cc.
fn cmd_dep_query(args: &[String], reverse: bool) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    // ShowDepends always builds the depcache (→ policy) up front;
    // BuildDepCache fails when policy construction queued an error.
    let pb = build_policy(&cache, &o.prefs);
    if !pb.depcache_ok {
        return dispatch_exit(false);
    }
    let prefs = pb.prefs;
    let cfg = config::system_config();
    let mut resolver = DepResolver::new(&cache, &cfg, &prefs);
    // ShowDepends uses `CacheSetHelperVirtuals helper(false)` —
    // ShowError=false suppresses all canNotFind* notices.
    resolver.show_pkg_errors = false;
    let mut query = DepQuery::default();
    for arg in &o.pos {
        resolver.versions_from_arg(&mut query, arg, false);
    }
    if query.vers.is_empty() && query.virtuals.is_empty() {
        // `_error->Error` — queued so earlier policy errors dump first.
        err::error("No packages found".to_string());
        return dispatch_exit(false);
    }

    let recurse = cfg.find_b("APT::Cache::RecurseDepends", false);
    let installed = cfg.find_b("APT::Cache::Installed", false);
    let important = cfg.find_b("APT::Cache::Important", false);
    let show_dep_type = cfg.find_b("APT::Cache::ShowDependencyType", !reverse);
    let show_version = cfg.find_b("APT::Cache::ShowVersion", false);
    let show_pre = cfg.find_b("APT::Cache::ShowPre-Depends", true);
    let show_dep = cfg.find_b("APT::Cache::ShowDepends", true);
    let not_important = !important;
    let show_sugg = cfg.find_b("APT::Cache::ShowSuggests", not_important);
    let show_recomm = cfg.find_b("APT::Cache::ShowRecommends", not_important);
    let show_repl = cfg.find_b("APT::Cache::ShowReplaces", not_important);
    let show_conf = cfg.find_b("APT::Cache::ShowConflicts", not_important);
    let show_breaks = cfg.find_b("APT::Cache::ShowBreaks", not_important);
    let show_enh = cfg.find_b("APT::Cache::ShowEnhances", not_important);
    let show_only_first_or = cfg.find_b("APT::Cache::ShowOnlyFirstOr", false);
    let show_implicit = cfg.find_b("APT::Cache::ShowImplicit", false);

    let n = cache.package_count as usize;
    let mut shown = vec![false; n];
    let mut verset = query.vers;
    let mut virtuals = query.virtuals;

    while let Some(ver) = verset.pop_front() {
        let pkg = cache.ver_parent_pkg(ver);
        shown[cache.pkg_id(pkg) as usize] = true;
        println!("{}", pkg_fullname(&cache, pkg));
        if reverse {
            println!("Reverse Depends:");
        }
        let pairs = if reverse {
            cache.pkg_rev_deps(pkg)
        } else {
            cache.ver_deps(ver)
        };
        let mut i = 0usize;
        while i < pairs.len() {
            let (dep, dd) = pairs[i];
            let t = cache.dd_type(dd);
            let type_ok = match t {
                2 => show_pre,
                1 => show_dep,
                3 => show_sugg,
                4 => show_recomm,
                5 => show_conf,
                6 => show_repl,
                8 => show_breaks,
                9 => show_enh,
                _ => true,
            };
            if type_ok
                && (show_implicit || !cache.dep_is_implicit(dep, dd))
                && (!installed
                    || cache.pkg_cur_ver(if reverse {
                        cache.dep_parent_pkg(dep)
                    } else {
                        cache.dd_package(dd)
                    }) != 0)
            {
                let trg = if reverse {
                    cache.dep_parent_pkg(dep)
                } else {
                    cache.dd_package(dd)
                };
                let or_flag = cache.dd_compare_op(dd) & 0x10 != 0;
                if or_flag && !show_only_first_or {
                    print!(" |");
                } else {
                    print!("  ");
                }
                if show_dep_type {
                    print!("{}: ", DEP_TYPE_APT.get(t as usize).copied().unwrap_or(""));
                }
                if cache.pkg_first_version(trg) == 0 {
                    print!("<{}>", pkg_fullname(&cache, trg));
                } else {
                    print!("{}", pkg_fullname(&cache, trg));
                }
                if show_version && cache.dd_version(dd).is_some() {
                    print!(
                        " ({} {})",
                        sigmaos_apt_cache::cache::Cache::comp_type_deb(cache.dd_compare_op(dd)),
                        cache.dd_version(dd).unwrap_or("")
                    );
                }
                println!();

                if recurse && !shown[cache.pkg_id(trg) as usize] {
                    shown[cache.pkg_id(trg) as usize] = true;
                    let mut tmp = DepQuery::default();
                    resolver.insert_candidate(&mut tmp, trg);
                    verset.extend(tmp.vers);
                    virtuals.extend(tmp.virtuals);
                }

                // AllTargets solutions, pkgPrioSortList order — libstdc++
                // std::sort, since same-name arch variants compare equal
                // and its permutation of ties is observable.
                let mut list = cache.dep_all_targets(dep, dd);
                sigmaos_apt_cache::util::gnu_sort(&mut list, &|&a, &b| {
                    prio_compare(&cache, a, b) == std::cmp::Ordering::Less
                });
                for v in list {
                    let vpkg = cache.ver_parent_pkg(v);
                    // apt prints only the head version of each
                    // *provider* package (target's own versions and
                    // non-head provider versions are skipped).
                    if v != cache.pkg_first_version(vpkg) || vpkg == cache.dd_package(dd) {
                        continue;
                    }
                    println!("    {}", pkg_fullname(&cache, vpkg));
                    if recurse && !shown[cache.pkg_id(vpkg) as usize] {
                        shown[cache.pkg_id(vpkg) as usize] = true;
                        let mut tmp = DepQuery::default();
                        resolver.insert_candidate(&mut tmp, vpkg);
                        verset.extend(tmp.vers);
                        virtuals.extend(tmp.virtuals);
                    }
                }
            }
            if show_only_first_or {
                // Skip the rest of this or-group: while the *next*
                // member carries Or... apt advances while the current
                // D has Or, landing past the group.
                while i + 1 < pairs.len() && (cache.dd_compare_op(pairs[i].1) & 0x10) != 0 {
                    i += 1;
                }
            }
            i += 1;
        }
    }
    for pkg in &virtuals {
        println!("<{}>", pkg_fullname(&cache, *pkg));
    }
    ExitCode::SUCCESS
}

/// Lists-mode `search`/`show`/`stats` over the raw Packages indexes —
/// the SigmaOS `--lists` extension path (upstream always uses
/// pkgcache.bin). `files` is `CmdL.FileList + 1`.
fn cmd_lists_mode(cmd: &str, files: &[String]) -> ExitCode {
    let (cache, rest) = match load_cache(files) {
        Ok(v) => v,
        Err(code) => return code,
    };
    match cmd {
        "search" => {
            let query = match rest.first() {
                Some(q) => q,
                None => return usage_code(),
            };
            for rec in cache.search(query) {
                println!("{} - {}", rec.name, rec.description);
            }
            ExitCode::SUCCESS
        }
        "show" => {
            let name = match rest.first() {
                Some(n) => n,
                None => return usage_code(),
            };
            let records = cache.records(name);
            if records.is_empty() {
                return fail(format!("package not found: {name}"));
            }
            for rec in records {
                print_record(rec);
            }
            ExitCode::SUCCESS
        }
        "stats" => {
            println!("{} package records", cache.len());
            ExitCode::SUCCESS
        }
        _ => usage_code(),
    }
}

/// `DispatchCommandLine` tail — dump queued messages at the
/// audit/quiet/notice threshold, derive the exit code.
fn dispatch_exit(returned: bool) -> ExitCode {
    let cfg = config::system_config();
    let errors = err::pending_error();
    if cfg.find_b("APT::Audit", false) {
        err::dump_errors(err::MsgType::Audit);
    } else if cfg.find_i("quiet", 0) > 0 {
        err::dump_errors(err::MsgType::Warning);
    } else {
        err::dump_errors(err::MsgType::Notice);
    }
    if !returned || errors {
        ExitCode::from(100)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    install_sigpipe_hook();
    let args: Vec<String> = std::env::args().skip(1).collect();

    // `ParseCommandLine`: `GetCommand` selects the option set, then
    // `CommandLine::Parse` walks argv into `FileList` while applying
    // `Conf->Set` effects (`-o`, `-c`, command options) in order.
    let cmd_called = get_command(&args);
    let specs = command_specs(cmd_called.as_deref());
    let files = match parse_command_line(&args, &specs) {
        Ok(f) => f,
        Err(code) => {
            // Parse failure: `version` still prints its line, queued
            // messages dump at the default WARNING threshold.
            if config::system_config().find_b("version", false) {
                println!("apt 3.2.2 (amd64)");
            }
            err::dump_errors(err::MsgType::Warning);
            return code;
        }
    };

    // help/version/FileList[0]=="help" → ShowCommonHelp, exit 0.
    // (`version` short-circuits inside ShowCommonHelp to one line.)
    let cfg = config::system_config();
    if cfg.find_b("version", false) {
        println!("apt 3.2.2 (amd64)");
        return ExitCode::SUCCESS;
    }
    if cfg.find_b("help", false) || files.first().map(String::as_str) == Some("help") {
        print!("{APT_CACHE_HELP}");
        return ExitCode::SUCCESS;
    }
    // `CmdL.FileSize() == 0` → ShowCommonHelp, exit 1.
    if files.is_empty() {
        print!("{APT_CACHE_HELP}");
        return ExitCode::from(1);
    }

    // InitOutput — non-tty stdout implies quiet=1 unless FindI
    // resolves off the -1 sentinel (affects DumpErrors' threshold
    // for every command).
    if !std::io::stdout().is_terminal() && cfg.find_i("quiet", -1) == -1 {
        config::cli_override("quiet", "1");
    }

    // DispatchArg on FileList[0]; handlers see FileList + 1.
    let (cmd, rest) = files.split_first().unwrap();
    let lists_mode = cfg.exists("SigmaOS::Lists");
    let code = match cmd.as_str() {
        "gencaches" => cmd_gencaches(),
        "showsrc" => cmd_showsrc(rest),
        "showpkg" => cmd_showpkg(rest),
        "stats" => {
            if lists_mode {
                cmd_lists_mode("stats", rest)
            } else {
                cmd_stats(rest)
            }
        }
        "dump" => cmd_dump(rest),
        "dumpavail" => cmd_dumpavail(rest),
        "unmet" => cmd_unmet(rest),
        "search" => {
            if lists_mode {
                cmd_lists_mode("search", rest)
            } else {
                cmd_search(rest)
            }
        }
        "depends" => cmd_dep_query(rest, false),
        "rdepends" => cmd_dep_query(rest, true),
        "dotty" => cmd_dotty(rest),
        "xvcg" => cmd_xvcg(rest),
        "show" => {
            if lists_mode {
                cmd_lists_mode("show", rest)
            } else {
                cmd_show(rest)
            }
        }
        "pkgnames" => cmd_pkgnames(rest),
        "showauto" => cmd_showauto(rest),
        "policy" => cmd_policy(rest),
        "madison" => cmd_madison(rest),
        // SigmaOS extension (not an upstream apt-cache command).
        "pkgcache" => {
            if cfg.exists("SigmaOS::Lists") {
                eprintln!("apt-cache: --lists does not apply to pkgcache");
                return usage_code();
            }
            cmd_pkgcache(rest)
        }
        _ => {
            err::error(format!("Invalid operation {cmd}"));
            dispatch_exit(false)
        }
    };

    // DispatchCommandLine tail — every command dumps queued messages
    // at the audit/quiet/notice threshold; a pending ERROR turns a
    // successful run into exit 100. (Handlers that already ran
    // dispatch_exit drained the queue, making this a no-op for them.)
    let errors = err::pending_error();
    let tail_cfg = config::system_config();
    if tail_cfg.find_b("APT::Audit", false) {
        err::dump_errors(err::MsgType::Audit);
    } else if tail_cfg.find_i("quiet", 0) > 0 {
        err::dump_errors(err::MsgType::Warning);
    } else {
        err::dump_errors(err::MsgType::Notice);
    }
    if code == ExitCode::SUCCESS && errors {
        ExitCode::from(100)
    } else {
        code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stanza_field_preserves_interior_whitespace() {
        // Arrange: apt's FindInternal trims only the value's trailing
        // whitespace — spaces before interior newlines and leading
        // spaces on later continuation lines are kept verbatim.
        let stanza =
            "Package: p\nDescription: short desc \n long line1\n\tlong line2\nVersion: 1\n";
        // Act
        let v = stanza_field(stanza, "Description", false).unwrap();
        // Assert
        assert_eq!(v, "short desc \n long line1\n\tlong line2");
    }

    #[test]
    fn stanza_field_skips_empty_first_line() {
        // Arrange: "Description:\n cont" — the newline is crossed
        // because the next line starts with a space, so the value
        // begins at the continuation's first non-space byte.
        let stanza = "Package: ia32-libs\nDescription:\n Meta-package which depends on all common 32bit libs\n\n";
        // Act
        let v = stanza_field(stanza, "Description", false).unwrap();
        // Assert
        assert_eq!(v, "Meta-package which depends on all common 32bit libs");
    }

    #[test]
    fn stanza_field_extension_keys_are_icase() {
        // Arrange: unknown keys go through BetaHash + strncasecmp.
        let stanza = "Package: p\ndescription-en: Bonjour\n";
        // Act + Assert
        assert_eq!(
            stanza_field(stanza, "Description-en", true).as_deref(),
            Some("Bonjour")
        );
        // Known keys (Description) are case-sensitive.
        assert_eq!(stanza_field(stanza, "description", false), None);
    }

    #[test]
    fn stanza_field_last_duplicate_wins() {
        // Arrange: apt's AlphaIndexes overwrite keeps the last field.
        let stanza = "Package: p\nDescription: first\nDescription: second\n";
        // Act + Assert
        assert_eq!(
            stanza_field(stanza, "Description", false).as_deref(),
            Some("second")
        );
    }

    #[test]
    fn record_long_desc_prefers_language_then_description() {
        // Arrange: langs order decides; "en" falls back to bare
        // Description before later languages are tried? No — each
        // language is tried in order with its own en fallback.
        let stanza = "Package: p\nDescription-fr: salut\nDescription: hello\n";
        let langs = vec!["fr".to_string(), "en".to_string()];
        // Act + Assert
        assert_eq!(record_long_desc(stanza, &langs), "salut");
        let langs_en = vec!["en".to_string()];
        assert_eq!(record_long_desc(stanza, &langs_en), "hello");
    }

    #[test]
    fn record_section_includes_trailing_separator_newlines() {
        // Arrange: GetSection returns through the newline run before
        // the next record, not trimmed like raw_stanza.
        let bytes = b"Package: a\nVersion: 1\n\nPackage: b\n";
        // Act
        let sec = record_section(bytes, 0).unwrap();
        // Assert
        assert_eq!(sec, b"Package: a\nVersion: 1\n\n");
    }

    #[test]
    fn record_section_at_offset_of_second_record() {
        // Arrange
        let bytes = b"Package: a\n\nPackage: b\nVersion: 2\n\n";
        // Act
        let sec = record_section(bytes, 12).unwrap();
        // Assert
        assert_eq!(sec, b"Package: b\nVersion: 2\n\n");
    }

    #[test]
    fn record_section_unterminated_returns_none() {
        // Arrange: no blank-line terminator before EOF.
        let bytes = b"Package: a\nVersion: 1\n";
        // Act + Assert
        assert_eq!(record_section(bytes, 0), None);
    }

    #[test]
    fn skip_description_skips_continuations_and_desc_fields() {
        // Arrange: fields=true also skips later Description* fields.
        let buf = b"Description: short\n long1\n long2\nDescription-md5: abc\nSize: 1\n";
        // Act
        let end = skip_description(buf, 12, true).unwrap();
        // Assert: lands on 'S' of Size
        assert_eq!(&buf[end..], b"Size: 1\n");
    }

    #[test]
    fn skip_description_fields_false_stops_at_next_field() {
        // Arrange: fields=false stops before Description-md5.
        let buf = b"Description: short\n long1\nDescription-md5: abc\n";
        // Act
        let end = skip_description(buf, 12, false).unwrap();
        // Assert
        assert_eq!(&buf[end..], b"Description-md5: abc\n");
    }

    #[test]
    fn find_desc_field_matches_prefix_fields() {
        // Arrange
        let buf = b"Package: p\nDescription-md5: x\nDescription: d\n";
        // Act + Assert: first hit is Description-md5's 'D'
        let i = find_desc_field(buf, 0).unwrap();
        assert_eq!(&buf[i..i + 11], b"Description");
        assert_eq!(&buf[i + 11..i + 16], b"-md5:");
    }

    #[test]
    fn is_volatile_arg_classifies_paths() {
        // Arrange + Act + Assert
        for s in ["/x.deb", ".", "..", "./x", "../x", "/^re/"] {
            assert!(is_volatile_arg(s), "{s}");
        }
        for s in ["bash", ".foo", "..foo", "a/b", ""] {
            assert!(!is_volatile_arg(s), "{s}");
        }
    }

    const TEST_STANZA: &[u8] = b"Package: testpkg\nVersion: 1.0-1\nArchitecture: amd64\nInstalled-Size: 2048\nSize: 860123\nMD5sum: deadbeef\nDepends: libc6 (>= 2.38), zlib1g | libz\nDescription: short desc\n long line one\n long line two\nFilename: pool/main/t/testpkg_1.0-1_amd64.deb\n\n";

    #[test]
    fn parse_tag_section_collects_fields_and_sentinel() {
        // Arrange + Act
        let (entries, sentinel) = parse_tag_section(TEST_STANZA).unwrap();
        // Assert: 9 fields; sentinel at the first '\n' of "\n\n".
        assert_eq!(entries.len(), 9);
        assert_eq!(&TEST_STANZA[sentinel..sentinel + 2], b"\n\n");
        assert_eq!(entries[0].name(TEST_STANZA), b"Package");
        assert_eq!(entries[8].name(TEST_STANZA), b"Filename");
    }

    #[test]
    fn tag_find_returns_folded_and_last_duplicate_wins() {
        // Arrange
        let stanza = b"Package: a\nVersion: 1\nVersion: 2\nX-Custom: v\n\n";
        let (entries, _) = parse_tag_section(stanza).unwrap();
        // Act + Assert: known key exact, last occurrence wins.
        assert_eq!(tag_find(&entries, stanza, b"Version"), Some(&b"2"[..]));
        // Extension key matches case-insensitively.
        assert_eq!(tag_find(&entries, stanza, b"x-custom"), Some(&b"v"[..]));
        // Multiline value keeps interior newline+space.
        let stanza2 = b"Description: first\n second\n\n";
        let (e2, _) = parse_tag_section(stanza2).unwrap();
        assert_eq!(
            tag_find(&e2, stanza2, b"Description"),
            Some(&b"first\n second"[..])
        );
    }

    #[test]
    fn tag_find_raw_keeps_leading_space_and_tag_find_ull_parses() {
        // Arrange
        let (entries, _) = parse_tag_section(TEST_STANZA).unwrap();
        // Act + Assert: raw value includes the space after ':'.
        assert_eq!(
            tag_find_raw(&entries, TEST_STANZA, b"Installed-Size"),
            Some(&b" 2048"[..])
        );
        assert_eq!(tag_find_ull(&entries, TEST_STANZA, b"Installed-Size"), 2048);
        assert_eq!(tag_find_ull(&entries, TEST_STANZA, b"Size"), 860123);
        assert_eq!(tag_find_ull(&entries, TEST_STANZA, b"Missing"), 0);
    }

    #[test]
    fn tags_write_orders_rewrites_and_removes() {
        // Arrange: V2-style rewrite list on the test stanza.
        let (entries, _) = parse_tag_section(TEST_STANZA).unwrap();
        let mut out = Vec::new();
        let cx = ShowColor {
            on: false,
            field: Vec::new(),
            package: Vec::new(),
            neutral: Vec::new(),
        };
        let rw = vec![
            RwTag::remove("MD5sum"),
            RwTag::remove("Architecture"),
            RwTag::remove("Description"),
            RwTag::remove("Filename"),
            RwTag::rewrite("Package", "testpkg:amd64"),
            RwTag::rewrite("Installed-Size", "2,048 kB"),
            RwTag::remove("Size"),
            RwTag::rewrite("Download-Size", "860 kB"),
            RwTag::rewrite("APT-Sources", "src desc"),
        ];
        // Act
        tags_write(&mut out, &entries, TEST_STANZA, &rw, &cx).unwrap();
        let text = String::from_utf8(out).unwrap();
        // Assert: Package rewritten+ordered first; hashes/arch/desc/
        // filename/size removed; Download-Size + APT-Sources appended.
        assert!(text.starts_with("Package: testpkg:amd64\nVersion: 1.0-1\n"));
        assert!(!text.contains("MD5sum"));
        assert!(!text.contains("Architecture:"));
        assert!(!text.contains("Description:"));
        assert!(!text.contains("Filename:"));
        assert!(!text.contains("Size: 860123"));
        assert!(text.contains("Installed-Size: 2,048 kB\n"));
        assert!(text.contains("Download-Size: 860 kB\n"));
        assert!(text.contains("Depends: libc6 (>= 2.38), zlib1g | libz\n"));
        assert!(text.trim_end().ends_with("APT-Sources: src desc"));
    }
}
