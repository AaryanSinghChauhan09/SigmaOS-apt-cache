#![forbid(unsafe_code)]
//! SigmaOS-apt-cache — apt-cache-style package metadata query.
//!
//! Loads `Packages` indexes from the APT lists directory
//! (`/var/lib/apt/lists`, or `--lists DIR` / `$SIGMAOS_APT_LISTS`)
//! and answers `search`, `show`, and `stats` queries.

use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_apt_cache::config;
use sigmaos_apt_cache::util;
use sigmaos_apt_cache::{load_dir, PackageCache};

const DEFAULT_LISTS: &str = "/var/lib/apt/lists";
const DEFAULT_PKCACHE: &str = "/var/cache/apt/pkgcache.bin";

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("apt-cache: {msg}");
    ExitCode::FAILURE
}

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
         \x20                   --no-preferences (ignore /etc/apt/preferences*)";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn load_cache(args: &[String]) -> Result<(PackageCache, Vec<String>), ExitCode> {
    let mut lists_dir = std::env::var("SIGMAOS_APT_LISTS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_LISTS));
    let mut pkgcache: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--lists" => match it.next() {
                Some(d) => lists_dir = PathBuf::from(d),
                None => return Err(fail("--lists requires a directory")),
            },
            "--pkgcache" => match it.next() {
                Some(p) => pkgcache = Some(p.clone()),
                None => return Err(fail("--pkgcache requires a file")),
            },
            "--arch" => match it.next() {
                Some(v) => arch = Some(v.clone()),
                None => return Err(fail("--arch requires a value")),
            },
            _ => rest.push(a.clone()),
        }
    }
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
    Ok((cache, rest))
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
fn cmd_pkgcache(args: &[String]) -> ExitCode {
    let mut path = PathBuf::from(DEFAULT_PKCACHE);
    let mut have_path = false;
    let mut arch: Option<String> = None;
    let mut apt_version: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--arch" => match it.next() {
                Some(v) => arch = Some(v.clone()),
                None => return fail("--arch requires a value"),
            },
            "--apt-version" => match it.next() {
                Some(v) => apt_version = Some(v.clone()),
                None => return fail("--apt-version requires a value"),
            },
            s if !s.starts_with('-') && !have_path => {
                path = PathBuf::from(s);
                have_path = true;
            }
            s if !s.starts_with('-') => {
                eprintln!("apt-cache: unexpected argument: {s}");
                return usage_code();
            }
            _ => {
                eprintln!("apt-cache: unknown option: {a}");
                return usage_code();
            }
        }
    }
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

/// Shared option parsing for pkgcache-backed commands: `--pkgcache FILE`,
/// `--arch ARCH`, `--preferences FILE` (repeatable), `--no-preferences`,
/// `--sources DIR`, plus positional args.
fn parse_pkgcache_opts(args: &[String]) -> Result<PkgOpts, ExitCode> {
    let mut path = DEFAULT_PKCACHE.to_string();
    let mut arch = None;
    let mut pos = Vec::new();
    let mut prefs = PrefOpts::default();
    let mut sources_dir = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pkgcache" => match it.next() {
                Some(p) => path = p.clone(),
                None => return Err(fail("--pkgcache requires a file")),
            },
            "--arch" => match it.next() {
                Some(v) => arch = Some(v.clone()),
                None => return Err(fail("--arch requires a value")),
            },
            "--preferences" => match it.next() {
                Some(p) => prefs.files.push(PathBuf::from(p)),
                None => return Err(fail("--preferences requires a file")),
            },
            "--no-preferences" => prefs.disabled = true,
            "--sources" => match it.next() {
                Some(d) => sources_dir = Some(PathBuf::from(d)),
                None => return Err(fail("--sources requires a directory")),
            },
            s if !s.starts_with('-') => pos.push(s.to_string()),
            _ => {
                eprintln!("apt-cache: unknown option: {a}");
                return Err(usage_code());
            }
        }
    }
    Ok(PkgOpts {
        pkgcache: path,
        arch,
        pos,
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
/// `/etc/apt/preferences{,.d}` tree (Dir::Etc::preferences[parts]).
fn load_preferences(
    opts: &PrefOpts,
) -> Result<sigmaos_apt_cache::preferences::Preferences, ExitCode> {
    use sigmaos_apt_cache::preferences::Preferences;
    if opts.disabled {
        return Ok(Preferences::default());
    }
    if !opts.files.is_empty() {
        let mut prefs = Preferences::default();
        for f in &opts.files {
            match Preferences::load_file(f) {
                Ok(p) => prefs.merge(p),
                Err(e) => return Err(fail(format!("{}: {e}", f.display()))),
            }
        }
        return Ok(prefs);
    }
    let etc = PathBuf::from("/etc/apt");
    Preferences::load_etc(&etc).map_err(|e| fail(format!("cannot load {etc:?}: {e}")))
}

fn decode_pkgcache(
    path: &str,
    arch: Option<String>,
) -> Result<sigmaos_apt_cache::cache::Cache, ExitCode> {
    let mut cfg = config::system_config();
    if let Some(a) = arch {
        cfg.set("APT::Architecture", &a);
    }
    sigmaos_apt_cache::cache::decode(path, &cfg)
        .map_err(|e| fail(format!("cannot decode {path}: {e:?}")))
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

/// `apt-cache madison <pkg>` — version table with index origins.
fn cmd_madison(args: &[String]) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch, pos, sources_dir) = (o.pkgcache, o.arch, o.pos, o.sources_dir);
    let name = match pos.first() {
        Some(n) => n.clone(),
        None => return usage_code(),
    };
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let origins = load_origin_map(sources_dir.as_ref());
    let grp = cache.find_grp(&name);
    if grp == 0 {
        return fail(format!("package not found: {name}"));
    }
    // apt's PackageList::FromString resolves to the preferred
    // (native-arch) package; only real index files print — the
    // dpkg-status VerFile is skipped because it is not a SrcList index.
    let pkg = cache.grp_find_preferred_pkg(grp, true, &[], &[]);
    if pkg == 0 {
        return fail(format!("package not found: {name}"));
    }
    let mut any = false;
    for ver in cache.pkg_versions(pkg) {
        let vstr = cache.ver_str(ver).unwrap_or("");
        if vstr.is_empty() {
            continue;
        }
        for (pf, _off) in cache.ver_files(ver) {
            if cache.pf_release(pf) == 0 {
                continue;
            }
            any = true;
            println!(
                "{:>10} | {:>10} | {}",
                name,
                vstr,
                version_origin(&cache, pf, &origins)
            );
        }
    }
    if !any {
        return fail(format!("package not found: {name}"));
    }
    ExitCode::SUCCESS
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
    let name = match pos.first() {
        Some(n) => n.clone(),
        None => return usage_code(),
    };
    let prefs = match load_preferences(&pref_opts) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let origins = load_origin_map(sources_dir.as_ref());
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let grp = cache.find_grp(&name);
    if grp == 0 {
        return fail(format!("package not found: {name}"));
    }
    // Policy applies to the preferred (native-arch) package.
    let pkg = cache.grp_find_preferred_pkg(grp, true, &[], &[]);
    if pkg == 0 {
        return fail(format!("package not found: {name}"));
    }
    let versions = cache.pkg_versions(pkg);
    let candidate = get_candidate_ver(&cache, &prefs, pkg);
    let candidate = if candidate != 0 {
        Some(candidate)
    } else {
        None
    };
    let installed_ver = cache.pkg_cur_ver(pkg);
    let installed = if installed_ver != 0 {
        cache.ver_str(installed_ver).unwrap_or("?").to_string()
    } else {
        "(none)".to_string()
    };
    println!("{name}:");
    println!("  Installed: {installed}");
    match candidate {
        Some(v) => println!("  Candidate: {}", cache.ver_str(v).unwrap_or("")),
        None => println!("  Candidate: (none)"),
    }
    println!("  Version table:");
    for ver in versions {
        let vstr = cache.ver_str(ver).unwrap_or("");
        if vstr.is_empty() {
            continue;
        }
        let prio = prefs.version_priority(&cache, ver);
        let marker = if installed_ver != 0 && ver == installed_ver {
            " ***"
        } else {
            "    "
        };
        println!("{marker} {vstr} {prio}");
        for (pf, _off) in cache.ver_files(ver) {
            let fname = cache.pf_file_name(pf).unwrap_or("");
            if fname == "/var/lib/dpkg/status" {
                println!("        {} {fname}", prefs.file_priority(&cache, pf));
            } else {
                println!(
                    "        {} {}",
                    prefs.file_priority(&cache, pf),
                    version_origin(&cache, pf, &origins)
                );
            }
        }
    }
    ExitCode::SUCCESS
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
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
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
    let prefs = match load_preferences(&o.prefs) {
        Ok(p) => p,
        Err(code) => return code,
    };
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
        for name in &pos {
            let pkg = resolve_pkg(&cache, name);
            if pkg == 0 {
                continue;
            }
            let cand = candidate_version(&cache, &prefs, pkg);
            if cand != 0 {
                vers.push((pkg, cand));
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

/// `DisplayRecordV1` — emit a version's raw stanza with its
/// `Description` field replaced by the translated description plus a
/// `Description-md5` line (apt-private/private-show.cc). Returns
/// `Ok(false)` on the upstream internal-error paths.
fn display_record_v1(
    resolver: &mut DepResolver,
    langs: &[String],
    ver: u32,
    vf_pf: u32,
    buf: &[u8],
    out: &mut impl std::io::Write,
) -> std::io::Result<bool> {
    if buf.len() < 4 {
        return Ok(false);
    }
    let cache = resolver.cache;
    let desc = translated_description(cache, langs, ver);
    if desc == 0 {
        // No description whatsoever: dump the record verbatim.
        out.write_all(buf)?;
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
    let lang = cache.desc_lang(desc).unwrap_or("");
    let desctag = if lang.is_empty() {
        "Description".to_string()
    } else {
        format!("Description-{lang}")
    };
    out.write_all(desctag.as_bytes())?;
    out.write_all(b": ")?;
    if let Some(&(dpf, doff)) = cache.desc_files(desc).first() {
        if dpf == vf_pf {
            // The description lives in this very index file: find the
            // matching Description-* field inside the stanza.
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
        } else if let Some(dbytes) = resolver.index_bytes(dpf) {
            // Translation-* index: print that record's LongDesc.
            if let Some(dsec) = record_section(&dbytes, doff) {
                let stanza = String::from_utf8_lossy(dsec);
                out.write_all(record_long_desc(&stanza, langs).as_bytes())?;
            }
        }
    }
    out.write_all(b"\n")?;
    out.write_all(b"Description-md5: ")?;
    out.write_all(cache.desc_md5(desc).unwrap_or("").as_bytes())?;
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
/// plus the translated `Description:` trailer.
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
    out: &mut impl Write,
) -> std::io::Result<bool> {
    let cache = resolver.cache;
    let pkg = cache.ver_parent_pkg(ver);
    let show_full = cfg.find_b("APT::Cache::ShowFull", false);
    let cx = show_color(cfg);

    // Index->Describe(true) for APT-Sources.
    let Some(source_index_file) = index_describe(cfg, cache, origins, vf_pf) else {
        eprintln!(
            "E: Can not find indexfile for Package {} ({})",
            cache.pkg_name(pkg).unwrap_or("?"),
            cache.ver_str(ver).unwrap_or("")
        );
        return Ok(false);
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
    let manual_installed = if cache.pkg_cur_ver(pkg) == ver {
        Some(if auto.contains(&pkg) { "no" } else { "yes" })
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
    let pkg_name = color_wrap(&cx, &cx.package, pkg_fullname(cache, pkg).as_bytes());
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
        rw.push(RwTag::rewrite(
            "APT-Pin",
            &prefs.version_priority(cache, ver).to_string(),
        ));
        if get_candidate_ver(cache, prefs, pkg) == ver {
            rw.push(RwTag::rewrite("APT-Candidate", "yes"));
        }
        let rel = pf_relstr(cache, vf_pf);
        if cache.pf_flags(vf_pf) & sigmaos_apt_cache::cache::flag::NOT_SOURCE == 0
            && !rel.is_empty()
        {
            rw.push(RwTag::rewrite("APT-Release", &rel));
        }
    }

    tags_write(out, &entries, buf, &rw, &cx)?;

    // Translated description trailer.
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
    let prefs = match load_preferences(&o.prefs) {
        Ok(p) => p,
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

    let mut resolver = DepResolver::new(&cache, &cfg, &prefs);
    let mut query = DepQuery::default();
    // AddIfVolatile: path-like arguments are .deb/.dsc file specs,
    // never package names. Volatile .deb records are not supported,
    // so every path-like arg takes the upstream "Unsupported file"
    // error path and is excluded from package resolution.
    let pos: Vec<&String> = o
        .pos
        .iter()
        .filter(|arg| {
            if is_volatile_arg(arg) {
                eprintln!("E: Unsupported file {arg} given on commandline");
                false
            } else {
                true
            }
        })
        .collect();
    for arg in &pos {
        resolver.versions_from_arg(&mut query, arg, all_versions);
    }

    // CANDIDATE mode would emit an _error->Notice about the records
    // ALL mode adds — notices are silent in apt-cache, so nothing to
    // print here.

    if query.vers.is_empty() && query.virtuals.is_empty() {
        eprintln!("E: No packages found");
        return ExitCode::from(100);
    }
    // verset empty + virtuals non-empty: upstream emits only an
    // _error->Notice("No packages found"), which is silent by default.
    if show_virtuals {
        for pkg in &query.virtuals {
            println!("Package: {}", pkg_fullname(&cache, *pkg));
            println!("State: not a real package (virtual)");
        }
    }

    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for &ver in &query.vers {
        // LookupParser: first non-NotSource VerFile, else the head VerFile.
        let vfs = cache.ver_files(ver);
        let vf = vfs
            .iter()
            .copied()
            .find(|(pf, _)| cache.pf_flags(*pf) & sigmaos_apt_cache::cache::flag::NOT_SOURCE == 0)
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
        if show_ver <= 1 {
            match display_record_v1(&mut resolver, &langs, ver, pf, section, &mut out) {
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
                ver,
                pf,
                section,
                &mut out,
            ) {
                Ok(true) => {}
                Ok(false) => return ExitCode::from(100),
                Err(_) => return fail("failed writing output"),
            }
        }
    }
    if out.flush().is_err() {
        return fail("failed writing output");
    }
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
    let prefs = match load_preferences(&o.prefs) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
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
    let mut out = std::io::BufWriter::new(stdout.lock());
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

/// Resolve a `name` or `name:arch` query to a package index, mirroring
/// apt's FindPkg: explicit arch selects that arch, otherwise the
/// preferred (native) package.
fn resolve_pkg(cache: &sigmaos_apt_cache::cache::Cache, query: &str) -> u32 {
    let (name, arch) = match query.rsplit_once(':') {
        Some((n, a)) if !a.is_empty() => (n, Some(a)),
        _ => (query, None),
    };
    let grp = cache.find_grp(name);
    if grp == 0 {
        return 0;
    }
    match arch {
        Some(a) => cache.grp_find_pkg(grp, a),
        None => cache.grp_find_preferred_pkg(grp, true, &[], &[]),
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
    for name in &pos {
        let pkg = resolve_pkg(&cache, name);
        if pkg == 0 {
            // apt's PackageList::FromCommandLine silently skips names
            // that match nothing.
            continue;
        }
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
    ExitCode::SUCCESS
}

/// `apt-cache showsrc <pkg> [<pkg>...]` — source records from `Sources`
/// indexes in the lists dir. Matches `Package:` names and `Binary:`
/// entries like apt's pkgSrcRecords::Find; `src:` prefix restricts to
/// exact source-package names.
fn cmd_showsrc(args: &[String]) -> ExitCode {
    let mut lists_dir = std::env::var("SIGMAOS_APT_LISTS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_LISTS));
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--lists" => match it.next() {
                Some(d) => lists_dir = PathBuf::from(d),
                None => return fail("--lists requires a directory"),
            },
            s if !s.starts_with('-') => pos.push(s.to_string()),
            _ => {
                eprintln!("apt-cache: unknown option: {a}");
                return usage_code();
            }
        }
    }
    if pos.is_empty() {
        return usage_code();
    }
    let records = match sigmaos_apt_cache::srcrecords::load_dir(&lists_dir) {
        Ok(r) => r,
        Err(e) => return fail(format!("cannot load {}: {e}", lists_dir.display())),
    };
    for arg in &pos {
        let (src_only, name) = match arg.strip_prefix("src:") {
            Some(n) => (true, n),
            None => (false, arg.as_str()),
        };
        let hits = sigmaos_apt_cache::srcrecords::find(&records, name, src_only);
        if hits.is_empty() {
            // apt reports this as a W: warning, not a hard error.
            eprintln!("W: Unable to locate package {arg}");
            continue;
        }
        for rec in hits {
            println!(
                "{}
",
                rec.stanza
            );
        }
    }
    ExitCode::SUCCESS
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

/// Selector/matcher state for `depends`/`rdepends` argument
/// resolution — the `CacheSetHelperVirtuals` + `pkgVersionMatch` port.
struct DepResolver<'a> {
    cache: &'a sigmaos_apt_cache::cache::Cache,
    cfg: &'a config::Config,
    prefs: &'a sigmaos_apt_cache::preferences::Preferences,
    /// Decompressed index files keyed by pkgfile index (TASK selector).
    index_files: std::collections::HashMap<u32, Option<std::rc::Rc<Vec<u8>>>>,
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
        }
    }

    /// `VersionContainerInterface::FromPackage` with the CANDIDATE
    /// selector used by ShowDepends — inserts the candidate version,
    /// or records the package as virtual when it has none.
    fn insert_candidate(&mut self, out: &mut DepQuery, pkg: u32) {
        let v = get_candidate_ver(self.cache, self.prefs, pkg);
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
    fn packages_from_task(&mut self, pattern: &str, arch: &str) -> Vec<u32> {
        let re = format!("^Task:.*[, ]{pattern}([, ]|$)");
        let mut out = Vec::new();
        for grp in self.cache.all_groups() {
            let pkg = self.cache.grp_find_pkg(grp, arch);
            if pkg == 0 {
                continue;
            }
            let ver = get_candidate_ver(self.cache, self.prefs, pkg);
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
            if sigmaos_apt_cache::ere::is_match(
                &re,
                &text,
                sigmaos_apt_cache::ere::EreOpts {
                    icase: false,
                    newline_anchors: true,
                },
            ) {
                out.push(pkg);
            }
        }
        out
    }

    /// `PackageFromFnmatch`/`PackageFromRegEx` shared shape: strip an
    /// `:arch` suffix (unless the suffix itself is a pattern), filter
    /// group names, resolve each group's arch package.
    fn packages_from_glob(
        &self,
        pattern: &str,
        arch_charset: &str,
        is_regex: bool,
    ) -> Option<Vec<u32>> {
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
            if !suffix.chars().any(|c| arch_charset.contains(c)) {
                pat.truncate(pos);
            } else {
                arch = "native".to_string();
            }
            archfound = true;
        }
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
            let matched = if is_regex {
                sigmaos_apt_cache::ere::is_match(
                    &pat,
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
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    /// `CacheSetHelper::PackageFromString` — first successful selector
    /// in PATTERN → PACKAGENAME → TASK → FNMATCH → REGEX order.
    /// PATTERN (`?`/`~` DSL) is not implemented and reports no match.
    fn packages_from_string(&mut self, s: &str) -> Vec<u32> {
        // PACKAGENAME
        let pkgs = pkgs_from_pkgname(self.cache, self.cfg, s);
        if !pkgs.is_empty() {
            return pkgs;
        }
        // TASK: optional :arch suffix, then a trailing '^'.
        let mut task = s.to_string();
        let mut arch = "native".to_string();
        if let Some(pos) = task.rfind(':') {
            arch = task[pos + 1..].to_string();
            task.truncate(pos);
        }
        if !task.is_empty() && task.ends_with('^') {
            task.pop();
            let found = self.packages_from_task(&task, &arch);
            if !found.is_empty() {
                return found;
            }
        }
        // FNMATCH then REGEX.
        if let Some(v) = self.packages_from_glob(s, ".?*[]!", false) {
            return v;
        }
        if let Some(v) = self.packages_from_glob(s, ".?+*|[^$", true) {
            return v;
        }
        Vec::new()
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
            return sigmaos_apt_cache::ere::is_match(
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
        let mut pkgs = self.packages_from_string(&pkg);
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
                    let c = get_candidate_ver(self.cache, self.prefs, p);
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
    if o.pos.is_empty() {
        eprintln!("E: You must give at least one search pattern");
        return ExitCode::from(100);
    }
    let prefs = match load_preferences(&o.prefs) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let cfg = config::system_config();
    let num_patterns = o.pos.len();
    let patterns: Vec<sigmaos_apt_cache::ere::Ere> = o
        .pos
        .iter()
        .map(|p| sigmaos_apt_cache::ere::Ere::new(p))
        .collect();
    let ere_opts = sigmaos_apt_cache::ere::EreOpts {
        icase: true,
        newline_anchors: false,
    };
    let names_only = cfg.find_b("APT::Cache::NamesOnly", false);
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
    if std::io::stdout().flush().is_err() {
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
    let prefs = match load_preferences(&o.prefs) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let cache = match decode_pkgcache(&o.pkgcache, o.arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let cfg = config::system_config();
    let mut resolver = DepResolver::new(&cache, &cfg, &prefs);
    let mut query = DepQuery::default();
    for arg in &o.pos {
        resolver.versions_from_arg(&mut query, arg, false);
    }
    if query.vers.is_empty() && query.virtuals.is_empty() {
        eprintln!("E: No packages found");
        return ExitCode::from(100);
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

/// Strip `-o`/`--option` arguments and record them as config
/// overrides (`CommandLine::ArbItem` → `Conf->Set`). Returns the
/// remaining args, or an exit code on malformed input.
fn extract_cli_options(args: &[String]) -> Result<Vec<String>, ExitCode> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        let (typed, value) = if a == "-o" || a == "--option" {
            i += 1;
            if i >= args.len() {
                eprintln!("E: Option {a} requires an argument.");
                return Err(ExitCode::from(100));
            }
            // Upstream reports argv[I] after consuming the value, so
            // the error names the value argument itself.
            (args[i].as_str(), args[i].as_str())
        } else if let Some(v) = a.strip_prefix("--option=") {
            (a, v)
        } else if a.starts_with("-o") && !a.starts_with("--") && a.len() > 2 {
            (a, &a[2..])
        } else {
            out.push(args[i].clone());
            i += 1;
            continue;
        };
        match value.split_once('=') {
            Some((name, val)) => config::cli_override(name, val),
            None => {
                eprintln!(
                    "E: Option {typed}: Configuration item specification must have an =<val>."
                );
                return Err(ExitCode::from(100));
            }
        }
        i += 1;
    }
    Ok(out)
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = match extract_cli_options(&raw) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if args.iter().any(|a| a == "--help" || a == "-h") {
        help();
    }
    if args.iter().any(|a| a == "showsrc") {
        let rest: Vec<String> = args
            .iter()
            .filter(|a| a.as_str() != "showsrc")
            .cloned()
            .collect();
        return cmd_showsrc(&rest);
    }
    // pkgcache-native commands decode pkgcache.bin directly — no lists dir.
    if let Some(pos) = args.iter().position(|a| a == "pkgcache") {
        let rest: Vec<String> = args[..pos]
            .iter()
            .chain(args[pos + 1..].iter())
            .cloned()
            .collect();
        // Reject a stray --lists flag for this subcommand.
        if args[..pos].iter().any(|a| a == "--lists") {
            eprintln!("apt-cache: --lists does not apply to pkgcache");
            return usage_code();
        }
        return cmd_pkgcache(&rest);
    }
    if let Some(cpos) = args.iter().position(|a| {
        matches!(
            a.as_str(),
            "depends"
                | "rdepends"
                | "madison"
                | "policy"
                | "showpkg"
                | "unmet"
                | "pkgnames"
                | "showauto"
                | "dump"
                | "dotty"
                | "xvcg"
                | "dumpavail"
                | "show"
        )
    }) {
        let cmd = args[cpos].clone();
        // `--lists` keeps its own `show` (record dump) — pkgcache
        // `show` is the default like real apt.
        if cmd == "show" && args.iter().any(|a| a == "--lists") {
            // fall through to the lists-mode loader below
        } else {
            let mut rest = args.clone();
            rest.remove(cpos);
            return match cmd.as_str() {
                "rdepends" => cmd_dep_query(&rest, true),
                "madison" => cmd_madison(&rest),
                "policy" => cmd_policy(&rest),
                "showpkg" => cmd_showpkg(&rest),
                "unmet" => cmd_unmet(&rest),
                "pkgnames" => cmd_pkgnames(&rest),
                "showauto" => cmd_showauto(&rest),
                "dump" => cmd_dump(&rest),
                "dotty" => cmd_dotty(&rest),
                "xvcg" => cmd_xvcg(&rest),
                "dumpavail" => cmd_dumpavail(&rest),
                "show" => cmd_show(&rest),
                _ => cmd_dep_query(&rest, false),
            };
        }
    }
    // `apt-cache stats`/`search` read pkgcache.bin (like real apt); the
    // lists-mode record count remains available via `--lists DIR`.
    if !args.iter().any(|a| a == "--lists") {
        let pos_stats = args.iter().position(|a| a == "stats");
        let pos_search = args.iter().position(|a| a == "search");
        let cmd_pos = match (pos_stats, pos_search) {
            (Some(s), Some(r)) => Some(s.min(r)),
            (Some(s), None) => Some(s),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        };
        if let Some(p) = cmd_pos {
            let cmd = args[p].as_str();
            let mut rest = args.clone();
            rest.remove(p);
            return if cmd == "stats" {
                cmd_stats(&rest)
            } else {
                cmd_search(&rest)
            };
        }
    }
    let (cache, rest) = match load_cache(&args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (cmd, rest) = match rest.split_first() {
        Some(v) => v,
        None => usage(),
    };
    match cmd.as_str() {
        "search" => {
            let query = match rest.first() {
                Some(q) if !q.starts_with('-') => q,
                _ => usage(),
            };
            for rec in cache.search(query) {
                println!("{} - {}", rec.name, rec.description);
            }
            ExitCode::SUCCESS
        }
        "show" => {
            let name = match rest.first() {
                Some(n) if !n.starts_with('-') => n,
                _ => usage(),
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
        _ => usage(),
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
