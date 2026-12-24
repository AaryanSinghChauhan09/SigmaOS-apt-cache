#![forbid(unsafe_code)]
//! SigmaOS-apt-cache — apt-cache-style package metadata query.
//!
//! Loads `Packages` indexes from the APT lists directory
//! (`/var/lib/apt/lists`, or `--lists DIR` / `$SIGMAOS_APT_LISTS`)
//! and answers `search`, `show`, and `stats` queries.

use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_apt_cache::config;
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
         \x20                   dump, dotty [pkg...]\n\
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
    let arch = cfg.find("APT::Architecture", "").to_string();
    let arch = if arch.is_empty() {
        sigmaos_apt_cache::util::native_arch().unwrap_or_else(|| "amd64".to_string())
    } else {
        arch
    };
    sources::origin_map(&entries, &arch)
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
    let candidate = candidate_version(&cache, &prefs, pkg);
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
        let marker = if Some(ver) == candidate {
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

/// `apt-cache depends|rdepends <pkg>` over the pkgCache dep chains.
fn cmd_dep_query(args: &[String], reverse: bool) -> ExitCode {
    let o = match parse_pkgcache_opts(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (path, arch, pos) = (o.pkgcache, o.arch, o.pos);
    let name = match pos.first() {
        Some(n) => n.clone(),
        None => return usage_code(),
    };
    let cache = match decode_pkgcache(&path, arch) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let grp = cache.find_grp(&name);
    if grp == 0 {
        return fail(format!("package not found: {name}"));
    }
    let mut pkg = cache.grp_first_pkg(grp);
    let mut found = false;
    while pkg != 0 {
        // PKG_NEXT can cross groups on hash collisions — verify membership.
        if cache.pkg_group(pkg) != grp {
            break;
        }
        found = true;
        let parch = cache.pkg_arch(pkg).unwrap_or("");
        if reverse {
            for (t, pname, pver, clause) in cache.pkg_rdeps(pkg) {
                let tname = sigmaos_apt_cache::cache::DEP_TYPE_NAMES
                    .get(t as usize)
                    .copied()
                    .unwrap_or("");
                println!("{name} ({parch})");
                println!("  {tname}: {pname} {pver} requires {clause}");
            }
        } else {
            for ver in cache.pkg_versions(pkg) {
                let vstr = cache.ver_str(ver).unwrap_or("");
                println!("{name} {vstr} ({parch})");
                for (t, clause) in cache.ver_dep_clauses(ver) {
                    let tname = sigmaos_apt_cache::cache::DEP_TYPE_NAMES
                        .get(t as usize)
                        .copied()
                        .unwrap_or("");
                    println!("  {tname}: {clause}");
                }
            }
        }
        pkg = cache.grp_next_pkg(grp, pkg);
    }
    if !found {
        return fail(format!("package not found: {name}"));
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
                | "dump"
                | "dotty"
        )
    }) {
        let cmd = args[cpos].clone();
        let mut rest = args.clone();
        rest.remove(cpos);
        return match cmd.as_str() {
            "rdepends" => cmd_dep_query(&rest, true),
            "madison" => cmd_madison(&rest),
            "policy" => cmd_policy(&rest),
            "showpkg" => cmd_showpkg(&rest),
            "unmet" => cmd_unmet(&rest),
            "pkgnames" => cmd_pkgnames(&rest),
            "dump" => cmd_dump(&rest),
            "dotty" => cmd_dotty(&rest),
            _ => cmd_dep_query(&rest, false),
        };
    }
    // `apt-cache stats` reads pkgcache.bin (like real apt); the
    // lists-mode record count remains available via `--lists DIR`.
    if args.iter().any(|a| a == "stats") && !args.iter().any(|a| a == "--lists") {
        let mut rest = args.clone();
        if let Some(p) = rest.iter().position(|a| a == "stats") {
            rest.remove(p);
        }
        return cmd_stats(&rest);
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
