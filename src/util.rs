//! Helpers ported from apt-pkg: configuration-derived architecture and
//! language lists, the dpkg arch→tuple map (pkgInitArchTupleMap),
//! fnmatch(FNM_CASEFOLD), PackageArchitectureMatchesSpecification and
//! APT::String::LocalitySort.

use crate::config::Config;
use std::collections::HashMap;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// String helpers (strutl.cc)
// ---------------------------------------------------------------------------

pub fn tolower_ascii(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_uppercase() { b + 32 } else { b })
        .map(|b| b as char)
        .collect()
}

/// POSIX fnmatch with FNM_CASEFOLD — supports `*`, `?`, `[...]`, `[!...]`.
pub fn fnmatch(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    fnmatch_inner(&p, &t)
}

fn fnmatch_inner(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star_p = pi;
                    star_t = ti;
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, next)) = match_class(&p[pi..], t[ti]) {
                        if matched {
                            pi += next;
                            ti += 1;
                            continue;
                        }
                    }
                }
                c => {
                    if c.eq_ignore_ascii_case(&t[ti]) {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }
        if star_p != usize::MAX {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
            continue;
        }
        return false;
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match a `[...]` class starting at p[0]=='['. Returns (matched, class_len).
fn match_class(p: &[char], c: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let mut negate = false;
    if i < p.len() && (p[i] == '!' || p[i] == '^') {
        negate = true;
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() && (p[i] != ']' || first) {
        first = false;
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let lo = p[i].to_ascii_lowercase();
            let hi = p[i + 2].to_ascii_lowercase();
            let cl = c.to_ascii_lowercase();
            if cl >= lo && cl <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if p[i].eq_ignore_ascii_case(&c) {
                matched = true;
            }
            i += 1;
        }
    }
    if i >= p.len() {
        return None; // unterminated — treat '[' literally
    }
    Some((matched != negate, i + 1))
}

// ---------------------------------------------------------------------------
// APT::Configuration::getArchitectures / getLanguages / variants
// ---------------------------------------------------------------------------

/// debSystem::ArchitecturesSupported + getArchitectures merge rules.
pub fn get_architectures(cfg: &Config) -> Vec<String> {
    let arch = cfg.find("APT::Architecture", "");
    let mut archs: Vec<String> = cfg
        .find_vector("APT::Architectures", "", false)
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    if archs.is_empty() {
        // _system->ArchitecturesSupported(): APT::Architecture plus the
        // output of `dpkg --print-foreign-architectures`.
        if !arch.is_empty() {
            archs.push(arch.clone());
        }
        if let Ok(out) = std::process::Command::new(cfg.find("Dir::Bin::dpkg", "/usr/bin/dpkg"))
            .args(["--print-foreign-architectures"])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    for a in line.split_whitespace() {
                        if !archs.contains(&a.to_string()) {
                            archs.push(a.to_string());
                        }
                    }
                }
            }
        }
    }
    if archs.is_empty() || !archs.contains(&arch) {
        archs.insert(0, arch);
    }
    // dedup preserving order, drop empties
    let mut seen = std::collections::HashSet::new();
    archs.retain(|a| !a.is_empty() && seen.insert(a.clone()));
    // remove barbarian architectures
    let barbarian: Vec<String> = cfg
        .find_vector("APT::BarbarianArchitectures", "", false)
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    archs.retain(|a| !barbarian.contains(a));
    archs
}

fn dpkg_data_file(cfg: &Config, key: &str, default_name: &str) -> String {
    cfg.find_file(key, &format!("/usr/share/dpkg/{default_name}"))
}

/// pkgInitArchTupleMap — arch → <abi>-<libc>-<kernel>-<cpu> tuple table.
fn arch_tuple_map(cfg: &Config) -> &'static HashMap<String, Vec<String>> {
    static MAP: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = HashMap::new();
        let tuplepath = dpkg_data_file(cfg, "Dir::dpkg::tupletable", "tupletable");
        let tripletpath = dpkg_data_file(cfg, "Dir::dpkg::triplettable", "triplettable");
        let cpupath = dpkg_data_file(cfg, "Dir::dpkg::cputable", "cputable");

        let mut cpus: Vec<String> = Vec::new();
        if let Ok(text) = std::fs::read_to_string(&cpupath) {
            for line in text.lines() {
                if line.starts_with('#') || line.is_empty() {
                    continue;
                }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let Some(cpu) = cols.first() {
                    cpus.push(cpu.trim().to_string());
                }
            }
        }

        let table = if std::path::Path::new(&tuplepath).exists() {
            std::fs::read_to_string(&tuplepath)
        } else {
            std::fs::read_to_string(&tripletpath)
        };
        if let Ok(text) = table {
            for line in text.lines() {
                if line.starts_with('#') || line.is_empty() {
                    continue;
                }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 2 {
                    continue;
                }
                let tuple = cols[0].trim();
                let arch = cols[1].trim();
                if !tuple.contains("<cpu>") && !arch.contains("<cpu>") {
                    map.insert(
                        arch.to_string(),
                        tuple.split('-').map(|s| s.to_string()).collect(),
                    );
                } else {
                    for cpu in &cpus {
                        map.insert(
                            arch.replace("<cpu>", cpu),
                            tuple
                                .replace("<cpu>", cpu)
                                .split('-')
                                .map(|s| s.to_string())
                                .collect(),
                        );
                    }
                }
            }
        }
        map
    })
}

/// ArchToTuple — 3-tuple result gets "base" prepended (triplet compat).
fn arch_to_tuple(map: &HashMap<String, Vec<String>>, arch: &str) -> Vec<String> {
    let stripped = arch.strip_prefix("linux-").unwrap_or(arch);
    match map.get(stripped).or_else(|| map.get(arch)) {
        Some(t) => {
            let mut r = t.clone();
            if r.len() == 3 {
                r.insert(0, "base".to_string());
            }
            r
        }
        None => Vec::new(),
    }
}

fn pattern_to_tuple(map: &HashMap<String, Vec<String>>, arch: &str) -> Vec<String> {
    let mut tuple: Vec<String> = arch.split('-').map(|s| s.to_string()).collect();
    if tuple.iter().any(|s| s == "any") || arch.contains('*') {
        while tuple.len() < 4 {
            tuple.insert(0, "any".to_string());
        }
        return tuple;
    }
    arch_to_tuple(map, arch)
}

/// CompleteArch — full <abi>-<libc>-<kernel>-<cpu> string for matching.
fn complete_arch(map: &HashMap<String, Vec<String>>, arch: &str, is_pattern: bool) -> String {
    let mut tuple = if is_pattern {
        pattern_to_tuple(map, arch)
    } else {
        arch_to_tuple(map, arch)
    };
    if arch.ends_with('-') || arch.starts_with('-') {
        return "invalid-invalid-invalid-invalid".to_string();
    }
    if tuple.is_empty() {
        let mut t: Vec<String> = arch.split('-').map(|s| s.to_string()).collect();
        match t.len() {
            1 => {
                t.insert(0, "linux".to_string());
                t.insert(0, "gnu".to_string());
                t.insert(0, "base".to_string());
            }
            2 => {
                t.insert(0, "gnu".to_string());
                t.insert(0, "base".to_string());
            }
            3 => {
                t.insert(0, "base".to_string());
            }
            _ => {}
        }
        tuple = t;
    }
    for s in tuple.iter_mut() {
        if s == "any" {
            *s = "*".to_string();
        }
    }
    tuple.join("-")
}

/// PackageArchitectureMatchesSpecification — `arch` may be a literal arch
/// or a `<abi>-<libc>-<kernel>-<cpu>` glob; is_pattern flips match dir.
pub struct ArchSpec {
    literal: String,
    complete: String,
    is_pattern: bool,
    map: &'static HashMap<String, Vec<String>>,
}

impl ArchSpec {
    pub fn new(cfg: &Config, pattern: &str, is_pattern: bool) -> Self {
        let map = arch_tuple_map(cfg);
        let complete = complete_arch(map, pattern, is_pattern);
        ArchSpec {
            literal: pattern.to_string(),
            complete,
            is_pattern,
            map,
        }
    }

    pub fn matches(&self, arch: &str) -> bool {
        if self.literal == arch || self.complete == arch {
            return true;
        }
        let pkgarch = complete_arch(self.map, arch, !self.is_pattern);
        if self.is_pattern {
            fnmatch(&self.complete, &pkgarch)
        } else {
            fnmatch(&pkgarch, &self.complete)
        }
    }
}

// ---------------------------------------------------------------------------
// APT::Configuration::getLanguages
// ---------------------------------------------------------------------------

/// Returns (codes, all_codes) like getLanguages(All=false/true, Cached=true).
/// `lists_dir` is Dir::State::lists; env vars LC_MESSAGES/LANGUAGE honored.
pub fn get_languages(cfg: &Config, all: bool) -> Vec<String> {
    // builtin: language codes found in Translation-* files under lists dir
    let mut builtin: Vec<String> = vec!["none".to_string()];
    let lists = cfg.find_dir("Dir::State::lists", "/var/lib/apt/lists");
    if let Ok(rd) = std::fs::read_dir(&lists) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().replace("%5f", "_");
            let bytes = name.as_bytes();
            // find last '-' then last '_' before it
            let dash = name.rfind('-');
            let Some(dash) = dash else { continue };
            let before = &name[..dash];
            let Some(under) = before.rfind('_') else {
                continue;
            };
            if under >= dash {
                continue;
            }
            if &name[under + 1..dash] != "Translation" {
                continue;
            }
            let c = &name[dash + 1..];
            if c.is_empty() || c == "en" {
                continue;
            }
            if !c.chars().all(|ch| ch.is_ascii_alphabetic() || ch == '_') {
                continue;
            }
            if !builtin.contains(&c.to_string()) {
                builtin.push(c.to_string());
            }
            let _ = bytes;
        }
    }

    // deprecated APT::Acquire::Translation shortcut
    let old_acquire = cfg.find("APT::Acquire::Translation", "");
    if !old_acquire.is_empty() && old_acquire != "environment" {
        let mut codes = Vec::new();
        if old_acquire != "none" {
            codes.push(old_acquire.clone());
        }
        codes.push("en".to_string());
        let mut all_codes = codes.clone();
        for b in &builtin {
            if !all_codes.contains(b) {
                all_codes.push(b.clone());
            }
        }
        return if all { all_codes } else { codes };
    }

    // environment language codes
    let env_msg = std::env::var("LC_ALL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("LC_MESSAGES").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("LANG").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "C".to_string());
    // setlocale(LC_MESSAGES,NULL) approximates LANG/LC_* — close enough.
    let len_short = env_msg.find('_').unwrap_or(2).min(env_msg.len());
    let len_long = env_msg
        .find(['.', '@'])
        .unwrap_or(len_short + 3)
        .min(env_msg.len());
    let env_long = &env_msg[..len_long];
    let env_short = &env_long[..len_short.min(env_long.len())];

    let mut environment: Vec<String> = Vec::new();
    if env_short != "C" {
        if env_long != env_short {
            environment.push(env_long.to_string());
        }
        environment.push(env_short.to_string());
        let lang_env = std::env::var("LANGUAGE").unwrap_or_default();
        let mut added = 0;
        for e in lang_env.split(':') {
            if added >= 3 {
                break;
            }
            if e.is_empty() || e == "en" || e == env_long || e == env_short {
                continue;
            }
            if environment.contains(&e.to_string()) {
                continue;
            }
            added += 1;
            environment.push(e.to_string());
        }
    } else {
        environment.push("en".to_string());
    }

    let lang_cfg = cfg.find_vector("Acquire::Languages", "environment,en", false);
    let mut codes: Vec<String> = Vec::new();
    let mut all_codes: Vec<String> = Vec::new();
    let mut none_seen = false;
    for l in &lang_cfg {
        if l == "environment" {
            for e in &environment {
                if all_codes.contains(e) {
                    continue;
                }
                if !none_seen {
                    codes.push(e.clone());
                }
                all_codes.push(e.clone());
            }
            continue;
        } else if l == "none" {
            none_seen = true;
            continue;
        } else if all_codes.contains(l) {
            continue;
        }
        if !none_seen {
            codes.push(l.clone());
        }
        all_codes.push(l.clone());
    }

    if !all_codes.is_empty() {
        for b in &builtin {
            if !all_codes.contains(b) {
                all_codes.push(b.clone());
            }
        }
    } else {
        all_codes.push("none".to_string());
    }

    if all {
        all_codes
    } else {
        codes
    }
}

// ---------------------------------------------------------------------------
// APT::String::LocalitySort (strutl.cc)
// ---------------------------------------------------------------------------

/// Sort indices by (pkgfile_idx, offset) — the locality ordering used for
/// description/record iteration in showsrc/madison-style output.
pub fn locality_sort<T: Copy>(items: &mut [T], key: impl Fn(&T) -> (u32, u64)) {
    items.sort_by_key(|t| key(t));
}

// ---------------------------------------------------------------------------
// Architecture variants (getArchitectureVariants) — needed for the
// ";variant" suffix in the cache Architectures string and arch matching.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ArchVariant {
    pub name: String,
    pub base: String,
    pub cpuflags: Vec<String>,
    pub supplants: Vec<String>,
}

fn cpu_flags() -> &'static std::collections::HashSet<String> {
    static FLAGS: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    FLAGS.get_or_init(|| {
        let mut flags = std::collections::HashSet::new();
        let path = "/proc/cpuinfo";
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("flags\t") {
                    let rest = rest.trim_start_matches(':').trim_start();
                    if flags.is_empty() {
                        for f in rest.split_whitespace() {
                            flags.insert(f.to_string());
                        }
                    } else {
                        let have: std::collections::HashSet<String> =
                            rest.split_whitespace().map(|s| s.to_string()).collect();
                        flags.retain(|f| have.contains(f));
                    }
                }
            }
        }
        flags
    })
}

pub fn get_architecture_variants(cfg: &Config, archs: &[String]) -> Vec<ArchVariant> {
    let configured: Vec<String> = cfg
        .find_vector("APT::Architecture-Variants", "", false)
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let auto_detect = configured.len() == 1 && configured[0] == "auto";
    let cpu = cpu_flags();
    let tablepath = cfg.find_file("Dir::dpkg::varianttable", "/usr/share/dpkg/varianttable");
    let mut variants: Vec<ArchVariant> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(&tablepath) {
        for line in text.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 3 {
                continue;
            }
            let var = ArchVariant {
                name: cols[0].to_string(),
                base: cols[1].to_string(),
                cpuflags: cols[2].split(',').map(|s| s.to_string()).collect(),
                supplants: Vec::new(),
            };
            if !archs.contains(&var.base) {
                continue;
            }
            let is_auto = var.cpuflags.iter().all(|f| cpu.contains(f));
            let enabled = configured.contains(&var.name) || (auto_detect && is_auto);
            if enabled {
                variants.push(var);
            }
        }
    }
    // supplants
    for i in 0..variants.len() {
        let base = variants[i].base.clone();
        let later: Vec<String> = variants[i + 1..]
            .iter()
            .filter(|v| v.base == base)
            .map(|v| v.name.clone())
            .collect();
        variants[i].supplants.push(base);
        variants[i].supplants.extend(later);
    }
    // order by configured preference
    variants.sort_by_key(|v| {
        configured
            .iter()
            .position(|c| c == &v.name)
            .unwrap_or(usize::MAX)
    });
    variants
}

/// dpkg native architecture (`dpkg --print-architecture`) with a
/// compile-time uname fallback — the driver-side `@ARCH@` placeholder.
pub fn native_arch() -> Option<String> {
    if let Ok(out) = std::process::Command::new("dpkg")
        .args(["--print-architecture"])
        .output()
    {
        if out.status.success() {
            let a = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !a.is_empty() {
                return Some(a);
            }
        }
    }
    Some(
        match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "arm" => "armhf",
            other => other,
        }
        .to_string(),
    )
}

/// `SizeToStr` (apt-pkg/contrib/strutl.cc) — human-readable size with
/// `,` thousands separators and k/M/G/T/P/E/Z/Y suffixes (÷1000 steps).
pub fn size_to_str(size: f64) -> String {
    /// `%'` flag: insert `,` every three integer digits.
    fn grouped(int_part: &str, frac: &str) -> String {
        let (neg, digits) = match int_part.strip_prefix('-') {
            Some(d) => ("-", d),
            None => ("", int_part),
        };
        let mut out = String::with_capacity(int_part.len() + 8);
        out.push_str(neg);
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i) % 3 == 0 {
                out.push(',');
            }
            out.push(c);
        }
        out.push_str(frac);
        out
    }

    let ext = ['\0', 'k', 'M', 'G', 'T', 'P', 'E', 'Z', 'Y'];
    let mut a = size.abs();
    let mut i = 0usize;
    while i <= 8 {
        if a < 100.0 && i != 0 {
            // "%.1f %c"
            let s = format!("{a:.1}");
            let (int, frac) = s.split_once('.').unwrap_or((&s, ""));
            return format!("{} {}", grouped(int, &format!(".{frac}")), ext[i]);
        }
        if a < 10000.0 {
            // "%.0f %c"
            let s = format!("{a:.0}");
            return format!("{} {}", grouped(&s, ""), ext[i]);
        }
        a /= 1000.0;
        i += 1;
    }
    String::new()
}

/// `TimeRFC1123(t, NumericTimezone=true)` — "%a, %d %b %Y %H:%M:%S
/// +0000" in the C locale, computed without libc.
pub fn time_rfc1123(ts: i64) -> String {
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    // days=0 is Thursday; index into Sun-first weekday table.
    let wd = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][(days + 4).rem_euclid(7) as usize];
    format!(
        "{wd}, {d:02} {} {year} {:02}:{:02}:{:02} +0000",
        MON[(m - 1) as usize],
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}
