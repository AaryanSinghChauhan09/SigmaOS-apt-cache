//! Small helpers ported from `apt-pkg/contrib/strutl.cc` and
//! `apt-pkg/fileutl.cc` needed by the cache generator: `::URI`
//! parsing, `URItoFileName`, `ParseQuoteWord`, path combinators,
//! `checkArchitecture`/`getBuildProfiles`.

use std::path::Path;

use crate::config::{vectorize, Config};
use crate::util;

/// `::URI` — the subset of fields the generator needs.
#[derive(Debug, Default, Clone)]
pub struct Uri {
    pub access: String,
    pub path: String,
    pub host: String,
    pub user: String,
    pub password: String,
    pub port: u32,
}

/// `DeQuoteString` — %XX dequote used for user/password.
fn dequote(s: &str) -> String {
    let b = s.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        if b[i] == b'%' && i + 2 < n && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit()
        {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(0) as char);
            i += 3;
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

impl Uri {
    /// `URI::CopyFrom`.
    pub fn parse(u: &str) -> Uri {
        let b = u.as_bytes();
        let n = b.len();
        // first ':' separates the scheme
        let first_colon = b.iter().position(|&c| c == b':').unwrap_or(n);
        // '//'-prefixed → host part runs to first unbracketed '/'
        let mut single_slash = first_colon;
        if first_colon + 3 < n && b[first_colon + 1] == b'/' && b[first_colon + 2] == b'/' {
            single_slash = first_colon + 3;
        }
        let mut in_bracket = false;
        let mut i = single_slash;
        while i < n && (b[i] != b'/' || in_bracket) {
            if b[i] == b'[' {
                in_bracket = true;
            }
            if in_bracket && b[i] == b']' {
                in_bracket = false;
            }
            i += 1;
        }
        let single_slash = i.min(n);

        let mut uri = Uri {
            access: u[..first_colon].to_string(),
            ..Default::default()
        };
        if single_slash < n {
            uri.path = u[single_slash..].to_string();
        }
        if uri.path.is_empty() {
            uri.path = "/".to_string();
        }

        // authority part: after scheme ':' (+ '//' if present)
        let mut fc = first_colon;
        if fc + 2 < n && b[fc + 1] == b'/' && b[fc + 2] == b'/' {
            fc += 3;
        } else {
            fc += 1;
        }
        if fc >= n {
            return uri;
        }
        if fc > single_slash {
            fc = single_slash;
        }
        let mut j = fc + 1;
        if j > single_slash {
            j = single_slash;
        }
        // last '@' between j..single_slash
        let at = u[j..single_slash]
            .rfind('@')
            .map(|p| j + p)
            .unwrap_or(single_slash);
        let second_colon = u[j..at].find(':').map(|p| j + p);

        if at == single_slash {
            if fc < single_slash {
                uri.host = u[fc..single_slash].to_string();
            }
        } else {
            uri.host = u[at + 1..single_slash].to_string();
            let sc = second_colon.unwrap_or(at);
            uri.user = dequote(&u[fc..sc]);
            if sc < at {
                uri.password = dequote(&u[sc + 1..at]);
            }
        }

        // strip [ ] from host, remember bracket end for port detection
        let hb = uri.host.as_bytes();
        let mut host = String::with_capacity(uri.host.len());
        let mut in_bracket = false;
        let mut port_end = 0usize;
        let mut k = 0usize;
        while k < hb.len() {
            if hb[k] == b'[' {
                in_bracket = true;
                k += 1;
                continue;
            }
            if in_bracket && hb[k] == b']' {
                in_bracket = false;
                port_end = host.len();
                k += 1;
                continue;
            }
            host.push(hb[k] as char);
            k += 1;
        }
        if in_bracket {
            uri.host.clear();
            return uri;
        }
        uri.host = host;

        if let Some(pos) = uri.host.rfind(':') {
            if pos >= port_end {
                uri.port = uri.host[pos + 1..].parse::<u32>().unwrap_or(0);
                uri.host.truncate(pos);
            }
        }
        uri
    }

    /// `URI::operator string` — scheme://[user[:pass]@]host[:port]/path.
    pub fn to_uri_string(&self) -> String {
        let mut res = String::new();
        if !self.access.is_empty() {
            res.push_str(&self.access);
            res.push(':');
        }
        if !self.host.is_empty() {
            if !self.access.is_empty() {
                res.push_str("//");
            }
            if !self.user.is_empty() {
                res.push_str(&crate::config::quote_string(&self.user, ":/?#[]@"));
                if !self.password.is_empty() {
                    res.push(':');
                    res.push_str(&crate::config::quote_string(&self.password, ":/?#[]@"));
                }
                res.push('@');
            }
            if !self.access.is_empty() && self.host.contains(['/', ':']) {
                res.push('[');
                res.push_str(&self.host);
                res.push(']');
            } else {
                res.push_str(&self.host);
            }
            if self.port != 0 {
                res.push(':');
                res.push_str(&self.port.to_string());
            }
        }
        if !self.path.is_empty() {
            if !self.path.starts_with('/') {
                res.push('/');
            }
            res.push_str(&self.path);
        }
        res
    }

    /// `URI::SiteOnly` — scheme://host[:port].
    pub fn site_only(u: &str) -> String {
        let mut x = Uri::parse(u);
        x.user.clear();
        x.password.clear();
        x.path.clear();
        x.to_uri_string()
    }

    /// `URI::ArchiveOnly` — scheme://host/path (trailing '/' stripped).
    pub fn archive_only(u: &str) -> String {
        let mut x = Uri::parse(u);
        x.user.clear();
        x.password.clear();
        if x.path.ends_with('/') {
            x.path.pop();
        }
        x.to_uri_string()
    }
}

/// `pkgAcquire::URIEncode` — quote chars in `Acquire::URIEncode`
/// (default "+~ ") plus everything QuoteString encodes.
pub fn uri_encode(cfg: &Config, s: &str) -> String {
    let bad = cfg.find("Acquire::URIEncode", "+~ ");
    crate::config::quote_string(s, &bad)
}

/// `URItoFileName` — unique on-disk name for a URI.
pub fn uri_to_file_name(uri: &str) -> String {
    // upstream clears User/Password/Access then stringifies: with an
    // empty Access there is no scheme, no "//" and no bracket escaping,
    // so the string is host[:port] + path.
    let u = Uri::parse(uri);
    let mut s = String::new();
    s.push_str(&u.host);
    if u.port != 0 {
        s.push(':');
        s.push_str(&u.port.to_string());
    }
    s.push_str(&u.path);
    // QuoteString(U, "\\|{}[]<>\"^~_=!@#$%^&*") then '/' → '_'
    let quoted = crate::config::quote_string(&s, "\\|{}[]<>\"^~_=!@#$%^&*");
    quoted.replace('/', "_")
}

/// `ParseQuoteWord` — grab one word, %XX-dequote, strip '"'.
/// Advances `pos` past trailing whitespace. Returns false when the
/// word is empty or a quote/bracket is unterminated.
pub fn parse_quote_word(s: &str, pos: &mut usize) -> Option<String> {
    let b = s.as_bytes();
    let n = b.len();
    let mut c = *pos;
    while c < n && b[c] == b' ' {
        c += 1;
    }
    if c >= n {
        *pos = c;
        return None;
    }
    // word end: first isspace, honoring "..." and [...]
    let mut e = c;
    while e < n && !is_space_ascii_pub(b[e]) {
        if b[e] == b'"' {
            let p = s[e + 1..].find('"')?;
            e += p + 2;
            continue;
        }
        if b[e] == b'[' {
            let p = s[e + 1..].find(']')?;
            e += p + 2;
            continue;
        }
        e += 1;
    }
    // dequote [c, e)
    let mut res = String::with_capacity(e - c);
    let mut i = c;
    while i < e {
        if b[i] == b'%' && i + 2 < e + 1 && i + 2 <= e {
            // upstream: Start + 2 < C means i+2 < e... actually `Start + 2 < C`
            if i + 2 < e && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
                res.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(0) as char);
                i += 3;
                continue;
            }
        }
        if b[i] != b'"' {
            res.push(b[i] as char);
        }
        i += 1;
    }
    // skip trailing whitespace
    while e < n && is_space_ascii_pub(b[e]) {
        e += 1;
    }
    *pos = e;
    Some(res)
}

#[inline]
pub fn is_space_ascii_pub(b: u8) -> bool {
    (9..=13).contains(&b) || b == b' '
}

/// `FindMultiValue` — field value → whitespace-split tokens,
/// duplicates/empties dropped.
pub fn find_multi_value(section: &crate::tagfile::TagSection, field: &str) -> Vec<String> {
    let mut values = section.find_s(field);
    values = values
        .chars()
        .map(|c| if is_space_ascii_pub(c as u8) { ' ' } else { c })
        .collect();
    vectorize(&values, ' ')
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect()
}

/// `APT::Configuration::checkArchitecture`.
pub fn check_architecture(cfg: &Config, arch: &str) -> bool {
    if arch == "all" {
        return true;
    }
    util::get_architectures(cfg).contains(&arch.to_string())
}

/// `APT::Configuration::getBuildProfiles`.
pub fn get_build_profiles(cfg: &Config) -> Vec<String> {
    // env DEB_BUILD_PROFILES overrides list order upstream; the env
    // value replaces spaces with ',' then is used as the FindVector
    // default while the config value wins.
    let mut env = std::env::var("DEB_BUILD_PROFILES").unwrap_or_default();
    if !env.is_empty() {
        env = env.replace(' ', ",");
        let bp = cfg.find("APT::Build-Profiles", "");
        // upstream temporarily clears then restores — net effect:
        // FindVector(key, env) where env is the comma-joined default.
        let _ = bp;
        return cfg
            .find_vector("APT::Build-Profiles", &env, true)
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
    }
    cfg.find_vector("APT::Build-Profiles", "", true)
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect()
}

// -- path helpers (fileutl.cc) ----------------------------------------------
//
// `config::fl_not_dir`/`fl_extension` already match upstream (whole-string
// `rfind`, whole string when no match). The wrappers below keep the
// generator-side call sites on one module.

/// `flNotFile` — directory part of the path, INCLUDING the trailing
/// '/'; `"./"` when there is no slash.
pub fn fl_not_file(p: &str) -> String {
    match p.rfind('/') {
        Some(i) => p[..=i].to_string(),
        None => "./".to_string(),
    }
}

/// `flNotDir` — basename after the last '/'; the whole string when
/// there is no slash.
pub fn fl_not_dir(p: &str) -> String {
    crate::config::fl_not_dir(p)
}

/// `flCombine` — join with '/'. Empty `file` yields an EMPTY string
/// upstream (not `dir`); absolute or `./`-prefixed file passes through.
pub fn fl_combine(dir: &str, file: &str) -> String {
    if file.is_empty() {
        return String::new();
    }
    if file.starts_with('/') || dir.is_empty() || file.starts_with("./") {
        return file.to_string();
    }
    if dir.ends_with('/') {
        format!("{}{}", dir, file)
    } else {
        format!("{}/{}", dir, file)
    }
}

/// `flExtension` — text after the LAST '.' of the whole path; the
/// whole path when there is no '.' at all (upstream quirk).
pub fn fl_extension(p: &str) -> String {
    crate::config::fl_extension(p)
}

/// `flAbsPath` — `realpath(3)`: resolves symlinks and `.`/`..`;
/// empty string + queued error on failure.
pub fn fl_abs_path(p: &str) -> String {
    if p == "/nonexistent/stdin" {
        return p.to_string();
    }
    match std::fs::canonicalize(p) {
        Ok(c) => c.to_string_lossy().into_owned(),
        Err(e) => {
            crate::err::error(format!("realpath: flAbsPath on {p} failed: {e}"));
            String::new()
        }
    }
}

/// `FileExists` — true for regular files AND directories/links.
pub fn file_exists(p: &str) -> bool {
    Path::new(p).exists()
}

/// `RealFileExists` — regular file only.
pub fn real_file_exists(p: &str) -> bool {
    Path::new(p).is_file()
}

/// `DirectoryExists`.
pub fn directory_exists(p: &str) -> bool {
    Path::new(p).is_dir()
}

/// stat size + mtime (seconds) of a file; None when missing.
pub fn file_stat(p: &str) -> Option<(u64, i64)> {
    let md = std::fs::metadata(p).ok()?;
    let size = md.len();
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Some((size, mtime))
}

/// `GetModificationTime` — mtime seconds, 0 on error.
pub fn modification_time(p: &str) -> i64 {
    file_stat(p).map(|(_, m)| m).unwrap_or(0)
}

/// `Configuration::MatchAgainstConfig` — any pattern under
/// `Dir::Ignore-Files-Silently` matching `str` (ERE, icase).
pub fn match_against_config(cfg: &Config, root: &str, s: &str) -> bool {
    for pat in cfg.subtree_values(root) {
        if crate::config::ere_match(&pat, s).unwrap_or(false) {
            return true;
        }
    }
    false
}

/// `GetListOfFilesInDir(Dir, Ext, SortList)` — non-recursive listing
/// with upstream's filtering: dotfiles skipped, only regular files,
/// extension whitelist (a name with no '.' counts as no-extension),
/// run-parts-style character check, trailing-'.' rejection, and
/// `Dir::Ignore-Files-Silently` suppressing the notices.
pub fn list_of_files_in_dir(cfg: &Config, dir: &str, exts: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    if !directory_exists(dir) {
        crate::err::error(format!(
            "List of files can't be created as '{dir}' is not a directory"
        ));
        return out;
    }
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            crate::err::error(format!("Unable to read {dir}: {e}"));
            return out;
        }
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        // skip "hidden" files
        if name.starts_with('.') {
            continue;
        }
        let file = fl_combine(dir, &name);
        // Make sure it is a file and not something else. Upstream keys
        // off d_type but falls back to stat for non-DT_REG entries —
        // a symlink to a regular file is accepted.
        let d_type_reg = ent.file_type().map(|t| t.is_file()).unwrap_or(false);
        if !d_type_reg && !real_file_exists(&file) {
            let d_ext = fl_extension(&name);
            let is_dir = directory_exists(&file);
            if is_dir && (d_ext.is_empty() || !exts.iter().any(|x| *x == d_ext)) {
                continue;
            }
            if !match_against_config(cfg, "Dir::Ignore-Files-Silently", &name) {
                crate::err::notice(format!(
                    "Ignoring '{name}' in directory '{dir}' as it is not a regular file"
                ));
            }
            continue;
        }
        // extension check: flExtension(name)==name means no extension
        if !exts.is_empty() {
            let d_ext = fl_extension(&name);
            if d_ext == name {
                // no extension
                if !exts.iter().any(|x| x.is_empty()) {
                    if !match_against_config(cfg, "Dir::Ignore-Files-Silently", &name) {
                        crate::err::notice(format!(
                            "Ignoring file '{name}' in directory '{dir}' as it has no filename extension"
                        ));
                    }
                    continue;
                }
            } else if !exts.iter().any(|x| *x == d_ext) {
                if !match_against_config(cfg, "Dir::Ignore-Files-Silently", &name) {
                    crate::err::notice(format!(
                        "Ignoring file '{name}' in directory '{dir}' as it has an invalid filename extension"
                    ));
                }
                continue;
            }
        }
        // run-parts-style character check (period allowed since Ext
        // is non-empty here)
        let mut bad = false;
        for &c in name.as_bytes() {
            if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b':' || c == b'.') {
                bad = true;
                break;
            }
        }
        if bad || name.ends_with('.') {
            continue;
        }
        out.push(file);
    }
    out.sort();
    out
}

/// `CreateDirectory` — mkdir -p semantics; returns success.
pub fn create_directory(dir: &str) {
    let _ = std::fs::create_dir_all(dir);
}
