//! `cachefilter-patterns` port — the aptitude-style `?`/`~` pattern
//! DSL used by `PackageFromPattern` (the first selector stage of
//! `PackageFromString`).
//!
//! Two halves, mirroring upstream:
//!  - `PatternTreeParser`: recursive-descent parser producing a node
//!    tree with byte-exact error spans (`input:start-end: error:`).
//!  - `PatternParser::aPattern`/`aWord`: compiles the tree into a
//!    `Matcher` tree. Regex arguments are compiled eagerly; a
//!    `regcomp` failure queues `Regex compilation error - ...` and
//!    yields an always-false matcher (upstream `BaseRegexMatcher`).
//!
//! Matchers evaluate against package (`PkgIterator`) and version
//! (`VerIterator`) records; `PackageMatcher` kinds forward a version
//! to its parent package exactly like upstream.

use crate::cache::{flag, Cache};
use crate::config::Config;
use crate::depcache::DepCache;
use crate::ere::{Ere, EreOpts};
use crate::util::{self, ArchSpec};

// pkgCache::Dep::DepType
const DEP_DEPENDS: u8 = 1;
const DEP_PREDEPENDS: u8 = 2;
const DEP_SUGGESTS: u8 = 3;
const DEP_RECOMMENDS: u8 = 4;
const DEP_CONFLICTS: u8 = 5;
const DEP_REPLACES: u8 = 6;
const DEP_OBSOLETES: u8 = 7;
const DEP_DPKG_BREAKS: u8 = 8;
const DEP_ENHANCES: u8 = 9;
// pkgCache::Flag::PkgFlags
const FLAG_ESSENTIAL: u8 = 1 << 3;
// pkgCache::State::PkgCurrentState::ConfigFiles
const CURRENT_CONFIG_FILES: u8 = 5;

/// `REG_EXTENDED|REG_ICASE|REG_NOSUB` — every matcher-side regcomp.
const ERE_ICASE: EreOpts = EreOpts {
    icase: true,
    newline_anchors: false,
};

// ---------------------------------------------------------------------------
// PatternTreeParser
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum Node {
    /// PatternNode — `?term`, `?term(args...)`, `~x` short forms.
    Pattern {
        start: usize,
        end: usize,
        term: String,
        args: Vec<Node>,
        has_args: bool,
    },
    /// WordNode — bare or `"quoted"` word.
    Word {
        start: usize,
        end: usize,
        word: String,
    },
}

impl Node {
    fn span(&self) -> (usize, usize) {
        match self {
            Node::Pattern { start, end, .. } | Node::Word { start, end, .. } => (*start, *end),
        }
    }
}

#[derive(Debug)]
struct ParseError {
    start: usize,
    end: usize,
    message: String,
}

/// `PatternTreeParser::Error` rendering —
/// `input:start-end: error: msg\n<pattern>\n<spaces>^^^\n`.
fn format_parse_error(pattern: &str, e: &ParseError) -> String {
    let mut ss = format!("input:{}-{}: error: {}\n", e.start, e.end, e.message);
    ss.push_str(pattern);
    ss.push('\n');
    for _ in 0..e.start {
        ss.push(' ');
    }
    for _ in e.start..e.end {
        ss.push('^');
    }
    ss.push('\n');
    ss
}

struct Parser<'a> {
    s: &'a str,
    off: usize,
}

impl<'a> Parser<'a> {
    /// ZeroStringView `operator[]` — NUL past the end.
    fn ch(&self, i: usize) -> u8 {
        self.s.as_bytes().get(i).copied().unwrap_or(0)
    }

    fn skip_space(&mut self) {
        while matches!(self.ch(self.off), b' ' | b'\t' | b'\r' | b'\n') {
            self.off += 1;
        }
    }

    fn parse_top(&mut self) -> Result<Node, ParseError> {
        self.skip_space();
        let node = self.parse()?;
        self.skip_space();
        let Some(node) = node else {
            return Err(ParseError {
                start: 0,
                end: self.s.len(),
                message: "Expected pattern".to_string(),
            });
        };
        let (start, end) = node.span();
        let _ = start;
        if end != self.s.len() {
            return Err(ParseError {
                start: end,
                end: self.s.len(),
                message: "Expected end of file".to_string(),
            });
        }
        Ok(node)
    }

    fn parse(&mut self) -> Result<Option<Node>, ParseError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Option<Node>, ParseError> {
        let start = self.off;
        let mut nodes = Vec::new();
        let Some(first) = self.parse_and()? else {
            return Ok(None);
        };
        nodes.push(first);
        loop {
            self.skip_space();
            if self.ch(self.off) != b'|' {
                break;
            }
            self.off += 1;
            self.skip_space();
            let Some(node) = self.parse_and()? else {
                return Err(ParseError {
                    start: self.off,
                    end: self.s.len(),
                    message: "Expected pattern after |".to_string(),
                });
            };
            nodes.push(node);
        }
        match nodes.len() {
            0 => Ok(None),
            1 => Ok(nodes.pop()),
            _ => {
                let end = nodes.last().unwrap().span().1;
                Ok(Some(Node::Pattern {
                    start,
                    end,
                    term: "?or".to_string(),
                    args: nodes,
                    has_args: true,
                }))
            }
        }
    }

    fn parse_and(&mut self) -> Result<Option<Node>, ParseError> {
        let start = self.off;
        let mut nodes = Vec::new();
        loop {
            self.skip_space();
            if self.off >= self.s.len() {
                break;
            }
            let Some(node) = self.parse_unary()? else {
                break;
            };
            nodes.push(node);
        }
        match nodes.len() {
            0 => Ok(None),
            1 => Ok(nodes.pop()),
            _ => {
                let end = nodes.last().unwrap().span().1;
                Ok(Some(Node::Pattern {
                    start,
                    end,
                    term: "?and".to_string(),
                    args: nodes,
                    has_args: true,
                }))
            }
        }
    }

    fn parse_unary(&mut self) -> Result<Option<Node>, ParseError> {
        if self.ch(self.off) != b'!' {
            return self.parse_primary();
        }
        self.off += 1;
        let start = self.off;
        let Some(primary) = self.parse_primary()? else {
            return Err(ParseError {
                start,
                end: self.s.len(),
                message: "Expected pattern".to_string(),
            });
        };
        let end = primary.span().1;
        Ok(Some(Node::Pattern {
            start,
            end,
            term: "?not".to_string(),
            args: vec![primary],
            has_args: true,
        }))
    }

    fn parse_primary(&mut self) -> Result<Option<Node>, ParseError> {
        if let Some(n) = self.parse_short_pattern()? {
            return Ok(Some(n));
        }
        if let Some(n) = self.parse_pattern()? {
            return Ok(Some(n));
        }
        if let Some(n) = self.parse_group()? {
            return Ok(Some(n));
        }
        Ok(None)
    }

    fn parse_group(&mut self) -> Result<Option<Node>, ParseError> {
        if self.ch(self.off) != b'(' {
            return Ok(None);
        }
        let start = self.off;
        self.off += 1;
        self.skip_space();
        let Some(mut node) = self.parse()? else {
            return Err(ParseError {
                start: self.off,
                end: self.s.len(),
                message: "Expected pattern after '('".to_string(),
            });
        };
        self.skip_space();
        if self.ch(self.off) != b')' {
            return Err(ParseError {
                start: self.off,
                end: self.s.len(),
                message: "Expected closing parenthesis".to_string(),
            });
        }
        self.off += 1;
        let end = self.off;
        // Upstream rewrites the inner node's span to the group's.
        match &mut node {
            Node::Pattern {
                start: s, end: e, ..
            }
            | Node::Word {
                start: s, end: e, ..
            } => {
                *s = start;
                *e = end;
            }
        }
        Ok(Some(node))
    }

    fn parse_argument(&mut self, shrt: bool) -> Result<Node, ParseError> {
        if let Some(n) = self.parse_quoted_word()? {
            return Ok(n);
        }
        if let Some(n) = self.parse_word(shrt)? {
            return Ok(n);
        }
        if let Some(n) = self.parse()? {
            return Ok(n);
        }
        Err(ParseError {
            start: self.off,
            end: self.s.len(),
            message: "Expected pattern, quoted word, or word".to_string(),
        })
    }

    /// `~x` short patterns — longest `shortName` match wins via table
    /// order (first match in the table is returned).
    fn parse_short_pattern(&mut self) -> Result<Option<Node>, ParseError> {
        if self.ch(self.off) != b'~' {
            return Ok(None);
        }
        for (short, long, takes_arg) in SHORT_PATTERNS {
            let bytes = self.s.as_bytes();
            let start = self.off + 1;
            if start + short.len() > bytes.len()
                || &bytes[start..start + short.len()] != short.as_bytes()
            {
                continue;
            }
            // Node span starts at '~' and ends after the argument.
            let node_start = self.off;
            self.off += short.len() + 1;
            let mut args = Vec::new();
            let mut has_args = false;
            if *takes_arg {
                args.push(self.parse_argument(true)?);
                has_args = true;
            }
            let end = self.off;
            return Ok(Some(Node::Pattern {
                start: node_start,
                end,
                term: (*long).to_string(),
                args,
                has_args,
            }));
        }
        Err(ParseError {
            start: self.off,
            end: self.s.len(),
            message: "Unknown short pattern".to_string(),
        })
    }

    fn parse_pattern(&mut self) -> Result<Option<Node>, ParseError> {
        const CHARS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-";
        if self.ch(self.off) != b'?' {
            return Ok(None);
        }
        let start = self.off;
        self.off += 1;
        while CHARS.contains(&self.ch(self.off)) {
            self.off += 1;
        }
        let term = self.s[start..self.off].to_string();
        if term.len() <= 1 {
            return Err(ParseError {
                start,
                end: start,
                message: "Pattern must have a term/name".to_string(),
            });
        }
        self.skip_space();
        let mut node = Node::Pattern {
            start,
            end: self.off,
            term,
            args: Vec::new(),
            has_args: false,
        };
        if self.ch(self.off) != b'(' {
            return Ok(Some(node));
        }
        self.off += 1;
        self.skip_space();
        if let Node::Pattern {
            end,
            has_args,
            args,
            ..
        } = &mut node
        {
            *end = self.off;
            *has_args = true;
            if self.ch(self.off) == b')' {
                self.off += 1;
                *end = self.off;
                return Ok(Some(node));
            }
            args.push(self.parse_argument(false)?);
            self.skip_space();
            while self.ch(self.off) == b',' {
                self.off += 1;
                self.skip_space();
                if self.ch(self.off) == b')' {
                    break;
                }
                args.push(self.parse_argument(false)?);
                self.skip_space();
            }
            *end = self.off;
            if self.ch(self.off) != b')' {
                let c = self.ch(self.off) as char;
                let (es, ee) = if args.is_empty() {
                    node.span()
                } else {
                    args.last().unwrap().span()
                };
                return Err(ParseError {
                    start: es,
                    end: ee,
                    message: format!(
                        "Expected closing parenthesis or comma after last argument, received {c}"
                    ),
                });
            }
            self.off += 1;
            *end = self.off;
        }
        Ok(Some(node))
    }

    fn parse_quoted_word(&mut self) -> Result<Option<Node>, ParseError> {
        if self.ch(self.off) != b'"' {
            return Ok(None);
        }
        let start = self.off;
        self.off += 1;
        while self.ch(self.off) != b'"' && self.ch(self.off) != 0 {
            self.off += 1;
        }
        if self.ch(self.off) != b'"' {
            // Upstream WordNode leaves `end` at its default 0 here.
            return Err(ParseError {
                start,
                end: 0,
                message: "Could not find end of string".to_string(),
            });
        }
        self.off += 1;
        let end = self.off;
        Ok(Some(Node::Word {
            start,
            end,
            word: self.s[start + 1..end - 1].to_string(),
        }))
    }

    fn parse_word(&mut self, shrt: bool) -> Result<Option<Node>, ParseError> {
        const DISALLOWED_START: &[u8] = b"!?~|,() \0";
        const DISALLOWED_LONG: &[u8] = b"|,()\0";
        const DISALLOWED_SHRT: &[u8] = b"!?~|,() \0";
        let disallowed = if shrt {
            DISALLOWED_SHRT
        } else {
            DISALLOWED_LONG
        };
        if DISALLOWED_START.contains(&self.ch(self.off)) {
            return Ok(None);
        }
        let start = self.off;
        while !disallowed.contains(&self.ch(self.off)) {
            self.off += 1;
        }
        let end = self.off;
        Ok(Some(Node::Word {
            start,
            end,
            word: self.s[start..end].to_string(),
        }))
    }
}

/// `shortPatterns[]` — (shortName, longName, takesArgument) in table
/// order; the parser returns the FIRST table entry that prefix-matches.
const SHORT_PATTERNS: &[(&str, &str, bool)] = &[
    ("r", "?architecture", true),
    ("A", "?archive", true),
    ("M", "?automatic", false),
    ("b", "?broken", false),
    ("c", "?config-files", false),
    ("DDepends:", "?depends", true),
    ("DPre-Depends:", "?pre-depends", true),
    ("DSuggests:", "?suggests", true),
    ("DRecommends:", "?recommends", true),
    ("DConflicts:", "?conflicts", true),
    ("DReplaces:", "?replaces", true),
    ("DObsoletes:", "?obsoletes", true),
    ("DBreaks:", "?breaks", true),
    ("DEnhances:", "?enhances", true),
    ("D", "?depends", true),
    ("RDepends:", "?reverse-depends", true),
    ("RPre-Depends:", "?reverse-pre-depends", true),
    ("RSuggests:", "?reverse-suggests", true),
    ("RRecommends:", "?reverse-recommends", true),
    ("RConflicts:", "?reverse-conflicts", true),
    ("RReplaces:", "?reverse-replaces", true),
    ("RObsoletes:", "?reverse-obsoletes", true),
    ("RBreaks:", "?reverse-breaks", true),
    ("REnhances:", "?reverse-enhances", true),
    ("R", "?reverse-depends", true),
    ("E", "?essential", false),
    ("F", "?false", false),
    ("g", "?garbage", false),
    ("i", "?installed", false),
    ("n", "?name", true),
    ("o", "?obsolete", false),
    ("O", "?origin", true),
    ("p", "?priority", true),
    ("s", "?section", true),
    ("e", "?source-package", true),
    ("T", "?true", false),
    ("U", "?upgradable", false),
    ("V", "?version", true),
    ("v", "?virtual", false),
];

// ---------------------------------------------------------------------------
// Matcher tree
// ---------------------------------------------------------------------------

/// Compiled `CacheFilter::Matcher`. Two evaluation contexts mirror the
/// three upstream `operator()` overloads that matter here: package
/// records and version records (group records are never produced by
/// `PackageFromPattern`, which iterates `PkgIterator`).
pub enum Matcher {
    True,
    False,
    Not(Box<Matcher>),
    And(Vec<Matcher>),
    Or(Vec<Matcher>),
    // -- PackageMatcher kinds -------------------------------------------
    ExactName(String),
    /// `PackageNameMatchesRegEx` — `None` = regcomp failed (error
    /// already queued; upstream matcher is permanently false).
    NameRe(Option<Ere>),
    NameFnmatch(String),
    Arch(ArchSpec),
    Auto,
    Broken,
    ConfigFiles,
    Essential,
    Garbage,
    Installed,
    Obsolete,
    Phasing,
    Upgradable,
    Virtual,
    RevDepends {
        base: Box<Matcher>,
        ty: u8,
    },
    // -- VersionAnyMatcher kinds (pkg = any version satisfies) ---------
    /// `VersionIsAnyVersion` — `?any-version`/`?narrow`.
    AnyV(Box<Matcher>),
    /// `VersionIsAllVersions` — `?all-versions`.
    AllV(Box<Matcher>),
    Depends {
        base: Box<Matcher>,
        ty: u8,
    },
    /// `VerFile.File().Archive()` regex.
    VerArchive(Option<Ere>),
    VerCodename(Option<Ere>),
    VerOrigin(Option<Ere>),
    VerSection(Option<Ere>),
    VerSourcePkg(Option<Ere>),
    VerSourceVer(Option<Ere>),
    VerVersion(Option<Ere>),
    /// `Ver->Priority > 0 && name == Priority_NoL10n(...)` — exact,
    /// case-sensitive name compare (not a regex).
    VerPriority(String),
    VerSecurity,
}

/// Evaluation context — the depcache is always present here because
/// `ParsePattern` builds it before compiling (`file->BuildDepCache()`).
pub struct Ctx<'a, 'b> {
    pub cache: &'a Cache,
    pub cfg: &'a Config,
    pub dc: Option<&'b DepCache<'b>>,
}

/// `pkgCache::Priority_NoL10n`.
fn priority_no_l10n(prio: u8) -> &'static str {
    const M: [&str; 6] = ["", "required", "important", "standard", "optional", "extra"];
    if (prio as usize) < M.len() {
        M[prio as usize]
    } else {
        ""
    }
}

/// `BaseRegexMatcher` ctor — compiles ERE|ICASE|NOSUB; on failure the
/// error is queued and the matcher never matches.
fn compile_re(pattern: &str) -> Option<Ere> {
    match Ere::compile(pattern, true) {
        Ok(e) => Some(e),
        Err(err) => {
            crate::err::error(format!("Regex compilation error - {err}"));
            None
        }
    }
}

fn re_matches(re: &Option<Ere>, s: Option<&str>) -> bool {
    match (re, s) {
        (Some(e), Some(s)) => e.is_match(s, ERE_ICASE),
        _ => false,
    }
}

impl Matcher {
    /// `operator()(PkgIterator)`.
    pub fn eval_pkg(&self, ctx: &Ctx, pkg: u32) -> bool {
        let cache = ctx.cache;
        match self {
            Matcher::True => true,
            Matcher::False => false,
            Matcher::Not(m) => !m.eval_pkg(ctx, pkg),
            Matcher::And(ms) => ms.iter().all(|m| m.eval_pkg(ctx, pkg)),
            Matcher::Or(ms) => ms.iter().any(|m| m.eval_pkg(ctx, pkg)),
            Matcher::ExactName(name) => cache.pkg_name(pkg) == Some(name.as_str()),
            Matcher::NameRe(re) => match re {
                Some(e) => cache
                    .pkg_name(pkg)
                    .is_some_and(|n| e.is_match(n, ERE_ICASE)),
                None => false,
            },
            Matcher::NameFnmatch(pat) => cache.pkg_name(pkg).is_some_and(|n| util::fnmatch(pat, n)),
            Matcher::Arch(spec) => cache.pkg_arch(pkg).is_some_and(|a| spec.matches(a)),
            Matcher::Auto => ctx.dc.is_some_and(|dc| dc.is_automatic(pkg)),
            Matcher::Broken => ctx.dc.is_some_and(|dc| dc.is_broken(pkg)),
            Matcher::ConfigFiles => cache.pkg_cur(pkg) == CURRENT_CONFIG_FILES,
            Matcher::Essential => cache.pkg_flags(pkg) & FLAG_ESSENTIAL != 0,
            Matcher::Garbage => ctx.dc.is_some_and(|dc| dc.is_garbage(pkg)),
            Matcher::Installed => cache.pkg_cur_ver(pkg) != 0,
            Matcher::Obsolete => {
                if cache.pkg_cur_ver(pkg) == 0 {
                    return false;
                }
                cache
                    .pkg_versions(pkg)
                    .iter()
                    .all(|&v| !ver_downloadable(cache, v))
            }
            Matcher::Phasing => ctx.dc.is_some_and(|dc| dc.phasing_applied(pkg)),
            Matcher::Upgradable => {
                cache.pkg_cur_ver(pkg) != 0 && ctx.dc.is_some_and(|dc| dc.is_upgradable(pkg))
            }
            Matcher::Virtual => !cache.pkg_has_versions(pkg),
            Matcher::RevDepends { base, ty } => {
                for (dep, dd) in cache.pkg_rev_deps(pkg) {
                    if cache.dep_is_implicit(dep, dd) {
                        continue;
                    }
                    if cache.dd_type(dd) != *ty {
                        continue;
                    }
                    let pv = cache.dep_parent_ver(dep);
                    if pv != 0 && base.eval_ver(ctx, pv) {
                        return true;
                    }
                }
                false
            }
            // VersionAnyMatcher::operator()(Pkg) — any version.
            Matcher::AnyV(inner) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| inner.eval_ver(ctx, v)),
            Matcher::AllV(inner) => cache
                .pkg_versions(pkg)
                .iter()
                .all(|&v| inner.eval_ver(ctx, v)),
            Matcher::Depends { base, ty } => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| version_depends(ctx, v, base, *ty)),
            Matcher::VerArchive(re) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| ver_archive(ctx, v, re)),
            Matcher::VerCodename(re) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| ver_codename(ctx, v, re)),
            Matcher::VerOrigin(re) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| ver_origin(ctx, v, re)),
            Matcher::VerSection(re) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| re_matches(re, cache.ver_section(v))),
            Matcher::VerSourcePkg(re) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| ver_source_pkg(ctx, v, re)),
            Matcher::VerSourceVer(re) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| ver_source_ver(ctx, v, re)),
            Matcher::VerVersion(re) => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| re_matches(re, cache.ver_str(v))),
            Matcher::VerPriority(name) => cache.pkg_versions(pkg).iter().any(|&v| {
                let prio = cache.ver_priority(v);
                prio > 0 && name.as_str() == priority_no_l10n(prio)
            }),
            Matcher::VerSecurity => cache
                .pkg_versions(pkg)
                .iter()
                .any(|&v| ctx.dc.is_some_and(|dc| dc.is_security_update(v))),
        }
    }

    /// `operator()(VerIterator)`.
    pub fn eval_ver(&self, ctx: &Ctx, ver: u32) -> bool {
        let cache = ctx.cache;
        match self {
            Matcher::True => true,
            Matcher::False => false,
            Matcher::Not(m) => !m.eval_ver(ctx, ver),
            Matcher::And(ms) => ms.iter().all(|m| m.eval_ver(ctx, ver)),
            Matcher::Or(ms) => ms.iter().any(|m| m.eval_ver(ctx, ver)),
            // PackageMatcher::operator()(Ver) → ParentPkg — except
            // PackageIsInstalled which has its own Ver overload.
            Matcher::Installed => ver == cache.pkg_cur_ver(cache.ver_parent_pkg(ver)),
            Matcher::AnyV(inner) => inner.eval_ver(ctx, ver),
            Matcher::AllV(inner) => inner.eval_ver(ctx, ver),
            Matcher::Depends { base, ty } => version_depends(ctx, ver, base, *ty),
            Matcher::VerArchive(re) => ver_archive(ctx, ver, re),
            Matcher::VerCodename(re) => ver_codename(ctx, ver, re),
            Matcher::VerOrigin(re) => ver_origin(ctx, ver, re),
            Matcher::VerSection(re) => re_matches(re, cache.ver_section(ver)),
            Matcher::VerSourcePkg(re) => ver_source_pkg(ctx, ver, re),
            Matcher::VerSourceVer(re) => ver_source_ver(ctx, ver, re),
            Matcher::VerVersion(re) => re_matches(re, cache.ver_str(ver)),
            Matcher::VerPriority(name) => {
                let prio = cache.ver_priority(ver);
                prio > 0 && name.as_str() == priority_no_l10n(prio)
            }
            Matcher::VerSecurity => ctx.dc.is_some_and(|dc| dc.is_security_update(ver)),
            // PackageMatcher kinds forward to the parent package.
            other => other.eval_pkg(ctx, cache.ver_parent_pkg(ver)),
        }
    }
}

/// `VerIterator::Downloadable`.
fn ver_downloadable(cache: &Cache, ver: u32) -> bool {
    if cache.ver_size(ver) == 0 {
        return false;
    }
    cache
        .ver_files(ver)
        .iter()
        .any(|(pf, _)| cache.pf_flags(*pf) & flag::NOT_SOURCE == 0)
}

/// `VersionDepends::operator()(Ver)`.
fn version_depends(ctx: &Ctx, ver: u32, base: &Matcher, ty: u8) -> bool {
    for (dep, dd) in ctx.cache.ver_deps(ver) {
        if ctx.cache.dep_is_implicit(dep, dd) {
            continue;
        }
        if ctx.cache.dd_type(dd) != ty {
            continue;
        }
        let target = ctx.cache.dd_package(dd);
        if target != 0 && base.eval_pkg(ctx, target) {
            return true;
        }
    }
    false
}

fn ver_archive(ctx: &Ctx, ver: u32, re: &Option<Ere>) -> bool {
    let Some(dc) = ctx.dc else { return false };
    ctx.cache.ver_files(ver).iter().any(|(pf, _)| {
        dc.file_archive(*pf)
            .is_some_and(|a| re_matches(re, Some(a)))
    })
}

fn ver_codename(ctx: &Ctx, ver: u32, re: &Option<Ere>) -> bool {
    let Some(dc) = ctx.dc else { return false };
    ctx.cache.ver_files(ver).iter().any(|(pf, _)| {
        dc.file_codename(*pf)
            .is_some_and(|a| re_matches(re, Some(a)))
    })
}

fn ver_origin(ctx: &Ctx, ver: u32, re: &Option<Ere>) -> bool {
    let Some(dc) = ctx.dc else { return false };
    ctx.cache
        .ver_files(ver)
        .iter()
        .any(|(pf, _)| dc.file_origin(*pf).is_some_and(|a| re_matches(re, Some(a))))
}

fn ver_source_pkg(ctx: &Ctx, ver: u32, re: &Option<Ere>) -> bool {
    let Some(dc) = ctx.dc else { return false };
    let name = dc.source_pkg_name(ver);
    re_matches(
        re,
        if name.is_empty() {
            None
        } else {
            Some(name.as_str())
        },
    )
}

fn ver_source_ver(ctx: &Ctx, ver: u32, re: &Option<Ere>) -> bool {
    let Some(dc) = ctx.dc else { return false };
    let v = dc.source_ver_str(ver);
    re_matches(re, if v.is_empty() { None } else { Some(v.as_str()) })
}

// ---------------------------------------------------------------------------
// PatternParser — tree → Matcher
// ---------------------------------------------------------------------------

struct PatternParser<'a, 'b> {
    ctx: &'a Ctx<'a, 'b>,
}

impl<'a, 'b> PatternParser<'a, 'b> {
    /// `PatternNode::matches` — arity checks; returns false on name
    /// mismatch, throws (as ParseError) on arity violations.
    fn matches(node: &Node, name: &str, min: i64, max: i64) -> Result<bool, ParseError> {
        let Node::Pattern {
            term,
            args,
            has_args,
            start,
            end,
        } = node
        else {
            return Ok(false);
        };
        if term != name {
            return Ok(false);
        }
        let span = (*start, *end);
        let err = |message: String| ParseError {
            start: span.0,
            end: span.1,
            message,
        };
        if max != 0 && !has_args {
            return Err(err(format!("{name} expects an argument list")));
        }
        if max == 0 && *has_args {
            return Err(err(format!("{name} does not expect an argument list")));
        }
        let n = args.len() as i64;
        if min >= 0 && min == max && n != min {
            return Err(err(format!(
                "{name} expects {min} arguments, but received {n} arguments"
            )));
        }
        if min >= 0 && n < min {
            return Err(err(format!(
                "{name} expects at least {min} arguments, but received {n} arguments"
            )));
        }
        if max >= 0 && n > max {
            return Err(err(format!(
                "{name} expects at most {max} arguments, but received {n} arguments"
            )));
        }
        Ok(true)
    }

    fn a_word(&self, node: &Node) -> Result<String, ParseError> {
        match node {
            Node::Word { word, .. } => Ok(word.clone()),
            _ => {
                let (s, e) = node.span();
                Err(ParseError {
                    start: s,
                    end: e,
                    message: "Expected a word".to_string(),
                })
            }
        }
    }

    /// `aPattern` — the full `?term` dispatch table, in upstream order.
    fn a_pattern(&self, node: &Node) -> Result<Matcher, ParseError> {
        let Node::Pattern { term, .. } = node else {
            let (s, e) = node.span();
            return Err(ParseError {
                start: s,
                end: e,
                message: "Expected a pattern".to_string(),
            });
        };
        let args = |i: usize| -> &Node {
            if let Node::Pattern { args, .. } = node {
                &args[i]
            } else {
                unreachable!()
            }
        };
        macro_rules! word_arg {
            ($i:expr) => {
                self.a_word(args($i))?
            };
        }
        macro_rules! pat_arg {
            ($i:expr) => {
                self.a_pattern(args($i))?
            };
        }
        let m = |name: &str, min: i64, max: i64| -> Result<bool, ParseError> {
            Self::matches(node, name, min, max)
        };

        if m("?architecture", 1, 1)? {
            return Ok(Matcher::Arch(ArchSpec::new(
                self.ctx.cfg,
                &word_arg!(0),
                true,
            )));
        }
        if m("?archive", 1, 1)? {
            return Ok(Matcher::VerArchive(compile_re(&word_arg!(0))));
        }
        if m("?codename", 1, 1)? {
            return Ok(Matcher::VerCodename(compile_re(&word_arg!(0))));
        }
        if m("?all-versions", 1, 1)? {
            return Ok(Matcher::AllV(Box::new(pat_arg!(0))));
        }
        if m("?any-version", 1, 1)? {
            return Ok(Matcher::AnyV(Box::new(pat_arg!(0))));
        }
        if m("?automatic", 0, 0)? {
            return Ok(Matcher::Auto);
        }
        if m("?broken", 0, 0)? {
            return Ok(Matcher::Broken);
        }
        if m("?config-files", 0, 0)? {
            return Ok(Matcher::ConfigFiles);
        }
        const D_TYPES: &[(&str, u8)] = &[
            ("?depends", DEP_DEPENDS),
            ("?predepends", DEP_PREDEPENDS),
            ("?suggests", DEP_SUGGESTS),
            ("?recommends", DEP_RECOMMENDS),
            ("?conflicts", DEP_CONFLICTS),
            ("?replaces", DEP_REPLACES),
            ("?obsoletes", DEP_OBSOLETES),
            ("?breaks", DEP_DPKG_BREAKS),
            ("?enhances", DEP_ENHANCES),
        ];
        for (name, ty) in D_TYPES {
            if m(name, 1, 1)? {
                return Ok(Matcher::Depends {
                    base: Box::new(pat_arg!(0)),
                    ty: *ty,
                });
            }
        }
        const R_TYPES: &[(&str, u8)] = &[
            ("?reverse-depends", DEP_DEPENDS),
            ("?reverse-predepends", DEP_PREDEPENDS),
            ("?reverse-suggests", DEP_SUGGESTS),
            ("?reverse-recommends", DEP_RECOMMENDS),
            ("?reverse-conflicts", DEP_CONFLICTS),
            ("?reverse-replaces", DEP_REPLACES),
            ("?reverse-obsoletes", DEP_OBSOLETES),
            ("?reverse-breaks", DEP_DPKG_BREAKS),
            ("?reverse-enhances", DEP_ENHANCES),
        ];
        for (name, ty) in R_TYPES {
            if m(name, 1, 1)? {
                return Ok(Matcher::RevDepends {
                    base: Box::new(pat_arg!(0)),
                    ty: *ty,
                });
            }
        }
        if m("?essential", 0, 0)? {
            return Ok(Matcher::Essential);
        }
        if m("?priority", 1, 1)? {
            return Ok(Matcher::VerPriority(word_arg!(0)));
        }
        if m("?exact-name", 1, 1)? {
            return Ok(Matcher::ExactName(word_arg!(0)));
        }
        if m("?false", 0, 0)? {
            return Ok(Matcher::False);
        }
        if m("?garbage", 0, 0)? {
            return Ok(Matcher::Garbage);
        }
        if m("?installed", 0, 0)? {
            return Ok(Matcher::Installed);
        }
        if m("?name", 1, 1)? {
            return Ok(Matcher::NameRe(compile_re(&word_arg!(0))));
        }
        if m("?not", 1, 1)? {
            return Ok(Matcher::Not(Box::new(pat_arg!(0))));
        }
        if m("?obsolete", 0, 0)? {
            return Ok(Matcher::Obsolete);
        }
        if m("?origin", 1, 1)? {
            return Ok(Matcher::VerOrigin(compile_re(&word_arg!(0))));
        }
        if m("?phasing", 0, 0)? {
            return Ok(Matcher::Phasing);
        }
        if m("?section", 1, 1)? {
            return Ok(Matcher::VerSection(compile_re(&word_arg!(0))));
        }
        if m("?security", 0, 0)? {
            return Ok(Matcher::VerSecurity);
        }
        if m("?source-package", 1, 1)? {
            return Ok(Matcher::VerSourcePkg(compile_re(&word_arg!(0))));
        }
        if m("?source-version", 1, 1)? {
            return Ok(Matcher::VerSourceVer(compile_re(&word_arg!(0))));
        }
        if m("?true", 0, 0)? {
            return Ok(Matcher::True);
        }
        if m("?upgradable", 0, 0)? {
            return Ok(Matcher::Upgradable);
        }
        if m("?version", 1, 1)? {
            return Ok(Matcher::VerVersion(compile_re(&word_arg!(0))));
        }
        if m("?virtual", 0, 0)? {
            return Ok(Matcher::Virtual);
        }
        if m("?x-name-fnmatch", 1, 1)? {
            return Ok(Matcher::NameFnmatch(word_arg!(0)));
        }
        // Variable-argument patterns.
        if m("?and", 0, -1)? || m("?narrow", 0, -1)? {
            let is_narrow = term == "?narrow";
            let mut ms = Vec::new();
            if let Node::Pattern { args, .. } = node {
                for a in args {
                    ms.push(self.a_pattern(a)?);
                }
            }
            let and = Matcher::And(ms);
            if is_narrow {
                return Ok(Matcher::AnyV(Box::new(and)));
            }
            return Ok(and);
        }
        if m("?or", 0, -1)? {
            let mut ms = Vec::new();
            if let Node::Pattern { args, .. } = node {
                for a in args {
                    ms.push(self.a_pattern(a)?);
                }
            }
            return Ok(Matcher::Or(ms));
        }
        let (s, e) = node.span();
        Err(ParseError {
            start: s,
            end: e,
            message: format!("Unrecognized pattern '{term}'"),
        })
    }
}

/// `APT::CacheFilter::ParsePattern` — parse + compile. On any parse
/// error the formatted message is queued and `None` returned (the
/// caller treats the stage as failed).
pub fn parse_pattern(pattern: &str, ctx: &Ctx) -> Option<Matcher> {
    let mut p = Parser { s: pattern, off: 0 };
    let tree = match p.parse_top() {
        Ok(t) => t,
        Err(e) => {
            crate::err::error(format_parse_error(pattern, &e));
            return None;
        }
    };
    let parser = PatternParser { ctx };
    match parser.a_pattern(&tree) {
        Ok(m) => Some(m),
        Err(e) => {
            crate::err::error(format_parse_error(pattern, &e));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_only(pat: &str) -> Result<Node, ParseError> {
        Parser { s: pat, off: 0 }.parse_top()
    }

    #[test]
    fn arr_or_and_precedence() {
        // Arrange + Act + Assert: `a|b c` parses as `a | (b c)`.
        let n = parse_only("?true|?false ?true").unwrap();
        match n {
            Node::Pattern { term, args, .. } => {
                assert_eq!(term, "?or");
                assert_eq!(args.len(), 2);
            }
            _ => panic!("expected pattern node"),
        }
    }

    #[test]
    fn arr_unary_not() {
        let n = parse_only("!?installed").unwrap();
        match n {
            Node::Pattern { term, args, .. } => {
                assert_eq!(term, "?not");
                assert_eq!(args.len(), 1);
            }
            _ => panic!("expected pattern node"),
        }
    }

    #[test]
    fn arr_group() {
        let n = parse_only("(?true|?false) ?installed").unwrap();
        match n {
            Node::Pattern { term, args, .. } => {
                assert_eq!(term, "?and");
                assert_eq!(args.len(), 2);
            }
            _ => panic!("expected pattern node"),
        }
    }

    #[test]
    fn arr_short_pattern() {
        // ~nfoo → ?name(foo); ~Dpkg: → ?depends(pkg:)
        let n = parse_only("~nfoo").unwrap();
        match n {
            Node::Pattern {
                term, args, start, ..
            } => {
                assert_eq!(term, "?name");
                assert_eq!(args.len(), 1);
                assert_eq!(start, 0);
            }
            _ => panic!("expected pattern node"),
        }
        let n = parse_only("~Ddpkg:").unwrap();
        match n {
            Node::Pattern { term, .. } => assert_eq!(term, "?depends"),
            _ => panic!("expected pattern node"),
        }
    }

    #[test]
    fn arr_errors() {
        // Unrecognized pattern is an aPattern error, not a parse
        // error — parse_top itself succeeds.
        assert!(parse_only("?foo").is_ok());
        let e2 = parse_only("~z").unwrap_err();
        assert_eq!(e2.message, "Unknown short pattern");
        let e3 = parse_only("?and(?true").unwrap_err();
        assert!(e3.message.contains("closing parenthesis"));
    }

    #[test]
    fn arr_word_chars() {
        // Long-pattern words allow spaces; short-pattern words do not.
        let n = parse_only("?exact-name(foo bar)").unwrap();
        match n {
            Node::Pattern { args, .. } => match &args[0] {
                Node::Word { word, .. } => assert_eq!(word, "foo bar"),
                _ => panic!("expected word"),
            },
            _ => panic!("expected pattern node"),
        }
    }

    #[test]
    fn arr_trailing_comma() {
        let n = parse_only("?and(?true,?false,)").unwrap();
        match n {
            Node::Pattern { args, .. } => assert_eq!(args.len(), 2),
            _ => panic!("expected pattern node"),
        }
    }
}
