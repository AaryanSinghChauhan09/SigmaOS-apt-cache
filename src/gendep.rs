//! deb822 list parsers — a port of `apt-pkg/deb/deblistparser.cc`.
//!
//! `DebListParser` covers `debListParser` (Packages indexes),
//! `debStatusListParser` (the dpkg status file) and
//! `debTranslationsParser` (Translation-* indexes, which emit
//! description-only stanzas). `Kind::DebFile` covers volatile `.deb`
//! files (`debDebFileParser`).
//!
//! Non-fatal diagnostics upstream routes through `_error` are emitted
//! here directly as `E:`/`W:` lines on stderr at the same point in the
//! stream; fatal conditions return `Err` which the caller wraps in the
//! upstream "Error occurred while processing" message.

use crate::cache::{dep, flag, ver_ma};
use crate::config::Config;
use crate::gen::{DepTail, Gen, ListParser, StringType};
use crate::genutil;
use crate::tagfile::{TagFile, TagSection};
use crate::util::{self, ArchSpec};

/// Which upstream parser class this instance emulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `debListParser` — Packages index.
    Deb,
    /// `debStatusListParser` — dpkg status file.
    Status,
    /// `debTranslationsParser` — Translation-* index.
    Translations,
    /// `debDebFileParser` — volatile .deb file.
    DebFile,
}

/// `_error->Error` / `_error->Warning` — queued diagnostics, dumped at
/// the end of the command like upstream `GlobalError`.
fn err(msg: &str) {
    crate::err::error(msg.to_string());
}
fn warn(msg: &str) {
    crate::err::warning(msg.to_string());
}

/// `debListParser` (and subclasses).
pub struct DebListParser {
    tags: TagFile,
    section: Option<TagSection>,
    offset: u64,
    force_essential: Vec<String>,
    force_important: Vec<String>,
    my_arch: String,
    essential: String,
    dep_tail: DepTail,
    kind: Kind,
    /// `debDebFileParser::DebFile` — the .deb path used as a provides.
    deb_file: String,
}

impl DebListParser {
    /// `debListParser(FileFd*)` ctor — STRICT tagfile mode.
    pub fn new(data: Vec<u8>, cfg: &Config, kind: Kind) -> Self {
        Self::with_deb_file(data, cfg, kind, String::new())
    }

    /// `debDebFileParser(FileFd*, DebFile)` ctor.
    pub fn with_deb_file(data: Vec<u8>, cfg: &Config, kind: Kind, deb_file: String) -> Self {
        // this dance allows an empty value to override the default
        let mut force_essential = Vec::new();
        if cfg.exists("pkgCacheGen::ForceEssential") {
            force_essential = cfg.find_vector("pkgCacheGen::ForceEssential", "", true);
            if !force_essential.is_empty() && cfg.find("pkgCacheGen::ForceEssential", "").is_empty()
            {
                force_essential.push("apt".to_string());
            }
        } else {
            force_essential.push("apt".to_string());
        }
        let force_important = cfg.find_vector("pkgCacheGen::ForceImportant", "", true);
        let my_arch = cfg.find("APT::Architecture", "");
        let essential = cfg.find("pkgCacheGen::Essential", "");
        DebListParser {
            tags: TagFile::new(data),
            section: None,
            offset: 0,
            force_essential,
            force_important,
            my_arch,
            essential,
            dep_tail: DepTail::default(),
            kind,
            deb_file,
        }
    }

    fn section(&self) -> &TagSection {
        self.section.as_ref().expect("section before Step")
    }

    /// `debListParser::Package`.
    fn package_name(&self) -> String {
        let mut result = self.section().find_s("Package");
        // Normalize mixed case package names to lower case, like dpkg
        // does — unless the name contains '/' (derived from a filename).
        if !result.contains('/') {
            result = result.to_lowercase();
        }
        if result.is_empty() {
            err("Encountered a section with no Package: header");
        }
        result
    }

    /// `debListParser::Architecture`.
    fn arch_field(&self) -> String {
        let arch = self.section().find_s("Architecture");
        if arch.is_empty() {
            "none".to_string()
        } else {
            arch
        }
    }

    /// `debListParser::ArchitectureAll`.
    fn architecture_all(&self) -> bool {
        self.section().find("Architecture") == Some("all")
    }

    /// `debListParser::ParseMultiArch`.
    fn parse_multi_arch(&self, show_errors: bool, pkg_name: &str) -> u8 {
        let multi_arch = self.section().find_s("Multi-Arch");
        let mut ma;
        if multi_arch.is_empty() || multi_arch == "no" {
            ma = 0u8; // pkgCache::Version::No
        } else if multi_arch == "same" {
            if self.architecture_all() {
                if show_errors {
                    warn(&format!(
                        "Architecture: all package '{pkg_name}' can't be Multi-Arch: same"
                    ));
                }
                ma = 0;
            } else {
                ma = ver_ma::SAME;
            }
        } else if multi_arch == "foreign" {
            ma = ver_ma::FOREIGN;
        } else if multi_arch == "allowed" {
            ma = ver_ma::ALLOWED;
        } else {
            if show_errors {
                warn(&format!(
                    "Unknown Multi-Arch type '{multi_arch}' for package '{pkg_name}'"
                ));
            }
            ma = 0;
        }
        if self.architecture_all() {
            ma |= ver_ma::ALL;
        }
        ma
    }

    /// `debListParser::AvailableDescriptionLanguages`.
    fn avail_desc_langs(&self, cfg: &Config) -> Vec<String> {
        let mut avail = Vec::new();
        const PREFIX_LEN: usize = "Description-".len();
        if self.section().exists("Description") {
            avail.push(String::new());
        }
        for lang in util::get_languages(cfg, true) {
            if lang.len() > 32 - PREFIX_LEN {
                warn(&format!("Ignoring translated description {lang}"));
                continue;
            }
            let field = format!("Description-{lang}");
            if self.section().exists(&field) {
                avail.push(lang);
            }
        }
        avail
    }

    /// `debListParser::VersionHash`.
    fn version_hash_impl(&self) -> u32 {
        const SECTIONS: &[&str] = &[
            "Installed-Size",
            "Depends",
            "Pre-Depends",
            // Suggests, Recommends excluded upstream
            "Conflicts",
            "Breaks",
            "Replaces",
        ];
        let mut result: u64 = 5381;
        for key in SECTIONS {
            let Some(data) = self.section().find_slice(key) else {
                continue;
            };
            let mut i = 0usize;
            while i < data.len() {
                let c = data[i];
                // Strip away 0: epochs from input ('0' followed by ':')
                if c == b'0' && i + 1 < data.len() && data[i + 1] == b':' {
                    i += 2;
                    continue;
                }
                if genutil::is_space_ascii_pub(c) || c == b'=' {
                    i += 1;
                    continue;
                }
                result = result
                    .wrapping_mul(33)
                    .wrapping_add(c.to_ascii_lowercase() as u64);
                i += 1;
            }
        }
        result as u32
    }

    /// `debListParser::SameVersion`.
    fn same_version_impl(&self, gen: &Gen, hash: u32, ver: u32) -> bool {
        // pkgCacheListParser::SameVersion — hash equality
        if gen.ver_hash(ver) != hash {
            return false;
        }
        // status file has no (Download)Size, but all others are fair game
        let size = self.section().find_ull("Size", 0);
        let ver_size = gen.ver_size(ver);
        if size != 0 && ver_size != 0 && size != ver_size {
            return false;
        }
        // available everywhere, but easier to check here
        let multi_arch = self.parse_multi_arch(false, "");
        if multi_arch != gen.ver_multiarch(ver) {
            return false;
        }
        if self.section().find_s("Architecture-Variant") != gen.ver_arch_variant(ver) {
            return false;
        }
        true
    }

    /// `Section.FindFlag(Key, Pkg->Flags, Flag)` — never fails; warns on
    /// unrecognized values. Returns the (possibly updated) flags.
    fn find_flag(&self, gen: &Gen, pkg: u32, name: &str, flag: u32) -> u32 {
        let mut flags = gen.pkg_flags(pkg);
        if let Some(v) = self.section().find(name) {
            match crate::config::string_to_bool_opt(v) {
                Some(true) => flags |= flag,
                Some(false) => flags &= !flag,
                None => warn(&format!("Unknown flag value: {v}")),
            }
        }
        flags
    }

    /// `debListParser::ParseDepends(Ver, Key, Type)` — member level.
    fn parse_depends_field(
        &mut self,
        gen: &mut Gen,
        ver: u32,
        key: &str,
        ty: u8,
    ) -> Result<(), String> {
        let section = self.section().clone();
        let Some(data) = section.find_slice(key) else {
            return Ok(());
        };
        if data.is_empty() {
            return Ok(());
        }
        let pkg_arch = gen.ver_arch(ver).to_string();
        let barbarian_arch = !genutil::check_architecture(&gen.cfg, &pkg_arch);
        let ver_name = gen.ver_str(ver);
        let ver_arch = gen.ver_arch(ver);
        let parent_name = gen.pkg_name(gen.ver_parent_pkg(ver));

        let mut pos = 0usize;
        loop {
            let Some((next, package, version, op)) =
                parse_depends_elem(data, pos, false, false, false, &self.my_arch, &gen.cfg)
            else {
                err(&format!(
                    "Problem parsing dependency {} of {}:{}={}",
                    dep_key_num(key),
                    parent_name,
                    ver_arch,
                    ver_name
                ));
                return Err(String::new());
            };
            pos = next;
            match package.rfind(':') {
                None => {
                    self.list_depends(gen, ver, &package, &pkg_arch, &version, op, ty)?;
                }
                Some(f) => {
                    if package[f..] == *":any" {
                        if barbarian_arch {
                            self.list_depends(
                                gen,
                                ver,
                                &package,
                                "any",
                                &version,
                                op | dep::OR,
                                ty,
                            )?;
                            self.list_depends(
                                gen,
                                ver,
                                &package[..f],
                                &pkg_arch,
                                &version,
                                op,
                                ty,
                            )?;
                        } else {
                            self.list_depends(gen, ver, &package, "any", &version, op, ty)?;
                        }
                    } else {
                        // Such dependencies are not supposed to be accepted …
                        // … but this is probably the best thing to do anyway
                        if package[f + 1..] == *"native" {
                            let native = gen.native_arch();
                            let p = format!("{}:{native}", &package[..f]);
                            self.list_depends(
                                gen,
                                ver,
                                &p,
                                "any",
                                &version,
                                op | dep::ARCH_SPECIFIC,
                                ty,
                            )?;
                        } else {
                            self.list_depends(
                                gen,
                                ver,
                                &package,
                                "any",
                                &version,
                                op | dep::ARCH_SPECIFIC,
                                ty,
                            )?;
                        }
                    }
                }
            }
            if pos == data.len() {
                break;
            }
        }
        Ok(())
    }

    /// `pkgCacheListParser::NewDepends` wrapper borrowing dep_tail.
    #[allow(clippy::too_many_arguments)]
    fn list_depends(
        &mut self,
        gen: &mut Gen,
        ver: u32,
        package: &str,
        arch: &str,
        version: &str,
        op: u8,
        ty: u8,
    ) -> Result<(), String> {
        gen.list_new_depends(ver, package, arch, version, op, ty, &mut self.dep_tail)
    }

    /// `debListParser::ParseProvides`.
    fn parse_provides(&mut self, gen: &mut Gen, ver: u32) -> Result<(), String> {
        let section = self.section().clone();
        // it is unlikely, but while parsing dependencies, we might have
        // already picked up multi-arch implicit provides which we do not
        // want to duplicate here
        let mut has_provides_already = false;
        let parent = gen.ver_parent_pkg(ver);
        let spz_name = gen.pkg_full_name(parent);
        let mut prv = gen.ver_provides(ver);
        while prv != 0 {
            let flags = gen.prv_flags(prv);
            if (flags & flag::MULTIARCH_IMPLICIT) != 0
                && (flags & flag::ARCH_SPECIFIC) != 0
                && spz_name == gen.pkg_full_name(gen.prv_parent_pkg(prv))
            {
                has_provides_already = true;
                break;
            }
            prv = gen.prv_next_pkg_prov(prv);
        }

        let arch = gen.ver_arch(ver);
        let barbarian_arch = !genutil::check_architecture(&gen.cfg, &arch);
        let ver_str = gen.ver_str(ver);
        let ver_name = gen.pkg_name(parent);
        let parent_arch = gen.pkg_arch(parent);
        let multi_arch = gen.ver_multiarch(ver);

        if let Some(data) = section.find_slice("Provides") {
            if !data.is_empty() {
                let mut pos = 0usize;
                loop {
                    let Some((next, package, version, op)) =
                        parse_depends_elem(data, pos, false, false, false, &self.my_arch, &gen.cfg)
                    else {
                        err(&format!(
                            "Problem parsing Provides line of {}:{}={}",
                            ver_name, arch, ver_str
                        ));
                        return Err(String::new());
                    };
                    pos = next;
                    let archfound = package.rfind(':');
                    if op != dep::NO_OP && op != dep::EQUAL {
                        warn(&format!(
                            "Ignoring non-equal Provides for package {} in {}:{}={}",
                            package, ver_name, arch, ver_str
                        ));
                    } else if let Some(f) = archfound {
                        let spz_arch = &package[f + 1..];
                        if spz_arch != "any" {
                            gen.list_new_provides(
                                ver,
                                &package[..f],
                                spz_arch,
                                &version,
                                flag::MULTIARCH_IMPLICIT | flag::ARCH_SPECIFIC,
                            )?;
                        }
                        gen.list_new_provides(ver, &package, "any", &version, flag::ARCH_SPECIFIC)?;
                    } else if (multi_arch & ver_ma::FOREIGN) == ver_ma::FOREIGN {
                        if !barbarian_arch {
                            gen.list_new_provides_all_arch(ver, &package, &version, 0)?;
                        } else {
                            gen.list_new_provides(ver, &package, &arch, &version, 0)?;
                        }
                    } else {
                        if (multi_arch & ver_ma::ALLOWED) == ver_ma::ALLOWED && !barbarian_arch {
                            let p = format!("{package}:any");
                            gen.list_new_provides(
                                ver,
                                &p,
                                "any",
                                &version,
                                flag::MULTIARCH_IMPLICIT,
                            )?;
                        }
                        gen.list_new_provides(ver, &package, &arch, &version, 0)?;
                    }
                    if archfound.is_none() {
                        let spz = format!("{package}:{parent_arch}");
                        if gen.find_pkg_arch(&spz, "any") != 0 {
                            gen.list_new_provides(
                                ver,
                                &spz,
                                "any",
                                &version,
                                flag::MULTIARCH_IMPLICIT | flag::ARCH_SPECIFIC,
                            )?;
                        }
                    }
                    if pos == data.len() {
                        break;
                    }
                }
            }
        }

        if !barbarian_arch {
            if (multi_arch & ver_ma::ALLOWED) == ver_ma::ALLOWED {
                let p = format!("{ver_name}:any");
                gen.list_new_provides(ver, &p, "any", &ver_str, flag::MULTIARCH_IMPLICIT)?;
            } else if (multi_arch & ver_ma::FOREIGN) == ver_ma::FOREIGN {
                gen.list_new_provides_all_arch(ver, &ver_name, &ver_str, flag::MULTIARCH_IMPLICIT)?;
            }
        }

        if !has_provides_already && gen.find_pkg_arch(&spz_name, "any") != 0 {
            gen.list_new_provides(
                ver,
                &spz_name,
                "any",
                &ver_str,
                flag::MULTIARCH_IMPLICIT | flag::ARCH_SPECIFIC,
            )?;
        }
        Ok(())
    }

    /// `debListParser::NewVersion`.
    fn new_version_fill(&mut self, gen: &mut Gen, ver: u32) -> Result<(), String> {
        let section = self.section().clone();
        // Parse the section
        if let Some(data) = section.find_slice("Section") {
            let idx = gen.store_string(StringType::Section, data);
            if idx != 0 {
                gen.ver_set_section(ver, idx);
            }
        }
        // Parse the source package name
        let mut grp = gen.pkg_group(gen.ver_parent_pkg(ver));

        // Setup the defaults
        let sv = gen.ver_source_version(ver);
        gen.sv_set_group(sv, grp);
        gen.sv_set_ver_str(sv, gen.ver_ver_str_item(ver));

        // Parse the name and version str
        if let Some(data) = section.find_slice("Source") {
            // memchr ' ' in the value
            let space = data.iter().position(|&b| b == b' ');
            if let Some(sp) = space {
                // memchr '(' after the space, then ')'
                if let Some(open_rel) = data[sp..].iter().position(|&b| b == b'(') {
                    let open = sp + open_rel;
                    if let Some(close_rel) = data[open..].iter().position(|&b| b == b')') {
                        let close = open + close_rel;
                        let version = &data[open + 1..close];
                        let ver_str = gen.ver_str(ver);
                        if version != ver_str.as_bytes() {
                            let idx = gen.store_string(StringType::VersionNumber, version);
                            if idx != 0 {
                                gen.sv_set_ver_str(sv, idx);
                            }
                        }
                    }
                }
            }
            let stop = space.unwrap_or(data.len());
            let pkgname = String::from_utf8_lossy(&data[..stop]).into_owned();
            // Oh, our group is the wrong one for the source package.
            if pkgname != gen.grp_name(grp) {
                grp = gen.new_group(&pkgname)?;
            }
        }

        // Link into by source package group.
        gen.sv_set_group(sv, grp);
        gen.ver_set_next_in_source(ver, gen.grp_versions_in_src(grp));
        gen.grp_set_vers_in_src(grp, ver);

        if let Some(arch_var) = section.find("Architecture-Variant") {
            if !arch_var.is_empty() {
                let item = gen.store_str(StringType::Mixed, arch_var);
                if item != 0 {
                    gen.ver_set_arch_variant(ver, item);
                }
            }
        }

        let pkg_name = gen.pkg_name(gen.ver_parent_pkg(ver));
        gen.ver_set_multiarch(ver, self.parse_multi_arch(true, &pkg_name));
        // Archive Size
        gen.ver_set_size(ver, section.find_ull("Size", 0));
        // Unpacked Size (in K)
        let isize = section.find_ull("Installed-Size", 0);
        gen.ver_set_inst_size(ver, isize.wrapping_mul(1024));

        // Priority
        if let Some(data) = section.find_slice("Priority") {
            let s = String::from_utf8_lossy(data).into_owned();
            let prio = grab_word(PRIO_LIST, &s).unwrap_or(5);
            gen.ver_set_priority(ver, prio);
        }

        self.parse_depends_field(gen, ver, "Pre-Depends", dep::PRE_DEPENDS)?;
        self.parse_depends_field(gen, ver, "Depends", dep::DEPENDS)?;
        self.parse_depends_field(gen, ver, "Conflicts", dep::CONFLICTS)?;
        self.parse_depends_field(gen, ver, "Breaks", dep::BREAKS)?;
        self.parse_depends_field(gen, ver, "Recommends", dep::RECOMMENDS)?;
        self.parse_depends_field(gen, ver, "Suggests", dep::SUGGESTS)?;
        self.parse_depends_field(gen, ver, "Replaces", dep::REPLACES)?;
        self.parse_depends_field(gen, ver, "Enhances", dep::ENHANCES)?;

        self.parse_provides(gen, ver)?;

        // kernel auto-remove provides
        let uname = kernel_auto_remove_uName(&gen.pkg_name(gen.ver_parent_pkg(ver)));
        if !uname.is_empty() {
            let vs = gen.ver_str(ver);
            gen.list_new_provides(ver, "$kernel", "any", &vs, flag::MULTIARCH_IMPLICIT)?;
        }
        Ok(())
    }

    /// `debListParser::UsePackage`.
    fn use_package_fill(&mut self, gen: &mut Gen, pkg: u32, ver: u32) -> Result<(), String> {
        let section = self.section().clone();
        let pkg_name = gen.pkg_name(pkg);
        let pkg_arch = gen.pkg_arch(pkg);
        // essential == "all" || essential.empty() ||
        //   (essential == "native" && Pkg->Arch != 0 && myArch == Pkg.Arch())
        let essential_gate = self.essential == "all"
            || self.essential.is_empty()
            || (self.essential == "native" && !pkg_arch.is_empty() && self.my_arch == pkg_arch);
        if essential_gate {
            let f = self.find_flag(gen, pkg, "Essential", flag::PKG_ESSENTIAL as u32);
            gen.pkg_set_flags(pkg, f);
        }
        let f = self.find_flag(gen, pkg, "Important", flag::PKG_IMPORTANT as u32);
        gen.pkg_set_flags(pkg, f);
        let f = self.find_flag(gen, pkg, "Protected", flag::PKG_IMPORTANT as u32);
        gen.pkg_set_flags(pkg, f);

        if self.force_essential.contains(&pkg_name) {
            if (self.essential == "native" && !pkg_arch.is_empty() && self.my_arch == pkg_arch)
                || self.essential == "all"
                || self.essential.is_empty()
            {
                let f =
                    gen.pkg_flags(pkg) | flag::PKG_ESSENTIAL as u32 | flag::PKG_IMPORTANT as u32;
                gen.pkg_set_flags(pkg, f);
            } else {
                let f = gen.pkg_flags(pkg) | flag::PKG_IMPORTANT as u32;
                gen.pkg_set_flags(pkg, f);
            }
        } else if self.force_important.contains(&pkg_name) {
            let f = gen.pkg_flags(pkg) | flag::PKG_IMPORTANT as u32;
            gen.pkg_set_flags(pkg, f);
        }

        let phased = section.find_ull("Phased-Update-Percentage", 100);
        if phased != 100 {
            if phased > 100 {
                warn("Ignoring invalid Phased-Update-Percentage value");
            } else {
                gen.ver_set_phased(ver, phased as u8);
            }
        }

        self.parse_status(gen, pkg, ver, &section)
    }

    /// `debListParser::ParseStatus` (base — status file has no Size).
    fn parse_status(
        &self,
        gen: &mut Gen,
        pkg: u32,
        ver: u32,
        section: &TagSection,
    ) -> Result<(), String> {
        match self.kind {
            Kind::Status => self.parse_status_words(gen, pkg, ver, section),
            _ => {
                // the status file has no info about the download size and
                // usually this is fine as we will have picked that info up
                // already – except if we have volatile sources which are
                // parsed after the status file. `Ver` may be the end
                // iterator (element 0) for description stanzas — upstream
                // dereferences it the same way.
                if gen.ver_size(ver) == 0 {
                    let size = section.find_ull("Size", 0);
                    gen.ver_set_size(ver, size);
                }
                Ok(())
            }
        }
    }

    /// `debStatusListParser::ParseStatus`.
    fn parse_status_words(
        &self,
        gen: &mut Gen,
        pkg: u32,
        ver: u32,
        section: &TagSection,
    ) -> Result<(), String> {
        let Some(data) = section.find_slice("Status") else {
            return Ok(());
        };

        if self.essential == "installed" {
            let f = self.find_flag(gen, pkg, "Essential", flag::PKG_ESSENTIAL as u32);
            gen.pkg_set_flags(pkg, f);
        }

        // Isolate the first word — boundaries are single ' ' chars.
        let s = data;
        let mut i = 0usize;
        let n = s.len();
        let w1_start = i;
        while i < n && s[i] != b' ' {
            i += 1;
        }
        if i >= n || s[i] != b' ' {
            err("Malformed Status line");
            return Err(String::new());
        }
        let w1 = &s[w1_start..i];
        let w1 = String::from_utf8_lossy(w1).into_owned();

        // Process the want field
        let Some(sel) = grab_word(WANT_LIST, &w1) else {
            err("Malformed 1st word in the Status line");
            return Err(String::new());
        };

        // Isolate the next word
        i += 1;
        let w2_start = i;
        while i < n && s[i] != b' ' {
            i += 1;
        }
        if i >= n || s[i] != b' ' {
            err("Malformed status line, no 2nd word");
            return Err(String::new());
        }
        let w2 = String::from_utf8_lossy(&s[w2_start..i]).into_owned();

        // Isolate the last word
        i += 1;
        let w3_start = i;
        while i < n && s[i] != b' ' {
            i += 1;
        }
        if i != n {
            err("Malformed Status line, no 3rd word");
            return Err(String::new());
        }
        let w3 = String::from_utf8_lossy(&s[w3_start..i]).into_owned();

        // Process the flag field
        let Some(inst) = grab_word(FLAG_LIST, &w2) else {
            err("Malformed 2nd word in the Status line");
            return Err(String::new());
        };
        gen.pkg_set_inst(pkg, inst);

        let Some(cur) = grab_word(STATUS_LIST, &w3) else {
            err("Malformed 3rd word in the Status line");
            return Err(String::new());
        };
        gen.pkg_set_cur(pkg, cur);
        gen.pkg_set_sel(pkg, sel);

        /* A Status line marks the package as indicating the current
        version as well. Only if it is actually installed.. Otherwise
        the interesting dpkg handling of the status file creates bogus
        entries. */
        if cur != crate::cache::CUR_NOTINSTALLED && cur != crate::cache::CUR_CONFIGFILES {
            if ver == 0 {
                warn("Encountered status field in a non-version description");
            } else {
                gen.pkg_set_cur_ver(pkg, ver);
            }
        }
        Ok(())
    }
}

// word lists
const PRIO_LIST: &[(&str, u8)] = &[
    ("required", 1),
    ("important", 2),
    ("standard", 3),
    ("optional", 4),
    ("extra", 5),
];
const WANT_LIST: &[(&str, u8)] = &[
    ("unknown", crate::cache::SEL_UNKNOWN),
    ("install", crate::cache::SEL_INSTALL),
    ("hold", crate::cache::SEL_HOLD),
    ("deinstall", crate::cache::SEL_DEINSTALL),
    ("purge", crate::cache::SEL_PURGE),
];
const FLAG_LIST: &[(&str, u8)] = &[
    ("ok", crate::cache::INST_OK),
    ("reinstreq", crate::cache::INST_REINSTREQ),
    ("hold", crate::cache::INST_HOLDINST),
    ("hold-reinstreq", crate::cache::INST_HOLDREINSTREQ),
];
const STATUS_LIST: &[(&str, u8)] = &[
    ("not-installed", crate::cache::CUR_NOTINSTALLED),
    ("config-files", crate::cache::CUR_CONFIGFILES),
    ("half-installed", crate::cache::CUR_HALFINSTALLED),
    ("unpacked", crate::cache::CUR_UNPACKED),
    ("half-configured", crate::cache::CUR_HALFCONFIGURED),
    ("triggers-awaited", crate::cache::CUR_TRIGGERSAWAITED),
    ("triggers-pending", crate::cache::CUR_TRIGGERSPENDING),
    ("installed", crate::cache::CUR_INSTALLED),
];

/// `debListParser::GrabWord`.
fn grab_word(words: &[(&'static str, u8)], word: &str) -> Option<u8> {
    for &(w, v) in words {
        if w.is_empty() {
            break;
        }
        if word.len() == w.len() && word.eq_ignore_ascii_case(w) {
            return Some(v);
        }
    }
    None
}

impl ListParser for DebListParser {
    fn step(&mut self) -> bool {
        self.offset = self.tags.tell() as u64;
        self.section = self.tags.step();
        self.section.is_some()
    }

    fn package(&self) -> String {
        self.package_name()
    }

    fn architecture(&self) -> String {
        match self.kind {
            Kind::Translations => String::new(),
            _ => self.arch_field(),
        }
    }

    fn version(&self) -> String {
        match self.kind {
            Kind::Translations => String::new(),
            _ => self.section().find_s("Version"),
        }
    }

    fn offset(&self) -> u64 {
        self.offset
    }

    fn size(&self) -> u64 {
        self.section().size as u64
    }

    fn description_md5(&self) -> String {
        self.section().find_s("Description-md5")
    }

    fn available_description_languages(&self, cfg: &Config) -> Vec<String> {
        self.avail_desc_langs(cfg)
    }

    fn version_hash(&self) -> u32 {
        self.version_hash_impl()
    }

    fn same_version(&self, gen: &Gen, hash: u32, ver: u32) -> bool {
        self.same_version_impl(gen, hash, ver)
    }

    fn sha256(&self) -> String {
        self.section().find_s("SHA256")
    }

    fn arch_variant_field(&self) -> String {
        self.section().find_s("Architecture-Variant")
    }

    fn new_version(&mut self, gen: &mut Gen, ver: u32) -> Result<(), String> {
        self.new_version_fill(gen, ver)
    }

    fn use_package(&mut self, gen: &mut Gen, pkg: u32, ver: u32) -> Result<(), String> {
        self.use_package_fill(gen, pkg, ver)?;
        if self.kind == Kind::DebFile && ver != 0 {
            // debDebFileParser::UsePackage — provide the file path
            let vs = gen.ver_str(ver);
            let native = gen.native_arch();
            gen.list_new_provides(
                ver,
                &self.deb_file,
                &native,
                &vs,
                flag::MULTIARCH_IMPLICIT | flag::ARCH_SPECIFIC,
            )?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// debListParser::ParseDepends (static, string_view variant)
// ---------------------------------------------------------------------------

/// `debListParser::ConvertRelation` on the byte slice.
fn convert_relation_at(data: &[u8], i: usize, op: &mut u8) -> Option<usize> {
    let at = |p: usize| -> u8 {
        if p < data.len() {
            data[p]
        } else {
            0
        }
    };
    let mut j = i;
    match at(j) {
        b'<' => {
            j += 1;
            if at(j) == b'=' {
                j += 1;
                *op = dep::LESS_EQ;
            } else if at(j) == b'<' {
                j += 1;
                *op = dep::LESS;
            } else {
                // < is the same as <= and << is really Cs <
                *op = dep::LESS_EQ;
            }
        }
        b'>' => {
            j += 1;
            if at(j) == b'=' {
                j += 1;
                *op = dep::GREATER_EQ;
            } else if at(j) == b'>' {
                j += 1;
                *op = dep::GREATER;
            } else {
                // > is the same as >= and >> is really Cs >
                *op = dep::GREATER_EQ;
            }
        }
        b'=' => {
            *op = dep::EQUAL;
            j += 1;
        }
        // != is unsupported packaging
        b'!' if at(j + 1) == b'=' => {
            j += 2;
            *op = dep::NOT_EQUAL;
        }
        b'!' => {
            *op = dep::EQUAL;
        }
        // HACK around bad package definitions
        _ => {
            *op = dep::EQUAL;
        }
    }
    Some(j)
}

/// `debListParser::ParseDepends(Start, Stop, Package, Ver, Op, ...)`.
///
/// Returns `(next_pos, package, version, op)` or `None` on parse error.
/// Index-file callers use ParseArchFlags=false, StripMultiArch=false,
/// ParseRestrictionsList=false; the flags are still honored.
#[allow(clippy::too_many_arguments)]
fn parse_depends_elem(
    data: &[u8],
    start: usize,
    parse_arch_flags: bool,
    strip_multiarch: bool,
    parse_restrictions: bool,
    arch: &str,
    cfg: &Config,
) -> Option<(usize, String, String, u8)> {
    let stop = data.len();
    let mut i = start;
    // Strip off leading space
    while i != stop && genutil::is_space_ascii_pub(data[i]) {
        i += 1;
    }

    // Parse off the package name
    let name_start = i;
    while i != stop
        && !genutil::is_space_ascii_pub(data[i])
        && data[i] != b'('
        && data[i] != b')'
        && data[i] != b','
        && data[i] != b'|'
        && data[i] != b'['
        && data[i] != b']'
        && data[i] != b'<'
        && data[i] != b'>'
    {
        i += 1;
    }

    // Malformed, no '('
    if i != stop && data[i] == b')' {
        return None;
    }
    if i == name_start {
        return None;
    }

    // Stash the package name
    let mut package = String::from_utf8_lossy(&data[name_start..i]).into_owned();

    // We don't want to confuse library users which can't handle MultiArch
    if strip_multiarch {
        if let Some(found) = package.rfind(':') {
            let suffix = &package[found..];
            if suffix == ":any" || suffix == ":native" || package[found + 1..] == *arch {
                package.truncate(found);
            }
        }
    }

    // Skip white space to the '('
    while i != stop && genutil::is_space_ascii_pub(data[i]) {
        i += 1;
    }

    // Parse a version
    let ver;
    let mut op = dep::NO_OP;
    if i != stop && data[i] == b'(' {
        // Skip the '('
        i += 1;
        while i != stop && genutil::is_space_ascii_pub(data[i]) {
            i += 1;
        }
        if i + 3 > stop {
            return None;
        }
        i = convert_relation_at(data, i, &mut op)?;

        // Skip whitespace
        while i != stop && genutil::is_space_ascii_pub(data[i]) {
            i += 1;
        }
        let vstart = i;
        // memchr ')'
        let close = data[i..stop].iter().position(|&b| b == b')')? + i;
        if close == vstart {
            return None;
        }
        // Skip trailing whitespace
        let mut end = close;
        while end > vstart && genutil::is_space_ascii_pub(data[end - 1]) {
            end -= 1;
        }
        ver = String::from_utf8_lossy(&data[vstart..end]).into_owned();
        i = close + 1;
    } else {
        ver = String::new();
        op = dep::NO_OP;
    }

    // Skip whitespace
    while i != stop && genutil::is_space_ascii_pub(data[i]) {
        i += 1;
    }

    // Parse architecture restrictions
    if parse_arch_flags && i != stop && data[i] == b'[' {
        i += 1;
        while i != stop && genutil::is_space_ascii_pub(data[i]) && data[i] != b']' {
            i += 1;
        }
        // malformed
        if i == stop || data[i] == b']' {
            return None;
        }

        let arch_lit = if arch.is_empty() {
            cfg.find("APT::Architecture", "")
        } else {
            arch.to_string()
        };
        let matches_arch = ArchSpec::new(cfg, &arch_lit, false);

        let mut found = false;
        let mut neg_arch = false;
        while i < stop && data[i] != b']' {
            // look for whitespace or ending ']' to end current Arch
            let mut end = i;
            while end < stop && !genutil::is_space_ascii_pub(data[end]) && data[end] != b']' {
                end += 1;
            }
            if end >= stop {
                return None;
            }

            let mut cur_neg = false;
            if data[i] == b'!' {
                neg_arch = true;
                cur_neg = true;
                i += 1;
            }
            if i >= end {
                return None;
            }
            let a = String::from_utf8_lossy(&data[i..end]).into_owned();
            if matches_arch.matches(&a) {
                found = true;
                if !cur_neg {
                    neg_arch = false;
                }
                // we found a match, so fast-forward to the end
                while end < stop && data[end] != b']' {
                    end += 1;
                }
            } else {
                while end < stop && genutil::is_space_ascii_pub(data[end]) {
                    end += 1;
                }
            }
            i = end;
        }

        if neg_arch {
            found = !found;
        }
        if !found {
            package.clear(); /* not for this arch */
        }

        // Skip whitespace
        i += 1;
        while i < stop && genutil::is_space_ascii_pub(data[i]) {
            i += 1;
        }
    }

    if parse_restrictions {
        // Parse a restrictions formula in disjunctive normal form:
        // (foo AND bar) OR (blub AND bla)
        let profiles = genutil::get_build_profiles(cfg);

        // if the next character is a restriction list, then by default
        // the dependency does not apply; otherwise it applies
        let mut applies1 = i >= stop || data[i] != b'<';
        while i != stop {
            if data[i] != b'<' {
                break;
            }
            i += 1;
            if i == stop {
                return None;
            }
            let mut end = i;
            if applies1 {
                while end != stop && data[end] != b'>' {
                    end += 1;
                }
                i = end + 1;
                while i != stop && genutil::is_space_ascii_pub(data[i]) {
                    i += 1;
                }
            } else {
                let mut applies2 = true;
                while i != stop {
                    // look for whitespace or ending '>'
                    while end != stop
                        && !genutil::is_space_ascii_pub(data[end])
                        && data[end] != b'>'
                    {
                        end += 1;
                    }
                    if end == stop {
                        return None;
                    }
                    let mut neg_restriction = false;
                    if data[i] == b'!' {
                        neg_restriction = true;
                        i += 1;
                    }
                    let restriction = String::from_utf8_lossy(&data[i..end]).into_owned();
                    if !restriction.is_empty()
                        && !profiles.is_empty()
                        && profiles.contains(&restriction)
                    {
                        if neg_restriction {
                            applies2 = false;
                            while end != stop && data[end] != b'>' {
                                end += 1;
                            }
                        }
                    } else if !neg_restriction {
                        applies2 = false;
                        while end != stop && data[end] != b'>' {
                            end += 1;
                        }
                    }
                    if data[end] == b'>' {
                        end += 1;
                        i = end;
                        while i != stop && genutil::is_space_ascii_pub(data[i]) {
                            i += 1;
                        }
                        break;
                    }
                    i = end;
                    while i != stop && genutil::is_space_ascii_pub(data[i]) {
                        i += 1;
                    }
                }
                if applies2 {
                    applies1 = true;
                }
            }
        }
        if !applies1 {
            package.clear(); // not for this restriction
        }
    }

    if i != stop && data[i] == b'|' {
        op |= dep::OR;
    }

    if i == stop || data[i] == b',' || data[i] == b'|' {
        if i != stop {
            i += 1;
            while i != stop && genutil::is_space_ascii_pub(data[i]) {
                i += 1;
            }
        }
        return Some((i, package, ver, op));
    }
    None
}

/// `APT::KernelAutoRemoveHelper::getUname`.
#[allow(non_snake_case)]
fn kernel_auto_remove_uName(package_name: &str) -> String {
    const PREFIXES: &[&str] = &["linux-image-", "kfreebsd-image-", "gnumach-image-"];
    for prefix in PREFIXES {
        if !package_name.starts_with(prefix) {
            continue;
        }
        if package_name.ends_with("-dbgsym") || package_name.ends_with("-dbg") {
            continue;
        }
        let uname = &package_name[prefix.len()..];
        // aUname must start with [0-9]+\.
        if uname.len() < 2 {
            continue;
        }
        if !uname.as_bytes()[0].is_ascii_digit() {
            continue;
        }
        match uname.find(|c: char| !c.is_ascii_digit()) {
            None => continue,
            Some(d) if uname.as_bytes()[d] != b'.' => continue,
            _ => return uname.to_string(),
        }
    }
    String::new()
}

/// tagfile-keys.list order — the `pkgTagSection::Key` enum values used
/// by the "Problem parsing dependency %zu" diagnostic.
const KEY_NAMES: &[&str] = &[
    "Architecture",
    "Auto-Built-Package",
    "Binary",
    "Breaks",
    "Build-Conflicts",
    "Build-Conflicts-Arch",
    "Build-Conflicts-Indep",
    "Build-Depends",
    "Build-Depends-Arch",
    "Build-Depends-Indep",
    "Build-Essential",
    "Built-For-Profiles",
    "Built-Using",
    "Checksums-Md5",
    "Checksums-Sha1",
    "Checksums-Sha256",
    "Checksums-Sha512",
    "Conffiles",
    "Config-Version",
    "Conflicts",
    "Depends",
    "Description",
    "Description-md5",
    "Directory",
    "Enhances",
    "Essential",
    "Filename",
    "Files",
    "Format",
    "Homepage",
    "Important",
    "Installed-Size",
    "Maintainer",
    "MD5sum",
    "Multi-Arch",
    "Origin",
    "Original-Maintainer",
    "Package",
    "Package-List",
    "Package-Type",
    "Phased-Update-Percentage",
    "Pre-Depends",
    "Priority",
    "Protected",
    "Provides",
    "Recommends",
    "Replaces",
    "Section",
    "SHA1",
    "SHA256",
    "SHA512",
    "Size",
    "Source",
    "Standards-Version",
    "Static-Built-Using",
    "Status",
    "Suggests",
    "Tag",
    "Task",
    "Testsuite",
    "Testsuite-Triggers",
    "Uploaders",
    "Vcs-Arch",
    "Vcs-Browser",
    "Vcs-Bzr",
    "Vcs-Cvs",
    "Vcs-Darcs",
    "Vcs-Git",
    "Vcs-Hg",
    "Vcs-Mtn",
    "Vcs-Svn",
    "Version",
    "Source-Version",
    "Architecture-Variant",
];

fn dep_key_num(key: &str) -> usize {
    KEY_NAMES.iter().position(|k| *k == key).unwrap_or(0)
}
