//! Read-only `pkgDepCache` port — the dependency-state machinery
//! `apt-cache` builds lazily via `GetDepCache()`/`BuildDepCache()`.
//!
//! Upstream `pkgDepCache::Init` fixes every package at
//! `Mode=ModeKeep`/`InstallVer=CurrentVer`, computes per-dependency
//! `DepNow|DepInstall|DepCVer` bits plus or-group bits, folds each
//! package's version dependency lists into `DepState`, derives
//! `Status` from `VerIterator::CompareVer`, then the `ActionGroup`
//! destructor runs `MarkRequired`+`Sweep` for the `Garbage` flag.
//! `readStateFile` loads `Flag::Auto` from extended_states.
//!
//! Nothing here mutates solver state: apt-cache never does, so
//! `InstallVer == CurrentVer`, `Mode == ModeKeep`, `Install() ==
//! false`, and `Delete() == false` throughout.

use crate::cache::{flag, Cache};
use crate::config::Config;
use crate::ere::{Ere, EreOpts};
use crate::preferences::Preferences;
use std::collections::HashSet;

// pkgCache::Dep::DepFlags
const DEP_NOW: u8 = 1 << 0;
const DEP_INSTALL: u8 = 1 << 1;
const DEP_CVER: u8 = 1 << 2;
// pkgCache::Dep::DepStateFlags
const ST_NOW_POLICY: u8 = 1 << 0;
const ST_NOW_MIN: u8 = 1 << 1;
const ST_INST_POLICY: u8 = 1 << 2;
const ST_INST_MIN: u8 = 1 << 3;
const ST_CAND_POLICY: u8 = 1 << 4;
const ST_CAND_MIN: u8 = 1 << 5;
// pkgCache::Dep::DepType
const DEP_DEPENDS: u8 = 1;
const DEP_PREDEPENDS: u8 = 2;
const DEP_SUGGESTS: u8 = 3;
const DEP_RECOMMENDS: u8 = 4;
const DEP_CONFLICTS: u8 = 5;
const DEP_OBSOLETES: u8 = 7;
const DEP_DPKG_BREAKS: u8 = 8;
// pkgCache::Dep::DepCompareOp flag bits
const OP_OR: u8 = 0x10;
const OP_MULTIARCH_IMPLICIT: u8 = 0x20;
// pkgCache::Version::MultiArch & Same
const MULTIARCH_SAME: u8 = 4;
// pkgCache::Flag::PkgFlags (StateCache::Flags mirrors these for Auto)
const FLAG_ESSENTIAL: u8 = 1 << 3;
const FLAG_IMPORTANT: u8 = 1 << 4;
// pkgCache::State::VerPriority::Required
const PRIORITY_REQUIRED: u8 = 1;
// pkgCache::State::PkgSelectedState::Hold
const SEL_HOLD: u8 = 2;

/// Which installed-state `CheckDep` probes. In the read-only
/// depcache `InstallVer == CurrentVer`, so Now and Install probes
/// are equivalent; both are still computed for clarity.
#[derive(Clone, Copy, PartialEq)]
enum VerKind {
    Now,
    Install,
    Candidate,
}

pub struct DepCache<'a> {
    pub cache: &'a Cache,
    cfg: &'a Config,
    prefs: &'a Preferences,
    /// `StateCache::CandidateVer` per package record index.
    cand: Vec<u32>,
    /// `StateCache::Status` — `VerIterator::CompareVer` result
    /// (-1, 0, 1, 2) per package index.
    status: Vec<i8>,
    /// `pkgDepCache::DepState` — per-`Dependency`-record byte,
    /// indexed by `dep_id`.
    dep_state: Vec<u8>,
    /// `StateCache::DepState` per package index.
    pkg_dep: Vec<u8>,
    /// `StateCache::Garbage` per package index.
    garbage: Vec<bool>,
    /// `StateCache::Flags & Flag::Auto` — extended_states
    /// `Auto-Installed`, keyed by `pkg->ID` like upstream.
    auto: HashSet<u32>,
    /// `APT::Configuration::getMachineID` (depcache `d->machineID`).
    machine_id: String,
    /// `APT::Configuration::isChroot` (cached `ischroot -t`).
    is_chroot: bool,
    /// Lazily-built protected-kernels matcher (`$kernel` provides).
    prot_kernels: std::cell::OnceCell<Option<Ere>>,
    /// Lazily-built `APT::VersionedKernelPackages` matcher.
    versioned_kernel: std::cell::OnceCell<Option<Ere>>,
    /// `APT::NeverAutoRemove` regexes (`DefaultRootSetFunc`),
    /// `None` entries never match (upstream NULL pattern slot).
    never_auto: Vec<Option<Ere>>,
    /// `MarkRequired` working state.
    marked: Vec<bool>,
    fully_explored: Vec<bool>,
}

impl<'a> DepCache<'a> {
    /// `pkgDepCache` ctor + `Init` + `readStateFile` + the
    /// `ActionGroup` destructor's `MarkAndSweep`. `auto` holds
    /// package *indices* flagged `Auto-Installed` (see
    /// `load_auto_installed` in main.rs); upstream keys state by
    /// `Pkg->ID`, which equals the record index.
    pub fn new(
        cache: &'a Cache,
        cfg: &'a Config,
        prefs: &'a Preferences,
        auto: &HashSet<u32>,
    ) -> Self {
        let n = cache.package_count as usize;
        let mut dc = DepCache {
            cache,
            cfg,
            prefs,
            cand: vec![0; n],
            status: vec![0; n],
            dep_state: vec![0; cache.depends_count as usize],
            pkg_dep: vec![0; n],
            garbage: vec![false; n],
            auto: auto.iter().map(|&p| cache.pkg_id(p)).collect(),
            machine_id: get_machine_id(cfg),
            is_chroot: is_chroot(cfg),
            prot_kernels: std::cell::OnceCell::new(),
            versioned_kernel: std::cell::OnceCell::new(),
            never_auto: Vec::new(),
            marked: vec![false; n],
            fully_explored: vec![false; n],
        };
        dc.init();
        dc
    }

    // -- candidate / status -------------------------------------------------

    /// `pkgPolicy::GetPriority(Ver, ConsiderFiles=true)` with the
    /// `ExcludePhased` ceiling applied (`std::min(prio, ceiling)`).
    fn ver_priority(&self, ver: u32) -> i32 {
        let ceiling = if self.exclude_phased(ver) {
            1
        } else {
            i32::MAX
        };
        self.prefs.version_priority(self.cache, ver).min(ceiling)
    }

    /// `pkgPolicy::GetCandidateVer`.
    fn get_candidate_ver(&self, pkg: u32) -> u32 {
        let cur = self.cache.pkg_cur_ver(pkg);
        let mut cand = 0u32;
        let mut cand_prio: i32 = -1;
        for ver in self.cache.pkg_versions(pkg) {
            let prio = self.ver_priority(ver);
            if prio == 0 || prio <= cand_prio {
                continue;
            }
            if cur != 0
                && prio < 1000
                && matches!(
                    crate::debian_version_cmp(
                        self.cache.ver_str(ver).unwrap_or(""),
                        self.cache.ver_str(cur).unwrap_or("")
                    ),
                    Some(std::cmp::Ordering::Less)
                )
            {
                continue;
            }
            cand_prio = prio;
            cand = ver;
        }
        cand
    }

    /// `VerIterator::CompareVer` restricted to one package's version
    /// list (exactly what upstream scans).
    fn compare_ver(&self, a: u32, b: u32) -> i8 {
        if a == b {
            return 0;
        }
        if a == 0 {
            return -1;
        }
        if b == 0 {
            return 1;
        }
        let vers = self.cache.pkg_versions(self.cache.ver_parent_pkg(a));
        let Some(pos_a) = vers.iter().position(|&v| v == a) else {
            return -1;
        };
        if vers[pos_a..].contains(&b) {
            1
        } else {
            -1
        }
    }

    // -- dependency primitives (DepIterator methods) ------------------------

    /// `DepIterator::IsNegative` — DpkgBreaks/Conflicts/Obsoletes.
    fn is_negative(&self, dd: u32) -> bool {
        matches!(
            self.cache.dd_type(dd),
            DEP_CONFLICTS | DEP_OBSOLETES | DEP_DPKG_BREAKS
        )
    }

    /// `DepIterator::IsMultiArchImplicit`.
    fn is_multiarch_implicit(&self, dd: u32) -> bool {
        self.cache.dd_compare_op(dd) & OP_MULTIARCH_IMPLICIT != 0
    }

    /// `DepIterator::IsCritical` — negative or Depends/PreDepends.
    fn is_critical(&self, dd: u32) -> bool {
        self.is_negative(dd) || matches!(self.cache.dd_type(dd), DEP_DEPENDS | DEP_PREDEPENDS)
    }

    /// `DepIterator::IsSatisfied(VerIterator)` —
    /// `VS->CheckDep(Ver.VerStr(), CompareOp, TargetVer())`.
    fn dep_satisfied_ver(&self, dd: u32, ver: u32) -> bool {
        self.cache.check_dep(
            self.cache.ver_str(ver).unwrap_or(""),
            self.cache.dd_compare_op(dd),
            self.cache.dd_version(dd),
        )
    }

    /// `DepIterator::IsSatisfied(PrvIterator)`.
    fn dep_satisfied_prv(&self, dd: u32, prv: u32) -> bool {
        self.cache.check_dep(
            self.cache.prv_provide_version(prv).unwrap_or(""),
            self.cache.dd_compare_op(dd),
            self.cache.dd_version(dd),
        )
    }

    /// `DepIterator::IsIgnorable(PkgIterator)`.
    fn ignorable_pkg(&self, dep: u32, dd: u32, pt: u32) -> bool {
        if !self.is_negative(dd) {
            return false;
        }
        let pp = self.cache.dep_parent_pkg(dep);
        if self.cache.pkg_group(pp) != self.cache.pkg_group(pt) {
            return false;
        }
        if pp == pt {
            return true;
        }
        let pv = self.cache.dep_parent_ver(dep);
        if pv != 0 && self.cache.ver_multiarch(pv) & MULTIARCH_SAME != 0 {
            return !self.is_multiarch_implicit(dd);
        }
        false
    }

    /// `DepIterator::IsIgnorable(PrvIterator)`.
    fn ignorable_prv(&self, dep: u32, dd: u32, prv: u32) -> bool {
        if !self.is_negative(dd) {
            return false;
        }
        let owner = self.cache.prv_owner_pkg(prv);
        let pkg = self.cache.dep_parent_pkg(dep);
        if self.cache.pkg_group(owner) == self.cache.pkg_group(pkg) {
            return true;
        }
        self.is_multiarch_implicit(dd) && self.cache.pkg_group(owner) != self.cache.pkg_group(pkg)
    }

    /// `pkgDepCache::CheckDep` for one (dep, dd) pair.
    fn check_dep(&self, dep: u32, dd: u32, kind: VerKind) -> bool {
        let target = self.cache.dd_package(dd);
        if !self.ignorable_pkg(dep, dd, target) {
            let cur = self.cache.pkg_cur_ver(target);
            match kind {
                VerKind::Now | VerKind::Install => {
                    // InstallVer == CurrentVer in the read-only depcache.
                    if cur != 0 && self.dep_satisfied_ver(dd, cur) {
                        return true;
                    }
                }
                VerKind::Candidate => {
                    let c = self.cand[self.cache.pkg_id(target) as usize];
                    if c != 0 && self.dep_satisfied_ver(dd, c) {
                        return true;
                    }
                }
            }
        }
        if self.cache.dd_type(dd) == DEP_OBSOLETES {
            return false;
        }
        for prv in self.cache.pkg_provides(target) {
            if self.ignorable_prv(dep, dd, prv) {
                continue;
            }
            let owner = self.cache.prv_owner_pkg(prv);
            let oid = self.cache.pkg_id(owner) as usize;
            let ok = match kind {
                VerKind::Now | VerKind::Install => {
                    self.cache.pkg_cur_ver(owner) == self.cache.prv_version(prv)
                }
                VerKind::Candidate => self.cand[oid] == self.cache.prv_version(prv),
            };
            if !ok {
                continue;
            }
            if self.dep_satisfied_prv(dd, prv) {
                return true;
            }
        }
        false
    }

    /// `pkgDepCache::DependencyState` — DepNow|DepInstall|DepCVer.
    fn dependency_state(&self, dep: u32, dd: u32) -> u8 {
        let mut s = 0u8;
        if self.check_dep(dep, dd, VerKind::Now) {
            s |= DEP_NOW;
        }
        if self.check_dep(dep, dd, VerKind::Install) {
            s |= DEP_INSTALL;
        }
        if self.check_dep(dep, dd, VerKind::Candidate) {
            s |= DEP_CVER;
        }
        s
    }

    /// `pkgDepCache::Policy::IsImportantDep` — critical deps always;
    /// Recommends gated on `APT::Install-Recommends` or
    /// `APT::Install-Recommends-Sections`; Suggests on
    /// `APT::Install-Suggests`.
    fn is_important_dep(&self, dep: u32, dd: u32) -> bool {
        if self.is_critical(dd) {
            return true;
        }
        match self.cache.dd_type(dd) {
            DEP_RECOMMENDS => {
                if self.cfg.find_b("APT::Install-Recommends", true) {
                    return true;
                }
                let sec = self
                    .cache
                    .ver_section(self.cache.dep_parent_ver(dep))
                    .unwrap_or("");
                !sec.is_empty()
                    && self
                        .cfg
                        .subtree_values("APT::Install-Recommends-Sections")
                        .iter()
                        .any(|v| v == sec)
            }
            DEP_SUGGESTS => self.cfg.find_b("APT::Install-Suggests", false),
            _ => false,
        }
    }

    /// `DepIterator::GlobOr` grouping for one version's dep list:
    /// the `Or` flag means "another alternative FOLLOWS", so a group
    /// runs from a record without `Or` through the last record with
    /// `Or` (or a lone record). Returns `(first_idx, last_idx)`.
    fn or_groups(&self, pairs: &[(u32, u32)]) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < pairs.len() {
            let mut j = i;
            while j + 1 < pairs.len() && self.cache.dd_compare_op(pairs[j].1) & OP_OR != 0 {
                j += 1;
            }
            out.push((i, j));
            i = j + 1;
        }
        out
    }

    /// `pkgDepCache::VersionState`.
    fn version_state(&self, ver: u32, check: u8, set_min: u8, set_policy: u8) -> u8 {
        let pairs = self.cache.ver_deps(ver);
        let mut dep: u8 = 0xFF;
        for (si, ei) in self.or_groups(&pairs) {
            let end_dep = pairs[ei].0;
            let st = self.dep_state[self.cache.dep_id(end_dep) as usize];
            let state = st | (st >> 3);
            let start_dd = pairs[si].1;
            let start_dep = pairs[si].0;
            if self.is_critical(start_dd) {
                if state & check != check {
                    return dep & !(set_min | set_policy);
                }
            } else if self.is_important_dep(start_dep, start_dd) && state & check != check {
                dep &= !set_policy;
            }
        }
        dep
    }

    /// `pkgDepCache::UpdateVerState`.
    fn update_ver_state(&mut self, pkg: u32) {
        let id = self.cache.pkg_id(pkg) as usize;
        let mut dep: u8 = 0xFF;
        let cur = self.cache.pkg_cur_ver(pkg);
        if cur != 0 {
            dep &= self.version_state(cur, DEP_NOW, ST_NOW_MIN, ST_NOW_POLICY);
        }
        let cand = self.cand[id];
        if cand != 0 {
            dep &= self.version_state(cand, DEP_INSTALL, ST_CAND_MIN, ST_CAND_POLICY);
        }
        // InstallVer == CurrentVer.
        if cur != 0 {
            dep &= self.version_state(cur, DEP_INSTALL, ST_INST_MIN, ST_INST_POLICY);
        }
        self.pkg_dep[id] = dep;
    }

    /// `pkgDepCache::Init` (dependency pass + Status) +
    /// `readStateFile` + `MarkAndSweep`.
    fn init(&mut self) {
        let pkgs = self.cache.all_pkgs();
        // Candidate + status for every package (StateCache::Update).
        for &pkg in &pkgs {
            let id = self.cache.pkg_id(pkg) as usize;
            self.cand[id] = self.get_candidate_ver(pkg);
            let cur = self.cache.pkg_cur_ver(pkg);
            self.status[id] = if cur == 0 || !self.cache.pkg_has_versions(pkg) || self.cand[id] == 0
            {
                2
            } else {
                self.compare_ver(self.cand[id], cur)
            };
        }
        // PerformDependencyPass: per package, dep states for all its
        // versions, then the folded package DepState.
        for &pkg in &pkgs {
            for ver in self.cache.pkg_versions(pkg) {
                let pairs = self.cache.ver_deps(ver);
                let mut group = 0u8;
                for &(dep, dd) in &pairs {
                    let did = self.cache.dep_id(dep) as usize;
                    let mut state = self.dependency_state(dep, dd);
                    group |= state;
                    state |= group << 3;
                    if self.cache.dd_compare_op(dd) & OP_OR == 0 {
                        group = 0;
                    }
                    if self.is_negative(dd) {
                        state = !state;
                    }
                    self.dep_state[did] = state;
                }
            }
            self.update_ver_state(pkg);
        }
        // readStateFile's Flag::Auto is supplied by the caller
        // (`auto`); MarkRequired + Sweep run here like the
        // ActionGroup destructor.
        self.mark_and_sweep(&pkgs);
    }

    // -- public accessors used by the pattern matchers ---------------------

    /// `StateCache::Flags & Flag::Auto`.
    pub fn is_automatic(&self, pkg: u32) -> bool {
        self.auto.contains(&self.cache.pkg_id(pkg))
    }

    /// `StateCache::InstBroken() || NowBroken()`.
    pub fn is_broken(&self, pkg: u32) -> bool {
        let d = self.pkg_dep[self.cache.pkg_id(pkg) as usize];
        d & ST_NOW_MIN != ST_NOW_MIN || d & ST_INST_MIN != ST_INST_MIN
    }

    /// `StateCache::Garbage`.
    pub fn is_garbage(&self, pkg: u32) -> bool {
        self.garbage[self.cache.pkg_id(pkg) as usize]
    }

    /// `StateCache::Upgradable()` — `Status >= 1 && CandidateVer != 0`.
    /// (`?upgradable` additionally requires `CurrentVer != 0`.)
    pub fn is_upgradable(&self, pkg: u32) -> bool {
        let id = self.cache.pkg_id(pkg) as usize;
        self.status[id] >= 1 && self.cand[id] != 0
    }

    /// `pkgDepCache::PhasingApplied`.
    pub fn phasing_applied(&self, pkg: u32) -> bool {
        if self.cache.pkg_cur_ver(pkg) == 0 {
            return false;
        }
        let cand = self.cand[self.cache.pkg_id(pkg) as usize];
        if cand == 0 {
            return false;
        }
        if self.cache.ver_phased(cand) == 100 {
            return false;
        }
        if self.is_security_update(cand) {
            return false;
        }
        is_ignored_phased_update(&self.machine_id, self.is_chroot, self.cfg, self.cache, cand)
    }

    /// `pkgCache::VerIterator::IsSecurityUpdate`.
    pub fn is_security_update(&self, ver: u32) -> bool {
        let pkg = self.cache.ver_parent_pkg(ver);
        let installed = self.cache.pkg_cur_ver(pkg);
        let vers = self.cache.pkg_versions(pkg);
        let Some(pos) = vers.iter().position(|&v| v == ver) else {
            return false;
        };
        for &ov in &vers[pos..] {
            if installed != 0 && ov == installed {
                break;
            }
            for (pf, _) in self.cache.ver_files(ov) {
                let rls = self.cache.pf_release(pf);
                let archive = if rls != 0 {
                    self.cache.rls_archive(rls)
                } else {
                    // PkgFileIterator::Archive falls back to Component.
                    self.cache.pf_component(pf)
                };
                if archive.is_some_and(|a| a.ends_with("-security")) {
                    return true;
                }
            }
        }
        false
    }

    /// `Ver.SourcePkgName()` — source package group name.
    pub fn source_pkg_name(&self, ver: u32) -> String {
        let sv = self.cache.ver_source_version(ver);
        if sv == 0 {
            return String::new();
        }
        self.cache
            .grp_name(self.cache.sv_group(sv))
            .unwrap_or("")
            .to_string()
    }

    /// `Ver.SourceVerStr()`.
    pub fn source_ver_str(&self, ver: u32) -> String {
        let sv = self.cache.ver_source_version(ver);
        if sv == 0 {
            return String::new();
        }
        self.cache.sv_ver_str(sv).unwrap_or("").to_string()
    }

    /// `VerFile.File().Archive()` — ReleaseFile archive, else component.
    pub fn file_archive(&self, pf: u32) -> Option<&str> {
        let rls = self.cache.pf_release(pf);
        if rls != 0 {
            self.cache.rls_archive(rls)
        } else {
            self.cache.pf_component(pf)
        }
    }

    /// `VerFile.File().Codename()` — NULL without a ReleaseFile.
    pub fn file_codename(&self, pf: u32) -> Option<&str> {
        let rls = self.cache.pf_release(pf);
        if rls != 0 {
            self.cache.rls_codename(rls)
        } else {
            None
        }
    }

    /// `VerFile.File().Origin()` — NULL without a ReleaseFile.
    pub fn file_origin(&self, pf: u32) -> Option<&str> {
        let rls = self.cache.pf_release(pf);
        if rls != 0 {
            self.cache.rls_origin(rls)
        } else {
            None
        }
    }

    /// `VerFile.File().Version()` — ReleaseFile version, else "".
    pub fn file_version(&self, pf: u32) -> Option<&str> {
        let rls = self.cache.pf_release(pf);
        if rls != 0 {
            self.cache.rls_version(rls)
        } else {
            None
        }
    }

    /// `pkgCache::VerIterator::Downloadable`.
    pub fn ver_downloadable(&self, ver: u32) -> bool {
        if self.cache.ver_size(ver) == 0 {
            return false;
        }
        self.cache
            .ver_files(ver)
            .iter()
            .any(|(pf, _)| self.cache.pf_flags(*pf) & flag::NOT_SOURCE == 0)
    }

    /// `StateCache::CandidateVer` (depcache candidate, phased-aware).
    pub fn candidate_ver(&self, pkg: u32) -> u32 {
        self.cand[self.cache.pkg_id(pkg) as usize]
    }

    // -- phasing ------------------------------------------------------------

    /// `ExcludePhased` (policy.cc) — caps priority at 1 when the
    /// legacy phasing draw excludes this version.
    fn exclude_phased(&self, ver: u32) -> bool {
        if self.cache.ver_phased(ver) == 100 {
            return false;
        }
        if !self.cfg.find_b("APT::Get::Phase-Policy", false) {
            return false;
        }
        if self.cfg.find_b(
            "APT::Get::Always-Include-Phased-Updates",
            self.cfg
                .find_b("Update-Manager::Always-Include-Phased-Updates", false),
        ) {
            return false;
        }
        if self.cfg.find_b(
            "APT::Get::Never-Include-Phased-Updates",
            self.cfg
                .find_b("Update-Manager::Never-Include-Phased-Updates", false),
        ) {
            return true;
        }
        if self.machine_id.is_empty()
            || std::env::var_os("SOURCE_DATE_EPOCH").is_some()
            || self.is_chroot
        {
            return false;
        }
        phased_draw(&self.phased_seed(ver)) > self.cache.ver_phased(ver) as u32
    }

    /// `seedStr = SourcePkgName-SourceVerStr-machineID`.
    fn phased_seed(&self, ver: u32) -> String {
        format!(
            "{}-{}-{}",
            self.source_pkg_name(ver),
            self.source_ver_str(ver),
            self.machine_id
        )
    }

    // -- MarkRequired + Sweep (autoremove) -----------------------------------

    /// `APT::KernelAutoRemoveHelper::getUname`.
    fn get_uname(package_name: &str) -> String {
        for prefix in ["linux-image-", "kfreebsd-image-", "gnumach-image-"] {
            if !package_name.starts_with(prefix) {
                continue;
            }
            if package_name.ends_with("-dbgsym") || package_name.ends_with("-dbg") {
                continue;
            }
            let u = &package_name[prefix.len()..];
            let bytes = u.as_bytes();
            if bytes.len() < 2 || !bytes[0].is_ascii_digit() {
                continue;
            }
            match bytes.iter().position(|b| !b.is_ascii_digit()) {
                Some(i) if bytes[i] == b'.' => return u.to_string(),
                _ => continue,
            }
        }
        String::new()
    }

    /// `GetProtectedKernelsRegex` — builds the keep-kernels regex;
    /// empty string means "protect nothing" (upstream returns "").
    fn protected_kernels_regex(&self) -> String {
        if !self.cfg.find_b("APT::Protect-Kernels", true) {
            return String::new();
        }
        // kernel version -> unames; upstream std::map orders by
        // CmpVersion ascending (rbegin iterates newest first for the
        // keep selection; the regex lists versions ascending).
        let mut v2u: Vec<(String, Vec<String>)> = Vec::new();
        let uts_release = if std::env::var_os("SOURCE_DATE_EPOCH").is_none() {
            uname_release()
        } else {
            String::new()
        };
        // FindPkg("$kernel", "any") then its ProvidesList.
        let grp = self.cache.find_grp("$kernel");
        if grp == 0 {
            return String::new();
        }
        let pkg = self.cache.grp_find_pkg(grp, "any");
        if pkg == 0 {
            return String::new();
        }
        let mut booted_version = String::new();
        for prv in self.cache.pkg_provides(pkg) {
            let p = self.cache.ver_parent_pkg(self.cache.prv_version(prv));
            if self.cache.pkg_cur_ver(p) == 0 {
                continue;
            }
            let name = self.cache.pkg_name(p).unwrap_or("").to_string();
            let uname = Self::get_uname(&name);
            if uname.is_empty() {
                continue;
            }
            let ver_str = self
                .cache
                .ver_str(self.cache.pkg_cur_ver(p))
                .unwrap_or("")
                .to_string();
            // std::map with CmpVersion comparator: equal-comparing
            // version strings share one entry (first key kept).
            match v2u.iter_mut().find(|(v, _)| {
                crate::debian_version_cmp(v, &ver_str)
                    .map(|o| o == std::cmp::Ordering::Equal)
                    .unwrap_or(false)
            }) {
                Some((_, u)) => u.push(uname.clone()),
                None => v2u.push((ver_str.clone(), vec![uname.clone()])),
            }
            if uname == uts_release {
                booted_version = ver_str;
            }
        }
        if v2u.is_empty() {
            return String::new();
        }
        // Ascending CmpVersion order for the emitted regex.
        v2u.sort_by(|a, b| {
            crate::debian_version_cmp(&a.0, &b.0).unwrap_or(std::cmp::Ordering::Equal)
        });
        // Keep selection iterates rbegin (newest first).
        let mut keep: HashSet<String> = HashSet::new();
        let mut keep_kernels = self.cfg.find_i("APT::NeverAutoRemove::KernelCount", 2) as u64;
        if keep_kernels < 2 {
            keep_kernels = 2;
        }
        if !booted_version.is_empty() {
            keep.insert(booted_version.clone());
        }
        for (v, _) in v2u.iter().rev() {
            if keep.len() as u64 >= keep_kernels {
                break;
            }
            if *v == booted_version {
                continue;
            }
            keep.insert(v.clone());
        }
        // Build regex over APT::VersionedKernelPackages patterns.
        let patterns = self
            .cfg
            .find_vector("APT::VersionedKernelPackages", "", false);
        let mut ss = String::new();
        for pattern in &patterns {
            // Legacy: always protect the booted uname.
            if !uts_release.is_empty() {
                ss.push('|');
                ss.push('^');
                ss.push_str(pattern);
                ss.push('-');
                ss.push_str(&escape_special(&uts_release));
                ss.push('$');
            }
            for (ver, unames) in &v2u {
                if keep.contains(ver) {
                    for uname in unames {
                        ss.push('|');
                        ss.push('^');
                        ss.push_str(pattern);
                        ss.push('-');
                        ss.push_str(&escape_special(uname));
                        ss.push('$');
                    }
                }
            }
        }
        if ss.is_empty() {
            return String::new();
        }
        ss[1..].to_string()
    }

    fn prot_kernels_re(&self) -> Option<&Ere> {
        self.prot_kernels
            .get_or_init(|| {
                let re = self.protected_kernels_regex();
                if re.is_empty() {
                    None
                } else {
                    match Ere::compile(&re, true) {
                        Ok(e) => Some(e),
                        Err(err) => {
                            crate::err::error(format!("Regex compilation error - {err}"));
                            None
                        }
                    }
                }
            })
            .as_ref()
    }

    /// `IsAVersionedKernelPackage` — regex over
    /// `APT::VersionedKernelPackages`, `^p1-.*$|^p2-.*$`; empty
    /// pattern list → FalseMatcher (never matches).
    fn versioned_kernel_re(&self) -> Option<&Ere> {
        self.versioned_kernel
            .get_or_init(|| {
                let patterns = self
                    .cfg
                    .find_vector("APT::VersionedKernelPackages", "", false);
                if patterns.is_empty() {
                    return None;
                }
                let mut re = String::from("^");
                for (i, p) in patterns.iter().enumerate() {
                    if i + 1 < patterns.len() {
                        re.push_str(p);
                        re.push_str("-.*$|^");
                    } else {
                        re.push_str(p);
                        re.push_str("-.*$");
                    }
                }
                match Ere::compile(&re, true) {
                    Ok(e) => Some(e),
                    Err(err) => {
                        crate::err::error(format!("Regex compilation error - {err}"));
                        None
                    }
                }
            })
            .as_ref()
    }

    /// `DefaultRootSetFunc2::InRootSet` — protected kernels OR
    /// `APT::NeverAutoRemove` regexes on the package name.
    fn in_root_set(&self, pkg: u32) -> bool {
        if let Some(name) = self.cache.pkg_name(pkg) {
            if let Some(re) = self.prot_kernels_re() {
                if re.is_match(name, ERE_ICASE) {
                    return true;
                }
            }
        }
        if let Some(name) = self.cache.pkg_name(pkg) {
            if self
                .never_auto
                .iter()
                .flatten()
                .any(|re| re.is_match(name, ERE_ICASE))
            {
                return true;
            }
        }
        false
    }

    /// `MarkRequired` + `Sweep` (`MarkAndSweep`).
    fn mark_and_sweep(&mut self, pkgs: &[u32]) {
        // DefaultRootSetFunc (MatchAgainstConfig) construction:
        // invalid regexes warn and are dropped; an empty list pushes
        // a NULL slot that never matches.
        if self.never_auto.is_empty() {
            let mut v: Vec<Option<Ere>> = Vec::new();
            let patterns = self.cfg.find_vector("APT::NeverAutoRemove", "", false);
            if patterns.is_empty() {
                v.push(None);
            } else {
                for p in &patterns {
                    match Ere::compile(p, true) {
                        Ok(e) => v.push(Some(e)),
                        Err(_) => crate::err::warning(format!(
                            "Invalid regular expression '{p}' in configuration option 'APT::NeverAutoRemove' will be ignored."
                        )),
                    }
                }
            }
            self.never_auto = v;
        }
        let follow_recommends = self
            .cfg
            .find_b("APT::AutoRemove::RecommendsImportant", true);
        let follow_suggests = self.cfg.find_b("APT::AutoRemove::SuggestsImportant", true);
        for i in 0..self.marked.len() {
            self.marked[i] = false;
            self.fully_explored[i] = false;
            self.garbage[i] = false;
        }
        // MarkRequired.
        for &pkg in pkgs {
            let id = self.cache.pkg_id(pkg) as usize;
            if self.marked[id] || self.is_boring(pkg) {
                continue;
            }
            let cur = self.cache.pkg_cur_ver(pkg);
            // Upstream: Auto comes from StateCache::Flags (extended_
            // states), Essential/Important from the package record.
            // Root iff manual-installed, Essential, Important, Required,
            // NeverAutoRemove-listed, or held (IsModeChangeOk false).
            let is_root = !self.is_automatic(pkg)
                || self.cache.pkg_flags(pkg) & FLAG_ESSENTIAL != 0
                || self.cache.pkg_flags(pkg) & FLAG_IMPORTANT != 0
                || (cur != 0 && self.cache.ver_priority(cur) == PRIORITY_REQUIRED)
                || self.in_root_set(pkg)
                || !self.mode_change_ok(pkg);
            if !is_root {
                continue;
            }
            // Install() is always false → PV = P.CurrentVer().
            if cur == 0 {
                continue;
            }
            if !self.mark_package(pkg, cur, follow_recommends, follow_suggests, 0) {
                return;
            }
        }
        // Sweep.
        for &pkg in pkgs {
            let id = self.cache.pkg_id(pkg) as usize;
            let cur = self.cache.pkg_cur_ver(pkg);
            if cur != 0 && self.cache.ver_priority(cur) == PRIORITY_REQUIRED {
                continue;
            }
            // Install() is always false → `!Marked && CurrentVer`.
            if !self.marked[id] && cur != 0 {
                self.garbage[id] = true;
            }
        }
    }

    /// `IsPkgInBoringState` — ModeKeep always: not-installed & keep
    /// → boring; installed & delete → never (no deletes here).
    fn is_boring(&self, pkg: u32) -> bool {
        self.cache.pkg_cur_ver(pkg) == 0
    }

    /// `IsModeChangeOk(Cache, ModeGarbage, Pkg, 0, false)` — sanity
    /// (VersionList non-empty) plus the dpkg-hold check
    /// (`mode != ModeKeep && SelectedState == Hold && !Ignore-Hold`).
    fn mode_change_ok(&self, pkg: u32) -> bool {
        if !self.cache.pkg_has_versions(pkg) {
            return false;
        }
        if self.cache.pkg_sel(pkg) == SEL_HOLD && !self.cfg.find_b("APT::Ignore-Hold", false) {
            return false;
        }
        true
    }

    /// `MarkPackage` — recursive dependency marking.
    fn mark_package(
        &mut self,
        pkg: u32,
        ver: u32,
        follow_recommends: bool,
        follow_suggests: bool,
        depth: usize,
    ) -> bool {
        let id = self.cache.pkg_id(pkg) as usize;
        if ver == 0 || self.marked[id] {
            return true;
        }
        if self.is_boring(pkg) {
            self.fully_explored[id] = true;
            return true;
        }
        if depth > 3000 {
            return false;
        }
        self.marked[id] = true;
        for (_dep, dd) in self.cache.ver_deps(ver) {
            let t = self.cache.dd_package(dd);
            if t == 0 {
                continue;
            }
            let tid = self.cache.pkg_id(t) as usize;
            if self.fully_explored[tid] {
                continue;
            }
            let ty = self.cache.dd_type(dd);
            if ty != DEP_DEPENDS
                && ty != DEP_PREDEPENDS
                && !(follow_recommends && ty == DEP_RECOMMENDS)
                && !(follow_suggests && ty == DEP_SUGGESTS)
            {
                continue;
            }
            let mut unsatisfied_choice = false;
            // source package name -> provider versions
            let mut providers_by_source: Vec<(String, Vec<u32>)> = Vec::new();
            // Collect the real part.
            if !self.is_boring(t) {
                // Install() false → TV = T.CurrentVer().
                let tv = self.cache.pkg_cur_ver(t);
                if tv != 0 {
                    if !self.dep_satisfied_ver(dd, tv) {
                        unsatisfied_choice = true;
                    } else {
                        let src = self.source_pkg_name(tv);
                        match providers_by_source.iter_mut().find(|(s, _)| *s == src) {
                            Some((_, v)) => v.push(tv),
                            None => providers_by_source.push((src, vec![tv])),
                        }
                    }
                }
            }
            if providers_by_source.is_empty() && !unsatisfied_choice {
                self.marked[tid] = true;
            }
            // Collect the virtual part.
            for prv in self.cache.pkg_provides(t) {
                let pp = self.cache.ver_parent_pkg(self.cache.prv_version(prv));
                if self.is_boring(pp) {
                    continue;
                }
                // Install() false → PV = PP.CurrentVer(); it must be
                // the provide's owner version.
                let pv = self.cache.pkg_cur_ver(pp);
                if pv == 0 || pv != self.cache.prv_version(prv) {
                    continue;
                }
                if !self.dep_satisfied_prv(dd, prv) {
                    unsatisfied_choice = true;
                } else {
                    let src = self.source_pkg_name(pv);
                    match providers_by_source.iter_mut().find(|(s, _)| *s == src) {
                        Some((_, v)) => v.push(pv),
                        None => providers_by_source.push((src, vec![pv])),
                    }
                }
            }
            // Only the latest binary package of a source package is
            // marked; versioned-kernel groups keep only protected
            // kernels.
            for (_, providers) in providers_by_source.iter_mut() {
                if providers.len() > 1 {
                    // Highest source version wins (CmpVersion, ties
                    // by version ID — max_element keeps the LAST max,
                    // and sort_by_source_version orders A<B when
                    // CmpVersion(A,B)<0 or (equal and A->ID<B->ID)).
                    let mut best = providers[0];
                    for &v in &providers[1..] {
                        let cmp = crate::debian_version_cmp(
                            &self.source_ver_str(v),
                            &self.source_ver_str(best),
                        )
                        .unwrap_or(std::cmp::Ordering::Equal);
                        let better = cmp == std::cmp::Ordering::Greater
                            || (cmp == std::cmp::Ordering::Equal
                                && self.cache.ver_id(v) > self.cache.ver_id(best));
                        if better {
                            best = v;
                        }
                    }
                    let best_sv = self.source_ver_str(best);
                    providers.retain(|&v| self.source_ver_str(v) == best_sv);
                }
                if providers.len() == 1 {
                    continue;
                }
                let Some(vk) = self.versioned_kernel_re() else {
                    // FalseMatcher — not all providers are
                    // versioned kernel packages → keep group as-is.
                    continue;
                };
                let all_vk = providers.iter().all(|&v| {
                    let p = self.cache.ver_parent_pkg(v);
                    self.cache
                        .pkg_name(p)
                        .is_some_and(|n| vk.is_match(n, ERE_ICASE))
                });
                if !all_vk {
                    continue;
                }
                // At least one protected kernel must be present.
                let any_prot = self.prot_kernels_re().is_some_and(|pro| {
                    providers.iter().any(|&v| {
                        let p = self.cache.ver_parent_pkg(v);
                        self.cache
                            .pkg_name(p)
                            .is_some_and(|n| pro.is_match(n, ERE_ICASE))
                    })
                });
                if !any_prot {
                    continue;
                }
                if let Some(pro) = self.prot_kernels_re() {
                    providers.retain(|&v| {
                        let p = self.cache.ver_parent_pkg(v);
                        self.cache
                            .pkg_name(p)
                            .is_some_and(|n| pro.is_match(n, ERE_ICASE))
                    });
                }
            }
            if !unsatisfied_choice {
                self.fully_explored[tid] = true;
            }
            // Do not follow newly installed providers if we already
            // have installed providers (>= 2 source groups).
            if providers_by_source.len() >= 2 {
                let any_installed = providers_by_source.iter().any(|(_, vs)| {
                    vs.iter().any(|&v| {
                        let p = self.cache.ver_parent_pkg(v);
                        self.cache.pkg_cur_ver(p) != 0
                    })
                });
                if any_installed {
                    for (_, vs) in providers_by_source.iter_mut() {
                        vs.retain(|&v| {
                            let p = self.cache.ver_parent_pkg(v);
                            self.cache.pkg_cur_ver(p) != 0
                        });
                    }
                }
            }
            for (_, vs) in &providers_by_source {
                for &pv in vs {
                    let pp = self.cache.ver_parent_pkg(pv);
                    if !self.mark_package(pp, pv, follow_recommends, follow_suggests, depth + 1) {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// `REG_EXTENDED|REG_ICASE|REG_NOSUB` equivalent for the internal
/// matchers (PackageNameMatchesRegEx/BaseRegexMatcher/MatchAgainstConfig).
const ERE_ICASE: EreOpts = EreOpts {
    icase: true,
    newline_anchors: false,
};

/// `uname -r` equivalent — `utsname.release` via
/// `/proc/sys/kernel/osrelease`.
fn uname_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim_end().to_string())
        .unwrap_or_default()
}

/// Escape `.` and `+` for regex (GetProtectedKernelsRegex).
fn escape_special(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c == '.' || c == '+' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `APT::Configuration::getMachineID`.
fn get_machine_id(cfg: &Config) -> String {
    let id = cfg.find("APT::Machine-ID", "");
    if !id.is_empty() {
        return id;
    }
    let file = {
        let f = cfg.find_file("Dir::Etc::machine-id", "");
        if f.is_empty() {
            let etc = cfg.find_dir("Dir::Etc", "/etc/apt");
            format!("{etc}/../machine-id")
        } else {
            f
        }
    };
    std::fs::File::open(&file)
        .ok()
        .and_then(|f| {
            use std::io::BufRead;
            let mut line = String::new();
            std::io::BufReader::new(f).read_line(&mut line).ok()?;
            Some(line.trim_end_matches(['\n', '\r']).to_string())
        })
        .unwrap_or_default()
}

/// `APT::Configuration::isChroot` — runs `ischroot -t` once.
fn is_chroot(cfg: &Config) -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        let binary = cfg.find_file("Dir::Bin::ischroot", "/usr/bin/ischroot");
        std::process::Command::new(&binary)
            .arg("-t")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

/// `IsIgnoredPhasedUpdate` (depcache.cc) — the seed_seq/minstd_rand
/// draw path shared by `PhasingApplied`.
fn is_ignored_phased_update(
    machine_id: &str,
    is_chroot: bool,
    cfg: &Config,
    cache: &Cache,
    ver: u32,
) -> bool {
    if cfg.find_b("APT::Get::Phase-Policy", false) {
        return false;
    }
    if cfg.find_b(
        "APT::Get::Always-Include-Phased-Updates",
        cfg.find_b("Update-Manager::Always-Include-Phased-Updates", false),
    ) {
        return false;
    }
    if cfg.find_b(
        "APT::Get::Never-Include-Phased-Updates",
        cfg.find_b("Update-Manager::Never-Include-Phased-Updates", false),
    ) {
        return true;
    }
    if machine_id.is_empty() || std::env::var_os("SOURCE_DATE_EPOCH").is_some() || is_chroot {
        return false;
    }
    let sv = cache.ver_source_version(ver);
    let (src_name, src_ver) = if sv != 0 {
        (
            cache.grp_name(cache.sv_group(sv)).unwrap_or(""),
            cache.sv_ver_str(sv).unwrap_or(""),
        )
    } else {
        ("", "")
    };
    let seed_str = format!("{src_name}-{src_ver}-{machine_id}");
    phased_draw(&seed_str) > cache.ver_phased(ver) as u32
}

/// `std::seed_seq` + `std::minstd_rand` +
/// `std::uniform_int_distribution<unsigned int>(0, 100)` — bit-exact
/// libstdc++ port for `IsIgnoredPhasedUpdate`/`ExcludePhased`.
/// Returns the drawn value in [0, 100].
fn phased_draw(seed_str: &str) -> u32 {
    let seed = seed_seq_generate(seed_str.as_bytes(), 1);
    // minstd_rand (minstd_rand0): state in [1, 2147483646],
    // x = (16807 * x) mod 2147483647; operator() advances then
    // returns the new state.
    let mut state = seed[0] as u64;
    if state == 0 || state >= 2147483647 {
        state = 1;
    }
    // uniform_int_distribution<unsigned int>(0,100):
    // urngrange = 2147483646 - 1 = 2147483645 > urange = 100 →
    // fallback downscaling path (urngrange != UINT32_MAX).
    let uerange: u64 = 101;
    let scaling: u64 = 2147483645 / uerange;
    let past: u64 = uerange * scaling;
    let mut ret;
    loop {
        state = (16807u64 * state) % 2147483647;
        ret = state - 1; // urngmin = 1
        if ret < past {
            break;
        }
    }
    (ret / scaling) as u32
}

/// `std::seed_seq::generate` — the standard [rand.util.seedseq]
/// algorithm, ported from libstdc++ `bits/random.tcc`.
fn seed_seq_generate(v: &[u8], n: usize) -> Vec<u32> {
    if n == 0 {
        return Vec::new();
    }
    let s = v.len();
    let t = if n >= 623 {
        11
    } else if n >= 68 {
        7
    } else if n >= 39 {
        5
    } else if n >= 7 {
        3
    } else {
        (n - 1) / 2
    };
    let p = (n - t) / 2;
    let q = p + t;
    let m = (s + 1).max(n);
    let mut r = vec![0x8b8b8b8bu32; n];
    // seed_seq stores input values as uint32 (char → value; ASCII
    // package names keep bytes == char values).
    let tv: Vec<u32> = v.iter().map(|&b| b as u32).collect();
    // k == 0 block.
    {
        let r1 = 1371501266u32;
        let r2 = r1.wrapping_add(s as u32);
        r[p] = r[p].wrapping_add(r1);
        r[q] = r[q].wrapping_add(r2);
        r[0] = r2;
    }
    for k in 1..=s {
        let kn = k % n;
        let kpn = (k + p) % n;
        let kqn = (k + q) % n;
        let arg = r[kn] ^ r[kpn] ^ r[(k - 1) % n];
        let r1 = 1664525u32.wrapping_mul(arg ^ (arg >> 27));
        let r2 = r1.wrapping_add(kn as u32).wrapping_add(tv[k - 1]);
        r[kpn] = r[kpn].wrapping_add(r1);
        r[kqn] = r[kqn].wrapping_add(r2);
        r[kn] = r2;
    }
    for k in (s + 1)..m {
        let kn = k % n;
        let kpn = (k + p) % n;
        let kqn = (k + q) % n;
        let arg = r[kn] ^ r[kpn] ^ r[(k - 1) % n];
        let r1 = 1664525u32.wrapping_mul(arg ^ (arg >> 27));
        let r2 = r1.wrapping_add(kn as u32);
        r[kpn] = r[kpn].wrapping_add(r1);
        r[kqn] = r[kqn].wrapping_add(r2);
        r[kn] = r2;
    }
    for k in m..(m + n) {
        let kn = k % n;
        let kpn = (k + p) % n;
        let kqn = (k + q) % n;
        let arg = r[kn].wrapping_add(r[kpn]).wrapping_add(r[(k - 1) % n]);
        let r3 = 1566083941u32.wrapping_mul(arg ^ (arg >> 27));
        let r4 = r3.wrapping_sub(kn as u32);
        r[kpn] ^= r3;
        r[kqn] ^= r4;
        r[kn] = r4;
    }
    r
}
