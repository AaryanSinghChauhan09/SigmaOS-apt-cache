//! pkgcache.bin decoder for the apt 3.2.2 on-disk format.
//!
//! Faithful port of `apt-pkg/pkgcache.{h,cc}` + `cacheiterators.h`:
//! pointers are element indices into per-type pools (byte offset =
//! index * sizeof(struct)), strings are u16-length-prefixed items whose
//! stored offset points at the first character (length at offset-2).
//!
//! Integrity is verified exactly like `pkgCache::ReMap`: signature,
//! version, struct sizes, architecture match and the XXH3-64
//! `CacheFileSize` checksum over `PACKAGE_VERSION` + header + payload.

use crate::config::Config;

// ---------------------------------------------------------------------------
// Struct sizes (3.2.2) — element stride for map_pointer<T> resolution.
// ---------------------------------------------------------------------------
pub const SIGNATURE: u32 = 0x98FE76DC;
pub const MAJOR: u8 = 16;
pub const MINOR: u8 = 0;
pub const GRP_SZ: usize = 32;
pub const PKG_SZ: usize = 44;
pub const RLS_SZ: usize = 64;
pub const PKGFILE_SZ: usize = 56;
pub const VER_SZ: usize = 88; // sizeof(Version); VersionSz = 96 incl. Extra
pub const SRCVER_SZ: usize = 24;
pub const DESC_SZ: usize = 24;
pub const DEP_SZ: usize = 20;
pub const DEPDATA_SZ: usize = 16;
pub const PRV_SZ: usize = 24;
pub const VERFILE_SZ: usize = 16;
pub const DESCFILE_SZ: usize = 16;
pub const EXTRA_SZ: usize = 8;

pub const HEADER_SZ: usize = 736;
const POOL_COUNT: usize = 26;

// Field offsets inside each struct (bytes from struct start). The full
// table is kept for port completeness even where no reader exists yet.
#[allow(dead_code)]
pub mod off {
    pub const GRP_NAME: usize = 0;
    pub const GRP_FIRST_PKG: usize = 4;
    pub const GRP_LAST_PKG: usize = 8;
    pub const GRP_NEXT: usize = 12;
    pub const GRP_ID: usize = 16;
    pub const GRP_VERS_IN_SRC: usize = 20;
    pub const GRP_SRCVER_LIST: usize = 24;

    pub const PKG_ARCH: usize = 0;
    pub const PKG_VER_LIST: usize = 4;
    pub const PKG_CUR_VER: usize = 8;
    pub const PKG_GROUP: usize = 12;
    pub const PKG_NEXT: usize = 16;
    pub const PKG_REV_DEPENDS: usize = 20;
    pub const PKG_PROVIDES: usize = 24;
    pub const PKG_SEL: usize = 28;
    pub const PKG_INST: usize = 29;
    pub const PKG_CUR: usize = 30;
    pub const PKG_ID: usize = 32;
    pub const PKG_FLAGS: usize = 36;

    pub const RLS_FILE: usize = 0;
    pub const RLS_ARCHIVE: usize = 4;
    pub const RLS_CODENAME: usize = 8;
    pub const RLS_VERSION: usize = 12;
    pub const RLS_ORIGIN: usize = 16;
    pub const RLS_LABEL: usize = 20;
    pub const RLS_SITE: usize = 24;
    pub const RLS_SIZE: usize = 32;
    pub const RLS_MTIME: usize = 40;
    pub const RLS_FLAGS: usize = 48;
    pub const RLS_NEXT: usize = 52;
    pub const RLS_ID: usize = 56;

    pub const PF_FILE: usize = 0;
    pub const PF_RELEASE: usize = 4;
    pub const PF_COMPONENT: usize = 8;
    pub const PF_ARCH: usize = 12;
    pub const PF_INDEX_TYPE: usize = 16;
    pub const PF_SIZE: usize = 24;
    pub const PF_MTIME: usize = 32;
    pub const PF_FLAGS: usize = 40;
    pub const PF_NEXT: usize = 44;
    pub const PF_ID: usize = 48;

    pub const VF_FILE: usize = 0;
    pub const VF_NEXT: usize = 4;
    pub const VF_OFFSET: usize = 8;

    pub const SV_ID: usize = 0;
    pub const SV_GROUP: usize = 4;
    pub const SV_VER_STR: usize = 8;
    pub const SV_VER_LIST: usize = 12;
    pub const SV_NEXT: usize = 16;

    pub const VER_VER_STR: usize = 0;
    pub const VER_SECTION: usize = 4;
    pub const VER_SOURCE_VERSION: usize = 8;
    pub const VER_NEXT_IN_SRCVER: usize = 12;
    pub const VER_MULTIARCH: usize = 16;
    pub const VER_FILE_LIST: usize = 20;
    pub const VER_NEXT: usize = 24;
    pub const VER_DESC_LIST: usize = 28;
    pub const VER_DEPENDS: usize = 32;
    pub const VER_PARENT_PKG: usize = 36;
    pub const VER_PROVIDES: usize = 40;
    pub const VER_SIZE: usize = 48;
    pub const VER_INST_SIZE: usize = 56;
    pub const VER_HASH: usize = 64;
    pub const VER_ID: usize = 68;
    pub const VER_PRIORITY: usize = 72;
    pub const VER_NEXT_IN_SOURCE: usize = 76;
    pub const VER_D: usize = 80;

    pub const EXTRA_PHASED: usize = 0;
    pub const EXTRA_ARCH_VARIANT: usize = 4;

    pub const DESC_LANG: usize = 0;
    pub const DESC_MD5: usize = 4;
    pub const DESC_FILE_LIST: usize = 8;
    pub const DESC_NEXT: usize = 12;
    pub const DESC_PARENT_PKG: usize = 16;
    pub const DESC_ID: usize = 20;

    pub const DD_VERSION: usize = 0;
    pub const DD_PACKAGE: usize = 4;
    pub const DD_TYPE: usize = 8;
    pub const DD_COMPARE_OP: usize = 9;
    pub const DD_NEXT_DATA: usize = 12;

    pub const DEP_DATA: usize = 0;
    pub const DEP_PARENT_VER: usize = 4;
    pub const DEP_NEXT_REV: usize = 8;
    pub const DEP_NEXT: usize = 12;
    pub const DEP_ID: usize = 16;

    pub const PRV_PARENT_PKG: usize = 0;
    pub const PRV_VERSION: usize = 4;
    pub const PRV_PROVIDE_VERSION: usize = 8;
    pub const PRV_FLAGS: usize = 12;
    pub const PRV_NEXT_PROVIDES: usize = 16;
    pub const PRV_NEXT_PKG_PROV: usize = 20;
}

// Dep::DepType / DepCompareOp constants (pkgCache::Dep).
pub mod dep {
    pub const DEPENDS: u8 = 1;
    pub const PRE_DEPENDS: u8 = 2;
    pub const SUGGESTS: u8 = 3;
    pub const RECOMMENDS: u8 = 4;
    pub const CONFLICTS: u8 = 5;
    pub const REPLACES: u8 = 6;
    pub const OBSOLETES: u8 = 7;
    pub const BREAKS: u8 = 8; // DpkgBreaks
    pub const ENHANCES: u8 = 9;

    pub const OR: u8 = 0x10;
    pub const MULTIARCH_IMPLICIT: u8 = 0x20;
    pub const ARCH_SPECIFIC: u8 = 0x40;

    pub const NO_OP: u8 = 0;
    pub const LESS_EQ: u8 = 0x1;
    pub const GREATER_EQ: u8 = 0x2;
    pub const LESS: u8 = 0x3;
    pub const GREATER: u8 = 0x4;
    pub const EQUAL: u8 = 0x5;
    pub const NOT_EQUAL: u8 = 0x6;
}

// pkgCache::Flag bits used by apt-cache.
pub mod flag {
    // PkgFFlags (PackageFile.Flags)
    pub const NOT_SOURCE: u8 = 1 << 0;
    pub const LOCAL_SOURCE: u8 = 1 << 1;
    pub const NO_PACKAGES: u8 = 1 << 2;
    // ReleaseFileFlags (ReleaseFile.Flags)
    pub const NOT_AUTOMATIC: u8 = 1 << 0;
    pub const BUT_AUTOMATIC_UPGRADES: u8 = 1 << 1;
    // ProvidesFlags (Provides.Flags)
    pub const MULTIARCH_IMPLICIT: u8 = 1 << 5;
    pub const ARCH_SPECIFIC: u8 = 1 << 6;
    // PkgFlags (Package.Flags)
    pub const PKG_AUTO: u8 = 1 << 0;
    pub const PKG_ESSENTIAL: u8 = 1 << 3;
    pub const PKG_IMPORTANT: u8 = 1 << 4;
}

// Version::VerMultiArch bits.
pub mod ver_ma {
    pub const ALL: u8 = 1 << 0;
    pub const FOREIGN: u8 = 1 << 1;
    pub const SAME: u8 = 1 << 2;
    pub const ALLOWED: u8 = 1 << 3;
}

// Pkg selected/install/current states.
pub const SEL_UNKNOWN: u8 = 0;
pub const SEL_INSTALL: u8 = 1;
pub const SEL_HOLD: u8 = 2;
pub const SEL_DEINSTALL: u8 = 3;
pub const SEL_PURGE: u8 = 4;

pub const INST_OK: u8 = 0;
pub const INST_REINSTREQ: u8 = 1;
pub const INST_HOLDINST: u8 = 2;
pub const INST_HOLDREINSTREQ: u8 = 3;

pub const CUR_NOTINSTALLED: u8 = 0;
pub const CUR_UNPACKED: u8 = 1;
pub const CUR_HALFCONFIGURED: u8 = 2;
pub const CUR_HALFINSTALLED: u8 = 4;
pub const CUR_CONFIGFILES: u8 = 5;
pub const CUR_INSTALLED: u8 = 6;
pub const CUR_TRIGGERSAWAITED: u8 = 7;
pub const CUR_TRIGGERSPENDING: u8 = 8;

/// One alternative inside an or-grouped dependency (`DepAlt`).
#[derive(Debug, Clone)]
pub struct DepAlt {
    /// Target package index (`DepData.Package`).
    pub target_pkg: u32,
    /// Raw CompareOp byte (relation in low nibble, Or/flags high).
    pub compare_op: u8,
    /// Version constraint, if any (`DepData.Version`).
    pub target_version: Option<String>,
}

// Dependency type names (pkgCache::DepType_NoL10n).
pub const DEP_TYPE_NAMES: [&str; 10] = [
    "",
    "Depends",
    "Pre-Depends",
    "Suggests",
    "Recommends",
    "Conflicts",
    "Replaces",
    "Obsoletes",
    "Breaks",
    "Enhances",
];

// Compare operators (pkgCache::CompTypeDeb, low nibble of CompareOp).
const COMP_OPS_DEB: [&str; 8] = ["", "<=", ">=", "<<", ">>", "=", "!=", ""];

// Pkg flags.
pub const PKG_FLAG_AUTO: u8 = 1 << 0;
pub const PKG_FLAG_ESSENTIAL: u8 = 1 << 3;
pub const PKG_FLAG_IMPORTANT: u8 = 1 << 4;

// Ver priorities.
pub const PRIO_REQUIRED: u8 = 1;
pub const PRIO_IMPORTANT: u8 = 2;
pub const PRIO_STANDARD: u8 = 3;
pub const PRIO_OPTIONAL: u8 = 4;
pub const PRIO_EXTRA: u8 = 5;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------
#[derive(Debug)]
pub enum CacheError {
    Io(String),
    Invalid(String),
}

// ---------------------------------------------------------------------------
// The decoded cache view.
// ---------------------------------------------------------------------------
pub struct Cache {
    pub data: Vec<u8>,
    pub hash_table_size: u32,
    pub file_list: u32,
    pub rls_file_list: u32,
    pub ver_sys_name: u32,
    pub architecture: u32,
    pub architectures: u32,
    pub group_count: u32,
    pub package_count: u32,
    pub version_count: u32,
    pub source_version_count: u32,
    pub description_count: u32,
    pub depends_count: u32,
    pub depends_data_count: u32,
    pub release_file_count: u16,
    pub package_file_count: u16,
    pub ver_file_count: u32,
    pub desc_file_count: u32,
    pub provides_count: u32,
    pub max_ver_file_size: u64,
    pub max_desc_file_size: u64,
    /// DynamicMMap pools: (ItemSize, Start, Count) per pool.
    pub pools: Vec<(u64, u64, u64)>,
    /// Strings for diagnostics.
    pub ver_sys_label: String,
    pub arch_string: String,
    pub archs_string: String,
}

// byte offsets of the two hash tables (u32 element indices each).
// Some low-level field readers are kept for port completeness ahead of
// the iterator/query layers that will consume them.
#[allow(dead_code)]
impl Cache {
    fn grp_hash_base(&self) -> usize {
        HEADER_SZ
    }
    fn pkg_hash_base(&self) -> usize {
        HEADER_SZ + self.hash_table_size as usize * 4
    }

    #[inline]
    fn b(&self, off: usize) -> u8 {
        self.data[off]
    }
    #[inline]
    fn u16(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.data[off], self.data[off + 1]])
    }
    #[inline]
    fn u32(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.data[off],
            self.data[off + 1],
            self.data[off + 2],
            self.data[off + 3],
        ])
    }
    #[inline]
    fn u64(&self, off: usize) -> u64 {
        u64::from_le_bytes(self.data[off..off + 8].try_into().unwrap())
    }
    #[inline]
    fn i64(&self, off: usize) -> i64 {
        i64::from_le_bytes(self.data[off..off + 8].try_into().unwrap())
    }

    /// pkgCache::Header::GrpHashTableP / PkgHashTableP element access.
    #[inline]
    fn grp_hash(&self, bucket: u32) -> u32 {
        self.u32(self.grp_hash_base() + bucket as usize * 4)
    }
    #[inline]
    fn pkg_hash(&self, bucket: u32) -> u32 {
        self.u32(self.pkg_hash_base() + bucket as usize * 4)
    }

    // --- string items -------------------------------------------------
    /// `Owner->StrP + item` — item==0 → None.
    #[inline]
    pub fn str_at(&self, item: u32) -> Option<&str> {
        if item == 0 {
            return None;
        }
        let off = item as usize;
        let len = self.u16(off - 2) as usize;
        let bytes = &self.data[off..off + len];
        Some(std::str::from_utf8(bytes).unwrap_or(""))
    }
    /// Unchecked variant used where upstream assumes non-null.
    #[inline]
    fn str_req(&self, item: u32) -> &str {
        self.str_at(item).unwrap_or("")
    }

    // --- struct field accessors (element index → byte offset) ---------
    #[inline]
    fn g(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * GRP_SZ + f)
    }
    #[inline]
    fn p(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * PKG_SZ + f)
    }
    #[inline]
    fn r(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * RLS_SZ + f)
    }
    #[inline]
    fn pf(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * PKGFILE_SZ + f)
    }
    #[inline]
    fn v(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * VER_SZ + f)
    }
    #[inline]
    fn sv(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * SRCVER_SZ + f)
    }
    #[inline]
    fn d(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * DESC_SZ + f)
    }
    #[inline]
    fn dd(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * DEP_SZ + f)
    }
    #[inline]
    fn ddd(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * DEPDATA_SZ + f)
    }
    #[inline]
    fn pr(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * PRV_SZ + f)
    }
    #[inline]
    fn vf(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * VERFILE_SZ + f)
    }
    #[inline]
    fn df(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * DESCFILE_SZ + f)
    }
    #[inline]
    fn ver_u8(&self, idx: u32, f: usize) -> u8 {
        self.b(idx as usize * VER_SZ + f)
    }
    #[inline]
    fn ver_u64(&self, idx: u32, f: usize) -> u64 {
        self.u64(idx as usize * VER_SZ + f)
    }
    #[inline]
    fn ver_i64(&self, idx: u32, f: usize) -> i64 {
        self.i64(idx as usize * VER_SZ + f)
    }
    #[inline]
    fn ver_hash(&self, idx: u32) -> u32 {
        self.u32(idx as usize * VER_SZ + off::VER_HASH)
    }
    #[inline]
    pub fn ver_id(&self, idx: u32) -> u32 {
        self.u32(idx as usize * VER_SZ + off::VER_ID)
    }
    #[inline]
    /// Parsed `Priority` field of a version (pkgCache::VerPriority:
    /// 1=required … 5=extra, 0=absent). This is the stanza priority,
    /// not the apt pin number.
    pub fn ver_priority(&self, idx: u32) -> u8 {
        self.b(idx as usize * VER_SZ + off::VER_PRIORITY)
    }
    #[inline]
    pub fn ver_multiarch(&self, idx: u32) -> u8 {
        self.b(idx as usize * VER_SZ + off::VER_MULTIARCH)
    }
    #[inline]
    fn ver_d(&self, idx: u32) -> u32 {
        self.u32(idx as usize * VER_SZ + off::VER_D)
    }

    /// Version::Extra record (separate pool, element stride EXTRA_SZ).
    #[inline]
    fn extra(&self, idx: u32) -> (u8, u32) {
        let base = idx as usize * EXTRA_SZ;
        (
            self.b(base + off::EXTRA_PHASED),
            self.u32(base + off::EXTRA_ARCH_VARIANT),
        )
    }

    #[inline]
    pub fn pkg_flags(&self, idx: u32) -> u8 {
        self.b(idx as usize * PKG_SZ + off::PKG_FLAGS)
    }
    #[inline]
    pub fn pkg_id(&self, idx: u32) -> u32 {
        self.u32(idx as usize * PKG_SZ + off::PKG_ID)
    }
    #[inline]
    pub fn pkg_sel(&self, idx: u32) -> u8 {
        self.b(idx as usize * PKG_SZ + off::PKG_SEL)
    }
    #[inline]
    pub fn pkg_inst(&self, idx: u32) -> u8 {
        self.b(idx as usize * PKG_SZ + off::PKG_INST)
    }
    #[inline]
    pub fn pkg_cur(&self, idx: u32) -> u8 {
        self.b(idx as usize * PKG_SZ + off::PKG_CUR)
    }
    #[inline]
    fn pkg_u32(&self, idx: u32, f: usize) -> u32 {
        self.u32(idx as usize * PKG_SZ + f)
    }
    #[inline]
    fn rls_u8(&self, idx: u32, f: usize) -> u8 {
        self.b(idx as usize * RLS_SZ + f)
    }
    #[inline]
    fn rls_u16(&self, idx: u32, f: usize) -> u16 {
        self.u16(idx as usize * RLS_SZ + f)
    }
    #[inline]
    fn rls_u64(&self, idx: u32, f: usize) -> u64 {
        self.u64(idx as usize * RLS_SZ + f)
    }
    #[inline]
    fn rls_i64(&self, idx: u32, f: usize) -> i64 {
        self.i64(idx as usize * RLS_SZ + f)
    }
    #[inline]
    fn pf_u8(&self, idx: u32, f: usize) -> u8 {
        self.b(idx as usize * PKGFILE_SZ + f)
    }
    #[inline]
    fn pf_u16(&self, idx: u32, f: usize) -> u16 {
        self.u16(idx as usize * PKGFILE_SZ + f)
    }
    #[inline]
    fn pf_u64(&self, idx: u32, f: usize) -> u64 {
        self.u64(idx as usize * PKGFILE_SZ + f)
    }
    #[inline]
    fn pf_i64(&self, idx: u32, f: usize) -> i64 {
        self.i64(idx as usize * PKGFILE_SZ + f)
    }

    // --- strings -------------------------------------------------------
    pub fn grp_name(&self, idx: u32) -> Option<&str> {
        self.str_at(self.g(idx, off::GRP_NAME))
    }
    /// `Group::ID` — the unique group index used for DFList/PatternMatch
    /// slotting in `apt-cache search`.
    pub fn grp_id(&self, idx: u32) -> u32 {
        self.g(idx, off::GRP_ID)
    }
    pub fn pkg_arch(&self, idx: u32) -> Option<&str> {
        self.str_at(self.p(idx, off::PKG_ARCH))
    }
    pub fn ver_str(&self, idx: u32) -> Option<&str> {
        self.str_at(self.u32(idx as usize * VER_SZ + off::VER_VER_STR))
    }
    pub fn ver_section(&self, idx: u32) -> Option<&str> {
        self.str_at(self.u32(idx as usize * VER_SZ + off::VER_SECTION))
    }
    pub fn pkg_name(&self, pkg_idx: u32) -> Option<&str> {
        let grp = self.pkg_u32(pkg_idx, off::PKG_GROUP);
        self.grp_name(grp)
    }

    // --- group iteration ----------------------------------------------
    /// pkgCache::sHash — djb2 over tolower_ascii(name) mod HashTableSize.
    pub fn s_hash(&self, name: &str) -> u32 {
        let mut h: u32 = 5381;
        for &c in name.as_bytes() {
            let lc = if c.is_ascii_uppercase() { c + 32 } else { c };
            h = h.wrapping_mul(33).wrapping_add(lc as u32);
        }
        h % self.hash_table_size
    }

    /// pkgCache::FindGrp — hash bucket walk with sorted-chain early exit.
    pub fn find_grp(&self, name: &str) -> u32 {
        if name.is_empty() {
            return 0;
        }
        let bucket = self.s_hash(name);
        let mut grp = self.grp_hash(bucket);
        while grp != 0 {
            let gname = self.grp_name(grp).unwrap_or("");
            // StringViewCompareFast: length first, then bytes.
            match name.len().cmp(&gname.len()).then_with(|| name.cmp(gname)) {
                std::cmp::Ordering::Equal => return grp,
                std::cmp::Ordering::Less => break,
                std::cmp::Ordering::Greater => {}
            }
            grp = self.g(grp, off::GRP_NEXT);
        }
        0
    }

    /// pkgCache::GrpIterator::FindPkg(arch).
    pub fn grp_find_pkg(&self, grp_idx: u32, arch: &str) -> u32 {
        if grp_idx == 0 {
            return 0;
        }
        let first = self.g(grp_idx, off::GRP_FIRST_PKG);
        if first == 0 {
            return 0;
        }
        if arch == "any" {
            return first;
        }
        let arch_owned;
        let arch = if arch == "native" || arch == "all" {
            arch_owned = self.native_arch().to_string();
            arch_owned.as_str()
        } else {
            arch
        };
        let last = self.g(grp_idx, off::GRP_LAST_PKG);
        let mut pkg = first;
        loop {
            if self.pkg_arch(pkg) == Some(arch) {
                return pkg;
            }
            if pkg == last {
                break;
            }
            let next = self.pkg_u32(pkg, off::PKG_NEXT);
            if next == 0 {
                break;
            }
            pkg = next;
        }
        0
    }

    /// pkgCache::GrpIterator::NextPkg.
    pub fn grp_next_pkg(&self, grp_idx: u32, last_pkg: u32) -> u32 {
        if grp_idx == 0 || last_pkg == 0 {
            return 0;
        }
        if self.g(grp_idx, off::GRP_LAST_PKG) == last_pkg {
            return 0;
        }
        self.pkg_u32(last_pkg, off::PKG_NEXT)
    }

    /// pkgCache::GrpIterator::FindPreferredPkg.
    pub fn grp_find_preferred_pkg(
        &self,
        grp_idx: u32,
        prefer_non_virtual: bool,
        archs: &[String],
        barbarian: &[String],
    ) -> u32 {
        let native = self.native_arch().to_string();
        let mut pkg = self.grp_find_pkg(grp_idx, "native");
        let _ = native;
        if pkg != 0 && (!prefer_non_virtual || self.pkg_u32(pkg, off::PKG_VER_LIST) != 0) {
            return pkg;
        }
        for a in archs {
            pkg = self.grp_find_pkg(grp_idx, a);
            if pkg != 0 && (!prefer_non_virtual || self.pkg_u32(pkg, off::PKG_VER_LIST) != 0) {
                return pkg;
            }
        }
        for a in barbarian {
            pkg = self.grp_find_pkg(grp_idx, a);
            if pkg != 0 && (!prefer_non_virtual || self.pkg_u32(pkg, off::PKG_VER_LIST) != 0) {
                return pkg;
            }
        }
        pkg = self.grp_find_pkg(grp_idx, "none");
        if pkg != 0 && (!prefer_non_virtual || self.pkg_u32(pkg, off::PKG_VER_LIST) != 0) {
            return pkg;
        }
        // the "rest"
        let mut p = self.g(grp_idx, off::GRP_FIRST_PKG);
        while p != 0 {
            if !prefer_non_virtual || self.pkg_u32(p, off::PKG_VER_LIST) != 0 {
                return p;
            }
            p = self.grp_next_pkg(grp_idx, p);
        }
        if prefer_non_virtual {
            return self.grp_find_preferred_pkg(grp_idx, false, archs, barbarian);
        }
        0
    }

    /// Native architecture (APT::Architecture / cache Architecture string).
    pub fn native_arch(&self) -> &str {
        // pkgCache::NativeArch returns _config APT::Architecture normally;
        // the cache's Architecture field is the fallback used for checks.
        self.str_at(self.architecture).unwrap_or("")
    }

    // --- group/pkg iteration -------------------------------------------
    /// Iterate all groups in GrpIterator order. Returns indices.
    pub fn all_groups(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.group_count as usize);
        let mut bucket: i64 = -1;
        let mut cur: u32 = 0;
        loop {
            if cur != 0 {
                out.push(cur);
                cur = self.g(cur, off::GRP_NEXT);
            } else {
                bucket += 1;
                if bucket as u32 >= self.hash_table_size {
                    break;
                }
                cur = self.grp_hash(bucket as u32);
            }
        }
        out
    }

    /// Iterate all packages in PkgIterator order (hash-table order).
    pub fn all_pkgs(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.package_count as usize);
        let mut bucket: i64 = -1;
        let mut cur: u32 = 0;
        loop {
            if cur != 0 {
                out.push(cur);
                cur = self.pkg_u32(cur, off::PKG_NEXT);
            } else {
                bucket += 1;
                if bucket as u32 >= self.hash_table_size {
                    break;
                }
                cur = self.pkg_hash(bucket as u32);
            }
        }
        out
    }

    /// Versions of a package, highest→lowest (VersionList order).
    pub fn pkg_versions(&self, pkg_idx: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut v = self.pkg_u32(pkg_idx, off::PKG_VER_LIST);
        while v != 0 {
            out.push(v);
            v = self.u32(v as usize * VER_SZ + off::VER_NEXT);
        }
        out
    }

    /// VerFile chain of a version → (pkgfile_idx, file_offset).
    pub fn ver_files(&self, ver_idx: u32) -> Vec<(u32, u64)> {
        let mut out = Vec::new();
        let mut vf = self.u32(ver_idx as usize * VER_SZ + off::VER_FILE_LIST);
        while vf != 0 {
            out.push((
                self.u32(vf as usize * VERFILE_SZ + off::VF_FILE),
                self.u64(vf as usize * VERFILE_SZ + off::VF_OFFSET),
            ));
            vf = self.u32(vf as usize * VERFILE_SZ + off::VF_NEXT);
        }
        out
    }

    /// DescFile chain of a description → (pkgfile_idx, offset).
    pub fn desc_files(&self, desc_idx: u32) -> Vec<(u32, u64)> {
        let mut out = Vec::new();
        let mut df = self.u32(desc_idx as usize * DESC_SZ + off::DESC_FILE_LIST);
        while df != 0 {
            out.push((
                self.u32(df as usize * DESCFILE_SZ + off::VF_FILE),
                self.u64(df as usize * DESCFILE_SZ + off::VF_OFFSET),
            ));
            df = self.u32(df as usize * DESCFILE_SZ + off::VF_NEXT);
        }
        out
    }

    /// DescriptionList of a version.
    pub fn ver_descs(&self, ver_idx: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut d = self.u32(ver_idx as usize * VER_SZ + off::VER_DESC_LIST);
        while d != 0 {
            out.push(d);
            d = self.u32(d as usize * DESC_SZ + off::DESC_NEXT);
        }
        out
    }

    /// DepIterator over a version's DependsList (forward, DepVer type).
    /// Yields (dep_idx, depdata_idx) pairs in NextDepends order.
    pub fn ver_deps(&self, ver_idx: u32) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        let mut dep = self.u32(ver_idx as usize * VER_SZ + off::VER_DEPENDS);
        while dep != 0 {
            let dd = self.u32(dep as usize * DEP_SZ + off::DEP_DATA);
            out.push((dep, dd));
            dep = self.u32(dep as usize * DEP_SZ + off::DEP_NEXT);
        }
        out
    }

    /// Reverse-depends of a package (RevDepends chain, DepRev type).
    pub fn pkg_rev_deps(&self, pkg_idx: u32) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        let mut dep = self.pkg_u32(pkg_idx, off::PKG_REV_DEPENDS);
        while dep != 0 {
            let dd = self.u32(dep as usize * DEP_SZ + off::DEP_DATA);
            out.push((dep, dd));
            dep = self.u32(dep as usize * DEP_SZ + off::DEP_NEXT_REV);
        }
        out
    }

    /// Render one DependencyData as an `apt-cache depends` clause:
    /// "name (rel version)". CompareOp's low nibble is the relation;
    /// high bits (Or, MultiArchImplicit, ArchSpecific) are flags.
    fn dep_clause(&self, dd: u32) -> Option<String> {
        let name = self
            .pkg_name(self.dd_package(dd))
            .unwrap_or("?")
            .to_string();
        let ver = self.dd_version(dd).unwrap_or("");
        let op = (self.dd_compare_op(dd) & 0x0F) as usize;
        let rel = COMP_OPS_DEB.get(op).copied().unwrap_or("");
        Some(if ver.is_empty() || rel.is_empty() {
            name
        } else {
            format!("{name} ({rel} {ver})")
        })
    }

    /// Group `(dep, depdata)` pairs into or-groups like
    /// `DepIterator::GlobOr`: a DependencyData whose CompareOp carries
    /// the `Or` bit (0x10) is an alternative of the previous clause.
    /// Yields `(dep_type, rep_dep, clause)` — `rep_dep` is the group's
    /// first Dependency record — with alternatives joined by " | ".
    fn dep_groups(&self, pairs: &[(u32, u32)]) -> Vec<(u8, u32, String)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < pairs.len() {
            let (dep0, dd0) = pairs[i];
            let mut alts = Vec::new();
            if let Some(c) = self.dep_clause(dd0) {
                alts.push(c);
            }
            // The Or bit on a member means "or'd with the NEXT" member
            // (DepIterator::GlobOr), so the group grows while the last
            // included member carries it.
            let mut j = i + 1;
            while j < pairs.len() && (self.dd_compare_op(pairs[j - 1].1) & 0x10) != 0 {
                if let Some(c) = self.dep_clause(pairs[j].1) {
                    alts.push(c);
                }
                j += 1;
            }
            if !alts.is_empty() {
                out.push((self.dd_type(dd0), dep0, alts.join(" | ")));
            }
            i = j;
        }
        out
    }

    /// Dependency clauses of a version in DependsList order —
    /// `(dep_type, rendered_clause)` pairs covering all dep types
    /// (Depends, Pre-Depends, Recommends, ...), not just Depends.
    pub fn ver_dep_clauses(&self, ver: u32) -> Vec<(u8, String)> {
        self.dep_groups(&self.ver_deps(ver))
            .into_iter()
            .map(|(t, _dep, c)| (t, c))
            .collect()
    }

    /// Reverse dependencies of a package as
    /// `(dep_type, parent_pkg_name, parent_version, clause)` where the
    /// clause is the parent's requirement on this package.
    pub fn pkg_rdeps(&self, pkg: u32) -> Vec<(u8, String, String, String)> {
        let mut out = Vec::new();
        for (t, dep, clause) in self.dep_groups(&self.pkg_rev_deps(pkg)) {
            let parent_ver = self.dep_parent_ver(dep);
            let parent_pkg = if parent_ver != 0 {
                self.ver_parent_pkg(parent_ver)
            } else {
                0
            };
            let pname = self.pkg_name(parent_pkg).unwrap_or("?").to_string();
            let pver = if parent_ver != 0 {
                self.ver_str(parent_ver).unwrap_or("").to_string()
            } else {
                String::new()
            };
            out.push((t, pname, pver, clause));
        }
        out
    }

    /// Or-grouped DependsList entries — a `DepIterator::GlobOr` port.
    /// Returns `(end_dep_type, alts)` per group; the Or flag on a
    /// member's head DependencyData means it is or'd with the next.
    pub fn ver_dep_or_groups(&self, ver: u32) -> Vec<(u8, Vec<DepAlt>)> {
        let pairs = self.ver_deps(ver);
        let mut groups = Vec::new();
        let mut i = 0;
        while i < pairs.len() {
            let mut alts = Vec::new();
            let mut j = i;
            loop {
                let dd = pairs[j].1;
                alts.push(DepAlt {
                    target_pkg: self.dd_package(dd),
                    compare_op: self.dd_compare_op(dd),
                    target_version: self.dd_version(dd).map(str::to_string),
                });
                if self.dd_compare_op(dd) & 0x10 == 0 || j + 1 >= pairs.len() {
                    break;
                }
                j += 1;
            }
            groups.push((self.dd_type(pairs[j].1), alts));
            i = j + 1;
        }
        groups
    }

    /// `pkgCache::CompTypeDeb` — deb-style compare operator string
    /// (`<=`, `>=`, `<<`, `>>`, `=`, `!=`); flags are masked off.
    pub fn comp_type_deb(op: u8) -> &'static str {
        COMP_OPS_DEB
            .get((op & 0x0F) as usize)
            .copied()
            .unwrap_or("")
    }

    /// `Pkg->VersionList != 0` — the package has version records.
    pub fn pkg_has_versions(&self, pkg_idx: u32) -> bool {
        self.pkg_u32(pkg_idx, off::PKG_VER_LIST) != 0
    }

    /// Head of the package's version chain (0 when versionless) —
    /// `Pkg.VersionList()` as an index.
    pub fn pkg_first_version(&self, pkg_idx: u32) -> u32 {
        self.pkg_u32(pkg_idx, off::PKG_VER_LIST)
    }

    /// `Pkg->ProvidesList != 0` — the package provides something.
    pub fn pkg_has_provides(&self, pkg_idx: u32) -> bool {
        self.pkg_u32(pkg_idx, off::PKG_PROVIDES) != 0
    }

    /// `debVersioningSystem::CheckDep` — does `pkg_ver` satisfy the
    /// `(op, dep_ver)` constraint? An absent/empty `dep_ver` is always
    /// satisfied; an absent `pkg_ver` never is.
    pub fn check_dep(&self, pkg_ver: &str, op: u8, dep_ver: Option<&str>) -> bool {
        let dv = dep_ver.unwrap_or("");
        if dv.is_empty() {
            return true;
        }
        if pkg_ver.is_empty() {
            return false;
        }
        let ord = crate::debian_version_cmp(pkg_ver, dv).unwrap_or(std::cmp::Ordering::Equal);
        use std::cmp::Ordering::*;
        match op & 0x0F {
            0x1 => ord != Greater, // LessEq
            0x2 => ord != Less,    // GreaterEq
            0x3 => ord == Less,
            0x4 => ord == Greater,
            0x5 => ord == Equal,
            0x6 => ord != Equal,
            _ => false,
        }
    }

    /// Package owning a Dependency record (ParentVer → ParentPkg).
    pub fn dep_parent_pkg(&self, dep: u32) -> u32 {
        let pv = self.dep_parent_ver(dep);
        if pv == 0 {
            0
        } else {
            self.ver_parent_pkg(pv)
        }
    }

    /// `DepIterator::IsNegative` — Conflicts/Obsoletes/DpkgBreaks.
    pub fn dep_is_negative(&self, dd: u32) -> bool {
        matches!(self.dd_type(dd), 5 | 7 | 8)
    }

    /// `DepIterator::IsImplicit` — MultiArchImplicit deps, and
    /// negative/Replaces deps that are not ArchSpecific and cross
    /// architectures.
    pub fn dep_is_implicit(&self, dep: u32, dd: u32) -> bool {
        let op = self.dd_compare_op(dd);
        if op & 0x20 != 0 {
            return true;
        }
        let t = self.dd_type(dd);
        if (self.dep_is_negative(dd) || t == 6) && op & 0x40 == 0 {
            let pp = self.dep_parent_pkg(dep);
            let tp = self.dd_package(dd);
            return self.pkg_arch(pp) != self.pkg_arch(tp);
        }
        false
    }

    /// `DepIterator::IsIgnorable(PkgIterator)` — self/group conflicts
    /// and M-A:same implicit deps are skipped by AllTargets.
    fn dep_ignores_pkg(&self, dep: u32, dd: u32, pt: u32) -> bool {
        if !self.dep_is_negative(dd) {
            return false;
        }
        let pp = self.dep_parent_pkg(dep);
        if self.pkg_group(pp) != self.pkg_group(pt) {
            return false;
        }
        if pp == pt {
            return true;
        }
        let pv = self.dep_parent_ver(dep);
        if pv != 0 && self.ver_multiarch(pv) & 4 != 0 {
            // Version::Same — ignore unless the dep is M-A implicit.
            return self.dd_compare_op(dd) & 0x20 == 0;
        }
        false
    }

    /// `DepIterator::IsIgnorable(PrvIterator)`.
    fn dep_ignores_prv(&self, dep: u32, dd: u32, prv: u32) -> bool {
        if !self.dep_is_negative(dd) {
            return false;
        }
        let owner = self.ver_parent_pkg(self.prv_version(prv));
        let pkg = self.dep_parent_pkg(dep);
        if self.pkg_group(owner) == self.pkg_group(pkg) {
            return true;
        }
        self.dd_compare_op(dd) & 0x20 != 0 && self.pkg_group(owner) != self.pkg_group(pkg)
    }

    /// `DepIterator::AllTargets` — every package version (and
    /// provide-version) that could satisfy this dependency record.
    pub fn dep_all_targets(&self, dep: u32, dd: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let target = self.dd_package(dd);
        let op = self.dd_compare_op(dd);
        let tver = self.dd_version(dd);
        for ver in self.pkg_versions(target) {
            let pt = self.ver_parent_pkg(ver);
            if self.dep_ignores_pkg(dep, dd, pt) {
                continue;
            }
            if let Some(vs) = self.ver_str(ver) {
                if self.check_dep(vs, op, tver) {
                    out.push(ver);
                }
            }
        }
        for prv in self.pkg_provides(target) {
            if self.dep_ignores_prv(dep, dd, prv) {
                continue;
            }
            if self.check_dep(self.prv_provide_version(prv).unwrap_or(""), op, tver) {
                out.push(self.prv_version(prv));
            }
        }
        out
    }

    /// `DepIterator::AllTargets` non-empty check: true when the target
    /// package has a version — or a provider of its name with a
    /// satisfying provide-version — matching `(op, dep_ver)`.
    pub fn dep_has_target(&self, target_pkg: u32, op: u8, dep_ver: Option<&str>) -> bool {
        for ver in self.pkg_versions(target_pkg) {
            if let Some(vs) = self.ver_str(ver) {
                if self.check_dep(vs, op, dep_ver) {
                    return true;
                }
            }
        }
        for prv in self.pkg_provides(target_pkg) {
            if self.check_dep(self.prv_provide_version(prv).unwrap_or(""), op, dep_ver) {
                return true;
            }
        }
        false
    }

    /// `PrvIterator::OwnerPkg` — the package owning the providing
    /// version (`Provides.Version → ParentVer → ParentPkg`), not the
    /// provided-name package in `Provides.ParentPkg`.
    pub fn prv_owner_pkg(&self, idx: u32) -> u32 {
        self.ver_parent_pkg(self.prv_version(idx))
    }

    /// ProvidesList of a version (PrvVer type — NextPkgProv chain).
    pub fn ver_provides(&self, ver_idx: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut p = self.u32(ver_idx as usize * VER_SZ + off::VER_PROVIDES);
        while p != 0 {
            out.push(p);
            p = self.u32(p as usize * PRV_SZ + off::PRV_NEXT_PKG_PROV);
        }
        out
    }

    /// ProvidesList of a package (PrvPkg type — NextProvides chain).
    pub fn pkg_provides(&self, pkg_idx: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut p = self.pkg_u32(pkg_idx, off::PKG_PROVIDES);
        while p != 0 {
            out.push(p);
            p = self.u32(p as usize * PRV_SZ + off::PRV_NEXT_PROVIDES);
        }
        out
    }

    /// PackageFile linked list from header FileList (reverse order upstream;
    /// the list is built by prepending so iteration is last-added first).
    pub fn pkg_files(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let mut f = self.file_list;
        while f != 0 {
            out.push(f);
            f = self.pf(f, off::PF_NEXT);
        }
        out
    }

    pub fn rls_files(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let mut f = self.rls_file_list;
        while f != 0 {
            out.push(f);
            f = self.u32(f as usize * RLS_SZ + off::RLS_NEXT);
        }
        out
    }

    // --- field accessors used by commands -------------------------------
    pub fn grp_first_pkg(&self, grp: u32) -> u32 {
        self.g(grp, off::GRP_FIRST_PKG)
    }
    pub fn pkg_group(&self, pkg: u32) -> u32 {
        self.pkg_u32(pkg, off::PKG_GROUP)
    }
    pub fn pkg_ver_list(&self, pkg: u32) -> u32 {
        self.pkg_u32(pkg, off::PKG_VER_LIST)
    }
    pub fn pkg_cur_ver(&self, pkg: u32) -> u32 {
        self.pkg_u32(pkg, off::PKG_CUR_VER)
    }
    pub fn ver_parent_pkg(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_PARENT_PKG)
    }
    pub fn ver_file_list(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_FILE_LIST)
    }
    pub fn ver_desc_list(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_DESC_LIST)
    }
    pub fn ver_depends(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_DEPENDS)
    }
    pub fn ver_provides_list(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_PROVIDES)
    }
    pub fn ver_next_ver(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_NEXT)
    }
    pub fn ver_next_in_source(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_NEXT_IN_SOURCE)
    }
    pub fn ver_source_version(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_SOURCE_VERSION)
    }
    pub fn ver_size(&self, ver: u32) -> u64 {
        self.ver_u64(ver, off::VER_SIZE)
    }
    pub fn ver_installed_size(&self, ver: u32) -> u64 {
        self.ver_u64(ver, off::VER_INST_SIZE)
    }
    pub fn ver_next_in_srcver(&self, ver: u32) -> u32 {
        self.u32(ver as usize * VER_SZ + off::VER_NEXT_IN_SRCVER)
    }
    /// `Ver.PhasedUpdatePercentage()` — the Version::Extra side record.
    pub fn ver_phased(&self, ver: u32) -> u8 {
        self.extra(self.ver_d(ver)).0
    }

    // DependencyData fields.
    pub fn dd_version(&self, idx: u32) -> Option<&str> {
        self.str_at(self.ddd(idx, off::DD_VERSION))
    }
    pub fn dd_package(&self, idx: u32) -> u32 {
        self.ddd(idx, off::DD_PACKAGE)
    }
    pub fn dd_type(&self, idx: u32) -> u8 {
        self.b(idx as usize * DEPDATA_SZ + off::DD_TYPE)
    }
    pub fn dd_compare_op(&self, idx: u32) -> u8 {
        self.b(idx as usize * DEPDATA_SZ + off::DD_COMPARE_OP)
    }
    pub fn dd_next_data(&self, idx: u32) -> u32 {
        self.ddd(idx, off::DD_NEXT_DATA)
    }

    // Dependency fields.
    pub fn dep_parent_ver(&self, idx: u32) -> u32 {
        self.u32(idx as usize * DEP_SZ + off::DEP_PARENT_VER)
    }
    pub fn dep_id(&self, idx: u32) -> u32 {
        self.u32(idx as usize * DEP_SZ + off::DEP_ID)
    }

    // Provides fields.
    pub fn prv_parent_pkg(&self, idx: u32) -> u32 {
        self.pr(idx, off::PRV_PARENT_PKG)
    }
    pub fn prv_version(&self, idx: u32) -> u32 {
        self.pr(idx, off::PRV_VERSION)
    }
    pub fn prv_provide_version(&self, idx: u32) -> Option<&str> {
        self.str_at(self.pr(idx, off::PRV_PROVIDE_VERSION))
    }
    pub fn prv_flags(&self, idx: u32) -> u8 {
        self.b(idx as usize * PRV_SZ + off::PRV_FLAGS)
    }

    // SourceVersion fields.
    pub fn sv_group(&self, idx: u32) -> u32 {
        self.sv(idx, off::SV_GROUP)
    }
    pub fn sv_ver_str(&self, idx: u32) -> Option<&str> {
        self.str_at(self.sv(idx, off::SV_VER_STR))
    }
    pub fn sv_next(&self, idx: u32) -> u32 {
        self.sv(idx, off::SV_NEXT)
    }
    pub fn sv_id(&self, idx: u32) -> u32 {
        self.u32(idx as usize * SRCVER_SZ + off::SV_ID)
    }

    // Description fields.
    pub fn desc_lang(&self, idx: u32) -> Option<&str> {
        self.str_at(self.d(idx, off::DESC_LANG))
    }
    pub fn desc_md5(&self, idx: u32) -> Option<&str> {
        self.str_at(self.d(idx, off::DESC_MD5))
    }
    pub fn desc_parent_pkg(&self, idx: u32) -> u32 {
        self.u32(idx as usize * DESC_SZ + off::DESC_PARENT_PKG)
    }
    pub fn desc_id(&self, idx: u32) -> u32 {
        self.u32(idx as usize * DESC_SZ + off::DESC_ID)
    }

    // PackageFile fields.
    pub fn pf_file_name(&self, idx: u32) -> Option<&str> {
        self.str_at(self.pf(idx, off::PF_FILE))
    }
    pub fn pf_release(&self, idx: u32) -> u32 {
        self.pf(idx, off::PF_RELEASE)
    }
    pub fn pf_component(&self, idx: u32) -> Option<&str> {
        self.str_at(self.pf(idx, off::PF_COMPONENT))
    }
    pub fn pf_arch(&self, idx: u32) -> Option<&str> {
        self.str_at(self.pf(idx, off::PF_ARCH))
    }
    pub fn pf_index_type(&self, idx: u32) -> Option<&str> {
        self.str_at(self.pf(idx, off::PF_INDEX_TYPE))
    }
    pub fn pf_flags(&self, idx: u32) -> u8 {
        self.pf_u8(idx, off::PF_FLAGS)
    }
    pub fn pf_size(&self, idx: u32) -> u64 {
        self.pf_u64(idx, off::PF_SIZE)
    }
    pub fn pf_mtime(&self, idx: u32) -> i64 {
        self.pf_i64(idx, off::PF_MTIME)
    }
    pub fn pf_id(&self, idx: u32) -> u16 {
        self.pf_u16(idx, off::PF_ID)
    }

    // ReleaseFile fields.
    pub fn rls_file_name(&self, idx: u32) -> Option<&str> {
        self.str_at(self.r(idx, off::RLS_FILE))
    }
    pub fn rls_archive(&self, idx: u32) -> Option<&str> {
        self.str_at(self.r(idx, off::RLS_ARCHIVE))
    }
    pub fn rls_codename(&self, idx: u32) -> Option<&str> {
        self.str_at(self.r(idx, off::RLS_CODENAME))
    }
    pub fn rls_version(&self, idx: u32) -> Option<&str> {
        self.str_at(self.r(idx, off::RLS_VERSION))
    }
    pub fn rls_origin(&self, idx: u32) -> Option<&str> {
        self.str_at(self.r(idx, off::RLS_ORIGIN))
    }
    pub fn rls_label(&self, idx: u32) -> Option<&str> {
        self.str_at(self.r(idx, off::RLS_LABEL))
    }
    pub fn rls_site(&self, idx: u32) -> Option<&str> {
        self.str_at(self.r(idx, off::RLS_SITE))
    }
    pub fn rls_flags(&self, idx: u32) -> u8 {
        self.rls_u8(idx, off::RLS_FLAGS)
    }
    pub fn rls_id(&self, idx: u32) -> u16 {
        self.rls_u16(idx, off::RLS_ID)
    }
    pub fn rls_size(&self, idx: u32) -> u64 {
        self.rls_u64(idx, off::RLS_SIZE)
    }
    pub fn rls_mtime(&self, idx: u32) -> i64 {
        self.rls_i64(idx, off::RLS_MTIME)
    }

    // VerFile / DescFile.
    pub fn vf_file(&self, idx: u32) -> u32 {
        self.vf(idx, off::VF_FILE)
    }
    pub fn vf_next(&self, idx: u32) -> u32 {
        self.vf(idx, off::VF_NEXT)
    }
    pub fn vf_offset(&self, idx: u32) -> u64 {
        self.u64(idx as usize * VERFILE_SZ + off::VF_OFFSET)
    }
    pub fn df_file(&self, idx: u32) -> u32 {
        self.df(idx, off::VF_FILE)
    }
    pub fn df_next(&self, idx: u32) -> u32 {
        self.df(idx, off::VF_NEXT)
    }
    pub fn df_offset(&self, idx: u32) -> u64 {
        self.u64(idx as usize * DESCFILE_SZ + off::VF_OFFSET)
    }
}

// ---------------------------------------------------------------------------
// Loading + verification (pkgCache::ReMap semantics)
// ---------------------------------------------------------------------------

/// pkgCache::sHash is also needed for generator-side lookups; keep it here.
pub fn cache_hash(data: &[u8], package_version: &str) -> u32 {
    use std::hash::Hasher;
    use twox_hash::XxHash3_64;
    let mut h = XxHash3_64::new();
    h.write(package_version.as_bytes());
    if data.len() >= HEADER_SZ {
        let mut header = [0u8; HEADER_SZ];
        header.copy_from_slice(&data[..HEADER_SZ]);
        header[6] = 0; // Dirty = false
                       // CacheFileSize @732 = 0
        header[732..736].fill(0);
        h.write(&header);
        h.write(&data[HEADER_SZ..]);
    }
    (h.finish() & 0xFFFF_FFFF) as u32
}

fn rd_u16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn rd_u32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
fn rd_u64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}
#[allow(dead_code)] // kept for port completeness (i64 fields not yet read)
fn rd_i64(d: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// `pkgCache::ReMap(Errorchecks=true)` — signature/version/sizes/arch/hash.
pub fn decode(path: &str, cfg: &Config) -> Result<Cache, CacheError> {
    let data = std::fs::read(path).map_err(|e| CacheError::Io(e.to_string()))?;
    decode_bytes(&data, cfg)
}

/// `pkgCache::ReMap(Errorchecks=true)` over an in-memory image —
/// `MakeStatusCache`/`loadBackMMapFromFile` validate the generated map
/// without a file. Error strings match upstream `_error->Error` texts.
pub fn decode_bytes(data: &[u8], cfg: &Config) -> Result<Cache, CacheError> {
    let data = data.to_vec();
    if data.len() < HEADER_SZ {
        return Err(CacheError::Invalid("Empty package cache".into()));
    }
    let signature = rd_u32(&data, 0);
    let dirty = data[6] != 0;
    // Upstream: Signature mismatch OR Dirty → "corrupted".
    if signature != 0x98FE_76DC || dirty {
        return Err(CacheError::Invalid(
            "The package cache file is corrupted".into(),
        ));
    }
    let major = data[4];
    let minor = data[5];
    let header_sz = rd_u16(&data, 8) as usize;
    if major != 16 || minor != 0 || header_sz != HEADER_SZ {
        return Err(CacheError::Invalid(
            "The package cache file is an incompatible version".into(),
        ));
    }
    // sizeof checks (3.2.2 expected values)
    let expected_sz: [u8; 12] = [
        GRP_SZ as u8,
        PKG_SZ as u8,
        RLS_SZ as u8,
        PKGFILE_SZ as u8,
        96, // VersionSz = sizeof(Version)+sizeof(Extra)
        SRCVER_SZ as u8,
        DESC_SZ as u8,
        DEP_SZ as u8,
        DEPDATA_SZ as u8,
        PRV_SZ as u8,
        VERFILE_SZ as u8,
        DESCFILE_SZ as u8,
    ];
    if data[10..22] != expected_sz {
        return Err(CacheError::Invalid(
            "The package cache file is an incompatible version".into(),
        ));
    }

    let mut o = 24usize;
    let rd_count = |d: &[u8], o: &mut usize| -> u32 {
        let v = rd_u32(d, *o);
        *o += 4;
        v
    };
    let group_count = rd_count(&data, &mut o);
    let package_count = rd_count(&data, &mut o);
    let version_count = rd_count(&data, &mut o);
    let source_version_count = rd_count(&data, &mut o);
    let description_count = rd_count(&data, &mut o);
    let depends_count = rd_count(&data, &mut o);
    let depends_data_count = rd_count(&data, &mut o);
    let release_file_count = rd_u16(&data, o);
    o += 2;
    let package_file_count = rd_u16(&data, o);
    o += 2;
    let ver_file_count = rd_count(&data, &mut o);
    let desc_file_count = rd_count(&data, &mut o);
    let provides_count = rd_count(&data, &mut o);
    let file_list = rd_u32(&data, o);
    o += 4;
    let rls_file_list = rd_u32(&data, o);
    o += 4;
    let ver_sys_name = rd_u32(&data, o);
    o += 4;
    let architecture = rd_u32(&data, o);
    o += 4;
    let architectures = rd_u32(&data, o);
    o += 4;
    let max_ver_file_size = rd_u64(&data, o);
    o += 8;
    let max_desc_file_size = rd_u64(&data, o);
    o += 8;
    // Pools: 26 * (ItemSize u64, Start u64, Count u64).
    let mut pools = Vec::with_capacity(POOL_COUNT);
    for _ in 0..POOL_COUNT {
        pools.push((
            rd_u64(&data, o),
            rd_u64(&data, o + 8),
            rd_u64(&data, o + 16),
        ));
        o += 24;
    }
    let hash_table_size = rd_u32(&data, o);
    o += 4;
    let _expected_hash = rd_u32(&data, o);

    if ver_sys_name == 0 || architecture == 0 || architectures == 0 {
        return Err(CacheError::Invalid(
            "The package cache file is corrupted".into(),
        ));
    }

    // VerSys must be the deb versioning system — its pkgVersioningSystem
    // label is "Standard .deb" (apt-pkg/deb/debversion.cc). Upstream
    // reports the stored label in the error text.
    let vs_label = read_string(&data, ver_sys_name).unwrap_or_default();
    if vs_label != "Standard .deb" {
        return Err(CacheError::Invalid(format!(
            "This APT does not support the versioning system '{vs_label}'"
        )));
    }

    // Architecture check: cache Architecture + architectures list must match
    // APT::Architecture + getArchitectures() (incl. ";variants").
    let arch_string = read_string(&data, architecture).unwrap_or_default();
    let archs_string = read_string(&data, architectures).unwrap_or_default();
    let cfg_arch = cfg.find("APT::Architecture", "");
    let cfg_archs = crate::util::get_architectures(cfg);
    let mut list = cfg_archs.join(",");
    let variants = crate::util::get_architecture_variants(cfg, &cfg_archs);
    if !variants.is_empty() {
        list.push(';');
        for (i, v) in variants.iter().enumerate() {
            if i > 0 {
                list.push(',');
            }
            list.push_str(&v.name);
        }
    }
    if cfg_arch != arch_string || list != archs_string {
        return Err(CacheError::Invalid(format!(
            "The package cache was built for different architectures: {archs_string} vs {list}"
        )));
    }

    // XXH3 integrity hash — `pkgCache::ReMap` always verifies it.
    if cache_hash(&data, crate::PACKAGE_VERSION) != rd_u32(&data, 732) {
        return Err(CacheError::Invalid(
            "The package cache file is corrupted, it has the wrong hash".into(),
        ));
    }

    Ok(Cache {
        data,
        hash_table_size,
        file_list,
        rls_file_list,
        ver_sys_name,
        architecture,
        architectures,
        group_count,
        package_count,
        version_count,
        source_version_count,
        description_count,
        depends_count,
        depends_data_count,
        release_file_count,
        package_file_count,
        ver_file_count,
        desc_file_count,
        provides_count,
        max_ver_file_size,
        max_desc_file_size,
        pools,
        ver_sys_label: vs_label,
        arch_string,
        archs_string,
    })
}

fn read_string(data: &[u8], item: u32) -> Option<String> {
    if item == 0 {
        return None;
    }
    let off = item as usize;
    if off < 2 || off > data.len() {
        return None;
    }
    let len = rd_u16(data, off - 2) as usize;
    if off + len > data.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&data[off..off + len]).into_owned())
}

impl Cache {
    /// `pkgCache::ReMap` hash check — XXH3-64(PACKAGE_VERSION ‖ header ‖
    /// payload) truncated to 32 bits, compared with CacheFileSize.
    pub fn verify_hash(&self, package_version: &str) -> bool {
        cache_hash(&self.data, package_version) == rd_u32(&self.data, 732)
    }

    /// C-string length at a string-pool offset (`strlen(StrP + item)`).
    fn cstr_len(&self, item: u32) -> usize {
        let off = item as usize;
        if off >= self.data.len() {
            return 0;
        }
        self.data[off..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.data.len() - off)
    }

    /// `apt-cache stats` — pkgCache inventory statistics (cmdline/
    /// apt-cache.cc `Stats` port): counts, package classification,
    /// string-pool size, slack space, and hash-table bucket stats.
    pub fn stats(&self) -> CacheStats {
        let mut st = CacheStats {
            group_count: self.group_count as u64,
            package_count: self.package_count as u64,
            source_version_count: self.source_version_count as u64,
            version_count: self.version_count as u64,
            description_count: self.description_count as u64,
            depends_count: self.depends_count as u64,
            depends_data_count: self.depends_data_count as u64,
            release_file_count: self.release_file_count as u64,
            package_file_count: self.package_file_count as u64,
            ver_file_count: self.ver_file_count as u64,
            desc_file_count: self.desc_file_count as u64,
            provides_count: self.provides_count as u64,
            ..CacheStats::default()
        };

        // Package classification (Normal / virtual variants / Missing).
        for pkg in self.all_pkgs() {
            let has_vers = self.pkg_u32(pkg, off::PKG_VER_LIST) != 0;
            let prv0 = self.pkg_u32(pkg, off::PKG_PROVIDES);
            let has_prov = prv0 != 0;
            if has_vers && !has_prov {
                st.normal += 1;
            } else if has_vers {
                st.mixed_virtual += 1;
            } else if has_prov {
                // Single vs mixed virtual: exactly one Provides entry.
                if self.pr(prv0, off::PRV_NEXT_PROVIDES) == 0 {
                    st.single_virtual += 1;
                } else {
                    st.pure_virtual += 1;
                }
            } else {
                st.missing += 1;
            }
        }

        // Globbed strings: dedup by stringitem offset, size = strlen+1.
        let mut items = std::collections::BTreeSet::new();
        for grp in self.all_groups() {
            items.insert(self.g(grp, off::GRP_NAME));
        }
        for pkg in self.all_pkgs() {
            items.insert(self.p(pkg, off::PKG_ARCH));
            for ver in self.pkg_versions(pkg) {
                let vs = self.v(ver, off::VER_VER_STR);
                if vs != 0 {
                    items.insert(vs);
                }
                let sec = self.v(ver, off::VER_SECTION);
                if sec != 0 {
                    items.insert(sec);
                }
                let sv = self.v(ver, off::VER_SOURCE_VERSION);
                items.insert(self.sv(sv, off::SV_VER_STR));
                for (_dep, dd) in self.ver_deps(ver) {
                    let dv = self.ddd(dd, off::DD_VERSION);
                    if dv != 0 {
                        items.insert(dv);
                    }
                }
                for desc in self.ver_descs(ver) {
                    items.insert(self.d(desc, off::DESC_MD5));
                    items.insert(self.d(desc, off::DESC_LANG));
                }
            }
            for prv in self.pkg_provides(pkg) {
                let pv = self.pr(prv, off::PRV_PROVIDE_VERSION);
                if pv != 0 {
                    items.insert(pv);
                }
            }
        }
        for rls in self.rls_files() {
            for f in [
                off::RLS_FILE,
                off::RLS_ARCHIVE,
                off::RLS_CODENAME,
                off::RLS_VERSION,
                off::RLS_ORIGIN,
                off::RLS_LABEL,
                off::RLS_SITE,
            ] {
                items.insert(self.r(rls, f));
            }
        }
        for pf in self.pkg_files() {
            for f in [
                off::PF_FILE,
                off::PF_ARCH,
                off::PF_COMPONENT,
                off::PF_INDEX_TYPE,
            ] {
                items.insert(self.pf(pf, f));
            }
        }
        st.globbed_strings = items.len() as u64;
        st.globbed_bytes = items.iter().map(|&i| self.cstr_len(i) as u64 + 1).sum();

        // Slack space: first 7 DynamicMMap pools.
        st.slack = self
            .pools
            .iter()
            .take(7)
            .map(|(item_size, _start, count)| item_size * count)
            .sum();

        st.total = st.slack
            + st.globbed_bytes
            + st.group_count * GRP_SZ as u64
            + st.package_count * PKG_SZ as u64
            + st.version_count * (VER_SZ + EXTRA_SZ) as u64
            + st.source_version_count * SRCVER_SZ as u64
            + st.description_count * DESC_SZ as u64
            + st.depends_count * DEP_SZ as u64
            + st.depends_data_count * DEPDATA_SZ as u64
            + st.release_file_count * RLS_SZ as u64
            + st.package_file_count * PKGFILE_SZ as u64
            + st.ver_file_count * VERFILE_SZ as u64
            + st.desc_file_count * DESCFILE_SZ as u64
            + st.provides_count * PRV_SZ as u64
            + 2 * self.hash_table_size as u64 * 4; // 2 hash tables of map_id_t

        st.pkg_hash = self.hash_stats(true);
        st.grp_hash = self.hash_stats(false);
        st
    }

    /// ShowHashTableStats port: bucket utilization for the package or
    /// group hash table (`is_pkg` selects the table and next-field).
    fn hash_stats(&self, is_pkg: bool) -> HashTableStats {
        let buckets = self.hash_table_size as u64;
        let (mut used, mut unused, mut entries, mut longest, mut shortest) =
            (0u64, 0u64, 0u64, 0u64, buckets);
        for b in 0..self.hash_table_size {
            let mut cur = if is_pkg {
                self.pkg_hash(b)
            } else {
                self.grp_hash(b)
            };
            if cur == 0 {
                unused += 1;
                continue;
            }
            used += 1;
            let mut n = 0u64;
            while cur != 0 {
                n += 1;
                cur = if is_pkg {
                    self.pkg_u32(cur, off::PKG_NEXT)
                } else {
                    self.g(cur, off::GRP_NEXT)
                };
            }
            entries += n;
            longest = longest.max(n);
            shortest = shortest.min(n);
        }
        HashTableStats {
            buckets,
            unused,
            used,
            utilization: if buckets == 0 {
                0.0
            } else {
                100.0 * used as f64 / buckets as f64
            },
            avg_entries: if used == 0 {
                0.0
            } else {
                entries as f64 / used as f64
            },
            longest,
            shortest: if used == 0 { 0 } else { shortest },
        }
    }
}

/// `apt-cache stats` aggregate (Stats port).
#[derive(Default)]
pub struct CacheStats {
    pub group_count: u64,
    pub package_count: u64,
    pub normal: u64,
    pub pure_virtual: u64,
    pub single_virtual: u64,
    pub mixed_virtual: u64,
    pub missing: u64,
    pub source_version_count: u64,
    pub version_count: u64,
    pub description_count: u64,
    pub depends_count: u64,
    pub depends_data_count: u64,
    pub release_file_count: u64,
    pub package_file_count: u64,
    pub ver_file_count: u64,
    pub desc_file_count: u64,
    pub provides_count: u64,
    pub globbed_strings: u64,
    pub globbed_bytes: u64,
    pub slack: u64,
    pub total: u64,
    pub pkg_hash: HashTableStats,
    pub grp_hash: HashTableStats,
}

/// ShowHashTableStats result.
#[derive(Default)]
pub struct HashTableStats {
    pub buckets: u64,
    pub unused: u64,
    pub used: u64,
    pub utilization: f64,
    pub avg_entries: f64,
    pub longest: u64,
    pub shortest: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::path::PathBuf;

    fn tmpfile(tag: &str, data: &[u8]) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("sigmaos-apt-cache-{tag}-{}", std::process::id()));
        std::fs::write(&p, data).unwrap();
        p
    }

    fn test_cfg() -> Config {
        let mut cfg = Config::new();
        cfg.set("APT::Architecture", "amd64");
        cfg.set("APT::Architectures", "amd64");
        cfg
    }

    #[test]
    fn arrange_empty_and_short_files_act_decode_assert_invalid() {
        // Arrange
        let empty = tmpfile("empty", b"");
        let short = tmpfile("short", &[0u8; HEADER_SZ - 1]);
        // Act + Assert: both fail fast as "Empty package cache".
        assert!(matches!(
            decode(&empty.to_string_lossy(), &test_cfg()),
            Err(CacheError::Invalid(s)) if s == "Empty package cache"
        ));
        assert!(matches!(
            decode(&short.to_string_lossy(), &test_cfg()),
            Err(CacheError::Invalid(s)) if s == "Empty package cache"
        ));
        let _ = std::fs::remove_file(&empty);
        let _ = std::fs::remove_file(&short);
    }

    #[test]
    fn arrange_bad_signature_act_decode_assert_corrupted() {
        // Arrange: full-size header with a wrong signature.
        let mut data = vec![0u8; HEADER_SZ + 64];
        data[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        let f = tmpfile("badsig", &data);
        // Act + Assert
        assert!(matches!(
            decode(&f.to_string_lossy(), &test_cfg()),
            Err(CacheError::Invalid(s)) if s == "The package cache file is corrupted"
        ));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn arrange_incompatible_version_act_decode_assert_rejected() {
        // Arrange: correct signature but wrong major version.
        let mut data = vec![0u8; HEADER_SZ + 64];
        data[0..4].copy_from_slice(&0x98FE_76DCu32.to_le_bytes());
        data[4] = 15; // MajorVersion != 16
        let f = tmpfile("badver", &data);
        // Act + Assert
        assert!(matches!(
            decode(&f.to_string_lossy(), &test_cfg()),
            Err(CacheError::Invalid(s)) if s == "The package cache file is an incompatible version"
        ));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn arrange_hash_act_verify_assert_roundtrip() {
        // Arrange: minimal Cache whose CacheFileSize field carries the
        // XXH3-64 digest of its own bytes under version "3.2.2".
        let mut data = vec![0u8; HEADER_SZ + 128];
        let digest = cache_hash(&data, "3.2.2");
        data[732..736].copy_from_slice(&digest.to_le_bytes());
        let cache = Cache {
            data,
            hash_table_size: 0,
            file_list: 0,
            rls_file_list: 0,
            ver_sys_name: 0,
            architecture: 0,
            architectures: 0,
            group_count: 0,
            package_count: 0,
            version_count: 0,
            source_version_count: 0,
            description_count: 0,
            depends_count: 0,
            depends_data_count: 0,
            release_file_count: 0,
            package_file_count: 0,
            ver_file_count: 0,
            desc_file_count: 0,
            provides_count: 0,
            max_ver_file_size: 0,
            max_desc_file_size: 0,
            pools: Vec::new(),
            ver_sys_label: String::new(),
            arch_string: String::new(),
            archs_string: String::new(),
        };
        // Act + Assert: matching version verifies; any other does not.
        assert!(cache.verify_hash("3.2.2"));
        assert!(!cache.verify_hash("3.1.0"));
    }

    #[test]
    fn arrange_cache_hash_act_call_assert_deterministic() {
        // Arrange
        let data = vec![7u8; HEADER_SZ + 256];
        // Act
        let a = cache_hash(&data, "3.2.2");
        let b = cache_hash(&data, "3.2.2");
        let c = cache_hash(&data, "3.2.3");
        // Assert: deterministic, and sensitive to PACKAGE_VERSION.
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
