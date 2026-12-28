//! pkgCacheGenerator — builds the pkgcache.bin/srcpkgcache.bin image.
//!
//! Faithful port of `apt-pkg/pkgcachegen.cc` for the in-memory
//! DynamicMMap case. All cache "pointers" are `map_pointer<T>` element
//! indices (`byte_offset / sizeof(T)`); records are read/written
//! directly in the growable image, which makes the upstream
//! `Dynamic<T>`/ReMap machinery unnecessary — indices never move.

use std::collections::{HashMap, HashSet};

use crate::cache::{self, dep, flag, off, ver_ma};
use crate::config::Config;
use crate::mmap::DynamicMmap;
use crate::util;

pub const GRP_SZ: usize = cache::GRP_SZ;
pub const PKG_SZ: usize = cache::PKG_SZ;
pub const RLS_SZ: usize = cache::RLS_SZ;
pub const PKGFILE_SZ: usize = cache::PKGFILE_SZ;
pub const VER_SZ: usize = cache::VER_SZ;
pub const SRCVER_SZ: usize = cache::SRCVER_SZ;
pub const DESC_SZ: usize = cache::DESC_SZ;
pub const DEP_SZ: usize = cache::DEP_SZ;
pub const DEPDATA_SZ: usize = cache::DEPDATA_SZ;
pub const PRV_SZ: usize = cache::PRV_SZ;
pub const VERFILE_SZ: usize = cache::VERFILE_SZ;
pub const DESCFILE_SZ: usize = cache::DESCFILE_SZ;
pub const EXTRA_SZ: usize = cache::EXTRA_SZ;
pub const HEADER_SZ: usize = cache::HEADER_SZ;
/// `Header.Pools` offset — `DynamicMmap::from_image` pool adoption.
pub const HEADER_POOLS_OFF: usize = hdr::POOLS;

// ---------------------------------------------------------------------------
// Header field offsets (pkgCache::Header, 736 bytes)
// ---------------------------------------------------------------------------
mod hdr {
    pub const SIGNATURE: usize = 0; // u32
    pub const MAJOR: usize = 4; // u8
    pub const MINOR: usize = 5; // u8
    pub const DIRTY: usize = 6; // u8
    pub const HEADER_SZ: usize = 8; // u16
    pub const SIZES: usize = 10; // 12 x u8: grp,pkg,rls,pkgfile,ver(96),srcver,desc,dep,depdata,prv,verfile,descfile
    pub const GROUP_COUNT: usize = 24;
    pub const PACKAGE_COUNT: usize = 28;
    pub const VERSION_COUNT: usize = 32;
    pub const SOURCE_VERSION_COUNT: usize = 36;
    pub const DESCRIPTION_COUNT: usize = 40;
    pub const DEPENDS_COUNT: usize = 44;
    pub const DEPENDS_DATA_COUNT: usize = 48;
    pub const RELEASE_FILE_COUNT: usize = 52; // u16
    pub const PACKAGE_FILE_COUNT: usize = 54; // u16
    pub const VER_FILE_COUNT: usize = 56;
    pub const DESC_FILE_COUNT: usize = 60;
    pub const PROVIDES_COUNT: usize = 64;
    pub const FILE_LIST: usize = 68;
    pub const RLS_FILE_LIST: usize = 72;
    pub const VER_SYS_NAME: usize = 76;
    pub const ARCHITECTURE: usize = 80;
    pub const ARCHITECTURES: usize = 84;
    pub const MAX_VER_FILE_SIZE: usize = 88; // u64
    pub const MAX_DESC_FILE_SIZE: usize = 96; // u64
    pub const POOLS: usize = 104; // 26 x 24
    pub const HASH_TABLE_SIZE: usize = 728; // u32
    pub const CACHE_FILE_SIZE: usize = 732; // u32
}

/// Record byte offset for element index `idx` of size `sz`.
#[inline]
fn rec(idx: u32, sz: usize) -> usize {
    idx as usize * sz
}

macro_rules! hdr_set {
    ($name:ident, $off:expr) => {
        #[inline]
        fn $name(&mut self, v: u32) {
            self.wu32($off, v);
        }
    };
}

// ---------------------------------------------------------------------------
// ListParser — the pkgCacheListParser interface (deblistparser.cc)
// ---------------------------------------------------------------------------

/// What the stanza parser reports for the current section.
/// Mirrors the virtual surface of `pkgCacheListParser` used by
/// `pkgCacheGenerator::MergeList*`.
pub trait ListParser {
    /// `List.Step()` — advance to next stanza; false at EOF/error.
    fn step(&mut self) -> bool;
    /// `List.Package()` — normalized (lowercased) package name.
    fn package(&self) -> String;
    /// `List.Architecture()` — "none" when the field is absent;
    /// "" for the translations parser.
    fn architecture(&self) -> String;
    /// `List.Version()` — "" for description-only stanzas.
    fn version(&self) -> String;
    /// `List.Offset()` — decompressed-stream offset of stanza start.
    fn offset(&self) -> u64;
    /// `List.Size()` — `pkgTagSection::size()` of the stanza.
    fn size(&self) -> u64;
    /// `List.Description_md5()`.
    fn description_md5(&self) -> String;
    /// `List.AvailableDescriptionLanguages()`.
    fn available_description_languages(&self, cfg: &Config) -> Vec<String>;
    /// `List.VersionHash()`.
    fn version_hash(&self) -> u32;
    /// `List.SameVersion(Hash, Ver)` — needs generator + cfg access.
    fn same_version(&self, gen: &Gen, hash: u32, ver: u32) -> bool;
    /// `debListParser::SHA256()` — only .deb volatile files have one.
    fn sha256(&self) -> String {
        String::new()
    }
    /// `debListParser::ArchVariant()`.
    fn arch_variant_field(&self) -> String {
        String::new()
    }
    /// `List.NewVersion(Ver)` — fills version fields, deps, provides.
    fn new_version(&mut self, gen: &mut Gen, ver: u32) -> Result<(), String>;
    /// `List.UsePackage(Pkg, Ver)`.
    fn use_package(&mut self, gen: &mut Gen, pkg: u32, ver: u32) -> Result<(), String>;
}

// ---------------------------------------------------------------------------
// pkgCacheGenerator
// ---------------------------------------------------------------------------

pub struct Gen {
    pub map: DynamicMmap,
    pub cfg: Config,
    /// `CurrentRlsFile`/`CurrentFile` element indices (0 = none).
    cur_rls_file: u32,
    cur_file: u32,
    /// `RlsFileName`/`PkgFileName` — the paths passed to Select*.
    rls_name: String,
    pkg_name_str: String,
    include: HashSet<String>,
    exclude: HashSet<String>,
    /// StoreString dedup sets keyed by content (MIXED/VERSIONNUMBER/SECTION).
    str_mixed: HashMap<Vec<u8>, u32>,
    str_versions: HashMap<Vec<u8>, u32>,
    str_sections: HashMap<Vec<u8>, u32>,
    /// VersionExtra SHA256 side-table indexed by Version->ID.
    version_extra: Vec<[u8; 64]>,
}

// -- raw accessors ---------------------------------------------------------

#[allow(dead_code)]
impl Gen {
    #[inline]
    fn d(&self) -> &[u8] {
        self.map.data()
    }
    #[inline]
    fn dm(&mut self) -> &mut [u8] {
        self.map.data_mut()
    }
    #[inline]
    fn ru8(&self, o: usize) -> u8 {
        self.d()[o]
    }
    #[inline]
    fn wu8(&mut self, o: usize, v: u8) {
        self.dm()[o] = v;
    }
    #[inline]
    fn ru16(&self, o: usize) -> u16 {
        u16::from_le_bytes([self.d()[o], self.d()[o + 1]])
    }
    #[inline]
    fn wu16(&mut self, o: usize, v: u16) {
        self.dm()[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    fn ru32(&self, o: usize) -> u32 {
        u32::from_le_bytes(self.d()[o..o + 4].try_into().unwrap())
    }
    #[inline]
    fn wu32(&mut self, o: usize, v: u32) {
        self.dm()[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    fn ru64(&self, o: usize) -> u64 {
        u64::from_le_bytes(self.d()[o..o + 8].try_into().unwrap())
    }
    #[inline]
    fn wu64(&mut self, o: usize, v: u64) {
        self.dm()[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    // -- header field accessors --------------------------------------------

    // counts (setter form used by generator)
    hdr_set!(set_group_count, hdr::GROUP_COUNT);
    hdr_set!(set_package_count, hdr::PACKAGE_COUNT);
    hdr_set!(set_version_count, hdr::VERSION_COUNT);
    hdr_set!(set_source_version_count, hdr::SOURCE_VERSION_COUNT);
    hdr_set!(set_description_count, hdr::DESCRIPTION_COUNT);
    hdr_set!(set_depends_count, hdr::DEPENDS_COUNT);
    hdr_set!(set_depends_data_count, hdr::DEPENDS_DATA_COUNT);
    hdr_set!(set_ver_file_count, hdr::VER_FILE_COUNT);
    hdr_set!(set_desc_file_count, hdr::DESC_FILE_COUNT);
    hdr_set!(set_provides_count, hdr::PROVIDES_COUNT);

    #[inline]
    fn group_count(&self) -> u32 {
        self.ru32(hdr::GROUP_COUNT)
    }
    #[inline]
    fn package_count(&self) -> u32 {
        self.ru32(hdr::PACKAGE_COUNT)
    }
    #[inline]
    fn version_count(&self) -> u32 {
        self.ru32(hdr::VERSION_COUNT)
    }
    #[inline]
    fn source_version_count(&self) -> u32 {
        self.ru32(hdr::SOURCE_VERSION_COUNT)
    }
    #[inline]
    pub fn description_count(&self) -> u32 {
        self.ru32(hdr::DESCRIPTION_COUNT)
    }
    #[inline]
    pub fn depends_count(&self) -> u32 {
        self.ru32(hdr::DEPENDS_COUNT)
    }
    #[inline]
    pub fn depends_data_count(&self) -> u32 {
        self.ru32(hdr::DEPENDS_DATA_COUNT)
    }
    #[inline]
    pub fn release_file_count(&self) -> u32 {
        self.ru16(hdr::RELEASE_FILE_COUNT) as u32
    }
    #[inline]
    pub fn set_release_file_count(&mut self, v: u32) {
        self.wu16(hdr::RELEASE_FILE_COUNT, v as u16);
    }
    #[inline]
    pub fn package_file_count(&self) -> u32 {
        self.ru16(hdr::PACKAGE_FILE_COUNT) as u32
    }
    #[inline]
    pub fn set_package_file_count(&mut self, v: u32) {
        self.wu16(hdr::PACKAGE_FILE_COUNT, v as u16);
    }
    #[inline]
    pub fn file_list(&self) -> u32 {
        self.ru32(hdr::FILE_LIST)
    }
    #[inline]
    pub fn set_file_list(&mut self, v: u32) {
        self.wu32(hdr::FILE_LIST, v);
    }
    #[inline]
    pub fn rls_file_list(&self) -> u32 {
        self.ru32(hdr::RLS_FILE_LIST)
    }
    #[inline]
    pub fn set_rls_file_list(&mut self, v: u32) {
        self.wu32(hdr::RLS_FILE_LIST, v);
    }
    #[inline]
    pub fn hash_table_size(&self) -> u32 {
        self.ru32(hdr::HASH_TABLE_SIZE)
    }
    #[inline]
    pub fn set_hash_table_size(&mut self, v: u32) {
        self.wu32(hdr::HASH_TABLE_SIZE, v);
    }
    #[inline]
    fn cache_file_size(&self) -> u32 {
        self.ru32(hdr::CACHE_FILE_SIZE)
    }
    #[inline]
    fn set_cache_file_size(&mut self, v: u32) {
        self.wu32(hdr::CACHE_FILE_SIZE, v);
    }
    #[inline]
    fn set_dirty(&mut self, v: bool) {
        self.wu8(hdr::DIRTY, v as u8);
    }
    #[inline]
    fn architecture(&self) -> u32 {
        self.ru32(hdr::ARCHITECTURE)
    }
    #[inline]
    fn ver_sys_name(&self) -> u32 {
        self.ru32(hdr::VER_SYS_NAME)
    }

    /// Hash table base offsets: GrpHash then PkgHash.
    #[inline]
    fn grp_hash_base(&self) -> usize {
        HEADER_SZ
    }
    #[inline]
    fn pkg_hash_base(&self) -> usize {
        HEADER_SZ + self.hash_table_size() as usize * 4
    }
    #[inline]
    fn grp_hash(&self, bucket: u32) -> u32 {
        self.ru32(self.grp_hash_base() + bucket as usize * 4)
    }
    #[inline]
    fn set_grp_hash(&mut self, bucket: u32, v: u32) {
        let o = self.grp_hash_base() + bucket as usize * 4;
        self.wu32(o, v);
    }
    #[inline]
    fn pkg_hash(&self, bucket: u32) -> u32 {
        self.ru32(self.pkg_hash_base() + bucket as usize * 4)
    }
    #[inline]
    fn set_pkg_hash(&mut self, bucket: u32, v: u32) {
        let o = self.pkg_hash_base() + bucket as usize * 4;
        self.wu32(o, v);
    }

    /// `pkgCache::ViewString` — u16 length prefix before the data.
    fn view_string(&self, item: u32) -> String {
        if item == 0 {
            return String::new();
        }
        let o = item as usize;
        let len = self.ru16(o - 2) as usize;
        String::from_utf8_lossy(&self.d()[o..o + len]).into_owned()
    }

    /// `pkgCache::sHash` — djb2 over `tolower_ascii_unsafe` (c|0x20)
    /// mod HashTableSize.
    pub fn s_hash(&self, name: &str) -> u32 {
        let mut h: u32 = 5381;
        for &c in name.as_bytes() {
            h = h.wrapping_mul(33).wrapping_add((c | 0x20) as u32);
        }
        h % self.hash_table_size()
    }

    // -- record field accessors --------------------------------------------

    // Group
    #[inline]
    pub fn grp_field(&self, g: u32, f: usize) -> u32 {
        self.ru32(rec(g, GRP_SZ) + f)
    }
    #[inline]
    fn grp_set(&mut self, g: u32, f: usize, v: u32) {
        let o = rec(g, GRP_SZ) + f;
        self.wu32(o, v);
    }
    #[inline]
    pub fn grp_name(&self, g: u32) -> String {
        self.view_string(self.grp_field(g, off::GRP_NAME))
    }
    #[inline]
    pub fn grp_first_pkg(&self, g: u32) -> u32 {
        self.grp_field(g, off::GRP_FIRST_PKG)
    }
    #[inline]
    pub fn grp_last_pkg(&self, g: u32) -> u32 {
        self.grp_field(g, off::GRP_LAST_PKG)
    }
    #[inline]
    pub fn grp_next(&self, g: u32) -> u32 {
        self.grp_field(g, off::GRP_NEXT)
    }
    #[inline]
    pub fn grp_versions_in_src(&self, g: u32) -> u32 {
        self.grp_field(g, off::GRP_VERS_IN_SRC)
    }

    // Package
    #[inline]
    pub fn pkg_field(&self, p: u32, f: usize) -> u32 {
        self.ru32(rec(p, PKG_SZ) + f)
    }
    #[inline]
    pub fn pkg_field8(&self, p: u32, f: usize) -> u8 {
        self.ru8(rec(p, PKG_SZ) + f)
    }
    #[inline]
    pub fn pkg_set(&mut self, p: u32, f: usize, v: u32) {
        let o = rec(p, PKG_SZ) + f;
        self.wu32(o, v);
    }
    #[inline]
    pub fn pkg_set8(&mut self, p: u32, f: usize, v: u8) {
        let o = rec(p, PKG_SZ) + f;
        self.wu8(o, v);
    }
    #[inline]
    pub fn pkg_set_flags(&mut self, p: u32, v: u32) {
        let o = rec(p, PKG_SZ) + off::PKG_FLAGS;
        self.wu32(o, v);
    }
    #[inline]
    pub fn pkg_arch(&self, p: u32) -> String {
        self.view_string(self.pkg_field(p, off::PKG_ARCH))
    }
    #[inline]
    pub fn pkg_group(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_GROUP)
    }
    #[inline]
    pub fn pkg_name(&self, p: u32) -> String {
        self.grp_name(self.pkg_group(p))
    }
    #[inline]
    pub fn pkg_version_list(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_VER_LIST)
    }
    #[inline]
    pub fn pkg_next_package(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_NEXT)
    }
    #[inline]
    pub fn pkg_rev_depends(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_REV_DEPENDS)
    }
    #[inline]
    pub fn pkg_provides(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_PROVIDES)
    }
    #[inline]
    pub fn pkg_flags(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_FLAGS)
    }
    #[inline]
    pub fn pkg_id(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_ID)
    }

    // ReleaseFile
    #[inline]
    pub fn rls_field(&self, r: u32, f: usize) -> u32 {
        self.ru32(rec(r, RLS_SZ) + f)
    }
    #[inline]
    pub fn rls_set(&mut self, r: u32, f: usize, v: u32) {
        let o = rec(r, RLS_SZ) + f;
        self.wu32(o, v);
    }
    #[inline]
    pub fn rls_size(&self, r: u32) -> u64 {
        self.ru64(rec(r, RLS_SZ) + off::RLS_SIZE)
    }
    #[inline]
    pub fn rls_set_size(&mut self, r: u32, v: u64) {
        let o = rec(r, RLS_SZ) + off::RLS_SIZE;
        self.wu64(o, v);
    }
    #[inline]
    pub fn rls_mtime(&self, r: u32) -> i64 {
        self.d()[rec(r, RLS_SZ) + off::RLS_MTIME..rec(r, RLS_SZ) + off::RLS_MTIME + 8]
            .try_into()
            .map(i64::from_le_bytes)
            .unwrap_or(0)
    }
    #[inline]
    pub fn rls_set_mtime(&mut self, r: u32, v: i64) {
        let o = rec(r, RLS_SZ) + off::RLS_MTIME;
        self.dm()[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn rls_flags(&self, r: u32) -> u8 {
        self.ru8(rec(r, RLS_SZ) + off::RLS_FLAGS)
    }
    #[inline]
    pub fn rls_set_flags(&mut self, r: u32, v: u8) {
        let o = rec(r, RLS_SZ) + off::RLS_FLAGS;
        self.wu8(o, v);
    }
    #[inline]
    pub fn rls_next(&self, r: u32) -> u32 {
        self.rls_field(r, off::RLS_NEXT)
    }
    #[inline]
    pub fn rls_id(&self, r: u32) -> u32 {
        self.rls_field(r, off::RLS_ID)
    }
    #[inline]
    pub fn rls_fname(&self, r: u32) -> String {
        self.view_string(self.rls_field(r, off::RLS_FILE))
    }

    // PackageFile
    #[inline]
    pub fn pf_field(&self, f: u32, o: usize) -> u32 {
        self.ru32(rec(f, PKGFILE_SZ) + o)
    }
    #[inline]
    pub fn pf_set(&mut self, f: u32, o: usize, v: u32) {
        let p = rec(f, PKGFILE_SZ) + o;
        self.wu32(p, v);
    }
    #[inline]
    pub fn pf_size(&self, f: u32) -> u64 {
        self.ru64(rec(f, PKGFILE_SZ) + off::PF_SIZE)
    }
    #[inline]
    fn pf_set_size(&mut self, f: u32, v: u64) {
        let p = rec(f, PKGFILE_SZ) + off::PF_SIZE;
        self.wu64(p, v);
    }
    #[inline]
    pub fn pf_mtime(&self, f: u32) -> i64 {
        let o = rec(f, PKGFILE_SZ) + off::PF_MTIME;
        i64::from_le_bytes(self.d()[o..o + 8].try_into().unwrap())
    }
    #[inline]
    fn pf_set_mtime(&mut self, f: u32, v: i64) {
        let o = rec(f, PKGFILE_SZ) + off::PF_MTIME;
        self.dm()[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn pf_flags(&self, f: u32) -> u8 {
        self.ru8(rec(f, PKGFILE_SZ) + off::PF_FLAGS)
    }
    #[inline]
    fn pf_set_flags(&mut self, f: u32, v: u8) {
        let o = rec(f, PKGFILE_SZ) + off::PF_FLAGS;
        self.wu8(o, v);
    }
    #[inline]
    pub fn pf_next(&self, f: u32) -> u32 {
        self.pf_field(f, off::PF_NEXT)
    }
    #[inline]
    pub fn pf_id(&self, f: u32) -> u32 {
        self.pf_field(f, off::PF_ID)
    }
    #[inline]
    pub fn pf_file_name(&self, f: u32) -> String {
        self.view_string(self.pf_field(f, off::PF_FILE))
    }
    #[inline]
    pub fn pf_release(&self, f: u32) -> u32 {
        self.pf_field(f, off::PF_RELEASE)
    }
    #[inline]
    pub fn pf_component(&self, f: u32) -> String {
        self.view_string(self.pf_field(f, off::PF_COMPONENT))
    }
    #[inline]
    pub fn pf_arch(&self, f: u32) -> String {
        self.view_string(self.pf_field(f, off::PF_ARCH))
    }
    #[inline]
    pub fn pf_index_type(&self, f: u32) -> String {
        self.view_string(self.pf_field(f, off::PF_INDEX_TYPE))
    }

    // VerFile / DescFile
    #[inline]
    pub fn vf_field(&self, v: u32, o: usize) -> u32 {
        self.ru32(rec(v, VERFILE_SZ) + o)
    }
    #[inline]
    pub fn vf_next(&self, v: u32) -> u32 {
        self.vf_field(v, off::VF_NEXT)
    }
    #[inline]
    pub fn vf_offset(&self, v: u32) -> u64 {
        self.ru64(rec(v, VERFILE_SZ) + off::VF_OFFSET)
    }
    #[inline]
    pub fn vf_file(&self, v: u32) -> u32 {
        self.vf_field(v, off::VF_FILE)
    }
    #[inline]
    pub fn df_field(&self, v: u32, o: usize) -> u32 {
        self.ru32(rec(v, DESCFILE_SZ) + o)
    }
    #[inline]
    pub fn df_next(&self, v: u32) -> u32 {
        self.df_field(v, off::VF_NEXT)
    }
    #[inline]
    pub fn df_offset(&self, v: u32) -> u64 {
        self.ru64(rec(v, DESCFILE_SZ) + off::VF_OFFSET)
    }
    #[inline]
    pub fn df_file(&self, v: u32) -> u32 {
        self.df_field(v, off::VF_FILE)
    }

    // SourceVersion
    #[inline]
    pub fn sv_field(&self, s: u32, o: usize) -> u32 {
        self.ru32(rec(s, SRCVER_SZ) + o)
    }
    #[inline]
    pub fn sv_ver_str(&self, s: u32) -> String {
        self.view_string(self.sv_field(s, off::SV_VER_STR))
    }
    #[inline]
    pub fn sv_group(&self, s: u32) -> u32 {
        self.sv_field(s, off::SV_GROUP)
    }

    // Version
    #[inline]
    pub fn ver_field(&self, v: u32, o: usize) -> u32 {
        self.ru32(rec(v, VER_SZ) + o)
    }
    #[inline]
    pub fn ver_set(&mut self, v: u32, o: usize, x: u32) {
        let p = rec(v, VER_SZ) + o;
        self.wu32(p, x);
    }
    #[inline]
    pub fn ver_u64(&self, v: u32, o: usize) -> u64 {
        self.ru64(rec(v, VER_SZ) + o)
    }
    #[inline]
    pub fn ver_set_u64(&mut self, v: u32, o: usize, x: u64) {
        let p = rec(v, VER_SZ) + o;
        self.wu64(p, x);
    }
    #[inline]
    pub fn ver_u8(&self, v: u32, o: usize) -> u8 {
        self.ru8(rec(v, VER_SZ) + o)
    }
    #[inline]
    pub fn ver_set_u8(&mut self, v: u32, o: usize, x: u8) {
        let p = rec(v, VER_SZ) + o;
        self.wu8(p, x);
    }
    #[inline]
    pub fn ver_str(&self, v: u32) -> String {
        self.view_string(self.ver_field(v, off::VER_VER_STR))
    }
    #[inline]
    pub fn ver_section(&self, v: u32) -> String {
        self.view_string(self.ver_field(v, off::VER_SECTION))
    }
    #[inline]
    pub fn ver_multiarch(&self, v: u32) -> u8 {
        self.ver_u8(v, off::VER_MULTIARCH)
    }
    #[inline]
    pub fn ver_id(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_ID)
    }
    #[inline]
    pub fn ver_hash(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_HASH)
    }
    #[inline]
    pub fn ver_next(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_NEXT)
    }
    #[inline]
    pub fn ver_depends(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_DEPENDS)
    }
    #[inline]
    pub fn ver_parent_pkg(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_PARENT_PKG)
    }
    #[inline]
    pub fn ver_provides(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_PROVIDES)
    }
    #[inline]
    pub fn ver_desc_list(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_DESC_LIST)
    }
    #[inline]
    pub fn ver_file_list(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_FILE_LIST)
    }
    #[inline]
    pub fn ver_size(&self, v: u32) -> u64 {
        self.ver_u64(v, off::VER_SIZE)
    }
    #[inline]
    pub fn ver_inst_size(&self, v: u32) -> u64 {
        self.ver_u64(v, off::VER_INST_SIZE)
    }
    #[inline]
    pub fn ver_priority(&self, v: u32) -> u8 {
        self.ver_u8(v, off::VER_PRIORITY)
    }
    #[inline]
    pub fn ver_next_in_source(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_NEXT_IN_SOURCE)
    }
    #[inline]
    pub fn ver_source_version(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_SOURCE_VERSION)
    }
    #[inline]
    pub fn ver_extra(&self, v: u32) -> usize {
        rec(self.ver_field(v, off::VER_D), EXTRA_SZ)
    }
    /// `Ver.Arch()` — "all" when MultiArch&All else parent pkg arch.
    #[inline]
    pub fn ver_arch(&self, v: u32) -> String {
        if self.ver_multiarch(v) & cache::ver_ma::ALL != 0 {
            return "all".to_string();
        }
        let p = self.ver_parent_pkg(v);
        if p == 0 {
            return String::new();
        }
        self.pkg_arch(p)
    }
    /// `Ver.ArchVariant()`.
    #[inline]
    pub fn ver_arch_variant(&self, v: u32) -> String {
        let item = self.ru32(self.ver_extra(v) + off::EXTRA_ARCH_VARIANT);
        if item == 0 {
            return String::new();
        }
        self.view_string(item)
    }
    /// `Ver.PhasedUpdatePercentage()`.
    #[inline]
    pub fn ver_phased(&self, v: u32) -> u8 {
        self.ru8(self.ver_extra(v) + off::EXTRA_PHASED)
    }

    // Description
    #[inline]
    pub fn desc_field(&self, d: u32, o: usize) -> u32 {
        self.ru32(rec(d, DESC_SZ) + o)
    }
    #[inline]
    pub fn desc_lang(&self, d: u32) -> String {
        self.view_string(self.desc_field(d, off::DESC_LANG))
    }
    #[inline]
    pub fn desc_md5(&self, d: u32) -> String {
        self.view_string(self.desc_field(d, off::DESC_MD5))
    }
    #[inline]
    pub fn desc_next(&self, d: u32) -> u32 {
        self.desc_field(d, off::DESC_NEXT)
    }
    #[inline]
    pub fn desc_file_list(&self, d: u32) -> u32 {
        self.desc_field(d, off::DESC_FILE_LIST)
    }
    #[inline]
    pub fn desc_parent_pkg(&self, d: u32) -> u32 {
        self.desc_field(d, off::DESC_PARENT_PKG)
    }

    // Dependency / DependencyData
    #[inline]
    pub fn dep_field(&self, d: u32, o: usize) -> u32 {
        self.ru32(rec(d, DEP_SZ) + o)
    }
    #[inline]
    pub fn dep_data(&self, d: u32) -> u32 {
        self.dep_field(d, off::DEP_DATA)
    }
    #[inline]
    pub fn dep_parent_ver(&self, d: u32) -> u32 {
        self.dep_field(d, off::DEP_PARENT_VER)
    }
    #[inline]
    pub fn dep_next_rev(&self, d: u32) -> u32 {
        self.dep_field(d, off::DEP_NEXT_REV)
    }
    #[inline]
    pub fn dep_next_depends(&self, d: u32) -> u32 {
        self.dep_field(d, off::DEP_NEXT)
    }
    #[inline]
    pub fn dep_id(&self, d: u32) -> u32 {
        self.dep_field(d, off::DEP_ID)
    }
    #[inline]
    pub fn depd_field(&self, d: u32, o: usize) -> u32 {
        self.ru32(rec(d, DEPDATA_SZ) + o)
    }
    #[inline]
    pub fn depd_version(&self, d: u32) -> u32 {
        self.depd_field(d, off::DD_VERSION)
    }
    #[inline]
    pub fn depd_package(&self, d: u32) -> u32 {
        self.depd_field(d, off::DD_PACKAGE)
    }
    #[inline]
    pub fn depd_type(&self, d: u32) -> u8 {
        self.ru8(rec(d, DEPDATA_SZ) + off::DD_TYPE)
    }
    #[inline]
    pub fn depd_op(&self, d: u32) -> u8 {
        self.ru8(rec(d, DEPDATA_SZ) + off::DD_COMPARE_OP)
    }
    #[inline]
    pub fn depd_next_data(&self, d: u32) -> u32 {
        self.depd_field(d, off::DD_NEXT_DATA)
    }

    // Provides
    #[inline]
    pub fn prv_field(&self, p: u32, o: usize) -> u32 {
        self.ru32(rec(p, PRV_SZ) + o)
    }
    #[inline]
    pub fn prv_parent_pkg(&self, p: u32) -> u32 {
        self.prv_field(p, off::PRV_PARENT_PKG)
    }
    #[inline]
    pub fn prv_version(&self, p: u32) -> u32 {
        self.prv_field(p, off::PRV_VERSION)
    }
    #[inline]
    pub fn prv_provide_version(&self, p: u32) -> u32 {
        self.prv_field(p, off::PRV_PROVIDE_VERSION)
    }
    #[inline]
    pub fn prv_flags(&self, p: u32) -> u8 {
        self.ru8(rec(p, PRV_SZ) + off::PRV_FLAGS)
    }
    #[inline]
    pub fn prv_next_provides(&self, p: u32) -> u32 {
        self.prv_field(p, off::PRV_NEXT_PROVIDES)
    }
    #[inline]
    pub fn prv_next_pkg_prov(&self, p: u32) -> u32 {
        self.prv_field(p, off::PRV_NEXT_PKG_PROV)
    }

    // -- iterators ---------------------------------------------------------

    /// `pkgCache::GrpIterator::FindPkg(Arch)`.
    pub fn grp_find_pkg(&self, g: u32, arch: &str) -> u32 {
        if g == 0 || self.grp_first_pkg(g) == 0 {
            return 0;
        }
        // "any" returns the first package
        if arch == "any" {
            return self.grp_first_pkg(g);
        }
        let arch = if arch == "native" || arch == "all" {
            self.native_arch()
        } else {
            arch.to_string()
        };
        let mut p = self.grp_first_pkg(g);
        loop {
            if self.pkg_arch(p) == arch {
                return p;
            }
            if self.grp_last_pkg(g) == p {
                break;
            }
            p = self.pkg_next_package(p);
            if p == 0 {
                break;
            }
        }
        0
    }

    /// `GrpIterator::NextPkg` — next package in group or 0.
    pub fn grp_next_pkg(&self, g: u32, last_pkg: u32) -> u32 {
        if g == 0 || self.grp_first_pkg(g) == 0 || last_pkg == 0 {
            return 0;
        }
        if self.grp_last_pkg(g) == last_pkg {
            return 0;
        }
        self.pkg_next_package(last_pkg)
    }

    /// First package of a group (`Grp.PackageList()`).
    #[inline]
    pub fn grp_package_list(&self, g: u32) -> u32 {
        if g == 0 {
            0
        } else {
            self.grp_first_pkg(g)
        }
    }

    /// `pkgCache::GrpIterator::FindPreferredPkg(false)` —
    /// `PreferNonVirtual == false` drops the VersionList requirement.
    pub fn grp_find_preferred_pkg(&self, g: u32) -> u32 {
        let ok = |p: u32| p != 0;
        let mut p = self.grp_find_pkg(g, "native");
        if ok(p) {
            return p;
        }
        for a in crate::util::get_architectures(&self.cfg) {
            p = self.grp_find_pkg(g, &a);
            if ok(p) {
                return p;
            }
        }
        for a in self
            .cfg
            .find_vector("APT::BarbarianArchitectures", "", true)
        {
            p = self.grp_find_pkg(g, &a);
            if ok(p) {
                return p;
            }
        }
        p = self.grp_find_pkg(g, "none");
        if ok(p) {
            return p;
        }
        // the "rest" — first package of the group
        self.grp_package_list(g)
    }

    /// `pkgCacheGenerator::GetCurFile`.
    #[inline]
    pub fn cur_file_idx(&self) -> u32 {
        self.cur_file
    }
    /// `pkgCacheGenerator::GetCurRlsFile`.
    #[inline]
    pub fn cur_rls_file_idx(&self) -> u32 {
        self.cur_rls_file
    }
    /// Store IMS (Size/mtime) on the current ReleaseFile —
    /// `debReleaseIndex::Merge`'s `File->Size = st_size` step.
    pub fn set_cur_rls_ims(&mut self, size: u64, mtime: i64) {
        let r = self.cur_rls_file;
        if r != 0 {
            self.rls_set_size(r, size);
            self.rls_set_mtime(r, mtime);
        }
    }
    /// Store IMS (Size/mtime) on the current PackageFile —
    /// `pkgDebianIndexFile::Merge`'s `File->Size = Pkg.FileSize()` step.
    pub fn set_cur_file_ims(&mut self, size: u64, mtime: i64) {
        let f = self.cur_file;
        if f != 0 {
            self.pf_set_size(f, size);
            self.pf_set_mtime(f, mtime);
        }
    }
    /// `pkgCacheGenerator::PkgFileName`.
    #[inline]
    pub fn pkg_file_name(&self) -> &str {
        &self.pkg_name_str
    }
    /// `pkgCacheGenerator::RlsFileName`.
    #[inline]
    pub fn rls_file_name(&self) -> &str {
        &self.rls_name
    }

    /// `pkgCache::FindGrp`.
    pub fn find_grp(&self, name: &str) -> u32 {
        if name.is_empty() {
            return 0;
        }
        let mut g = self.grp_hash(self.s_hash(name));
        while g != 0 {
            let gname = self.grp_name(g);
            // StringViewCompareFast: len diff else memcmp
            match name.len().cmp(&gname.len()).then_with(|| name.cmp(&gname)) {
                std::cmp::Ordering::Equal => return g,
                std::cmp::Ordering::Less => break,
                std::cmp::Ordering::Greater => {}
            }
            g = self.grp_next(g);
        }
        0
    }

    /// `pkgCache::FindPkg(Name)` — splits "name:arch".
    pub fn find_pkg(&self, name: &str) -> u32 {
        match name.rfind(':') {
            None => self.find_pkg_arch(name, "native"),
            Some(found) => {
                let arch = &name[found + 1..];
                if arch == "any" {
                    return self.find_pkg_arch(name, "any");
                }
                self.find_pkg_arch(&name[..found], arch)
            }
        }
    }

    /// `pkgCache::FindPkg(Name, Arch)`.
    pub fn find_pkg_arch(&self, name: &str, arch: &str) -> u32 {
        let g = self.find_grp(name);
        if g == 0 {
            return 0;
        }
        self.grp_find_pkg(g, arch)
    }

    /// `Cache.NativeArch()`.
    pub fn native_arch(&self) -> String {
        self.view_string(self.architecture())
    }

    /// `PkgIterator::FullName(false)` — "name:arch".
    pub fn pkg_full_name(&self, p: u32) -> String {
        let mut s = self.pkg_name(p);
        s.push(':');
        s.push_str(&self.pkg_arch(p));
        s
    }

    /// PackageFile / ReleaseFile list walks.
    #[inline]
    pub fn file_list_head(&self) -> u32 {
        self.file_list()
    }
    #[inline]
    pub fn rls_list_head(&self) -> u32 {
        self.rls_file_list()
    }

    /// `pkgCache::FileBegin`..`FileEnd` — all PackageFile element indices.
    pub fn pkg_files(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let mut f = self.file_list();
        while f != 0 {
            out.push(f);
            f = self.pf_next(f);
        }
        out
    }

    // -- pkgCacheGenerator driver surface ----------------------------------

    /// `pkgCacheGenerator(pMap, Prog)` — wrap an existing map image
    /// (the `loadBackMMapFromFile` path) or an empty one.
    pub fn with_map(cfg: Config, map: DynamicMmap) -> Gen {
        Gen {
            map,
            cfg,
            cur_rls_file: 0,
            cur_file: 0,
            rls_name: String::new(),
            pkg_name_str: String::new(),
            include: HashSet::new(),
            exclude: HashSet::new(),
            str_mixed: HashMap::new(),
            str_versions: HashMap::new(),
            str_sections: HashMap::new(),
            version_extra: Vec::new(),
        }
    }

    /// `pkgCacheGenerator()` over a fresh anonymous map —
    /// `MakeStatusCache`'s `CreateDynamicMMap(NULL, 0)`.
    pub fn new(cfg: Config) -> Gen {
        Self::with_map(cfg, DynamicMmap::new(0))
    }

    /// Consume the generator, returning the map image
    /// (`*OutMap = Map.release()`).
    pub fn into_map(self) -> DynamicMmap {
        self.map
    }

    /// `Map->Data()`/`Map->Size()` for `writeBackMMapToFile`.
    pub fn map_data(&self) -> &[u8] {
        self.map.data()
    }
    pub fn map_size(&self) -> u64 {
        self.map.size()
    }

    /// `Header.Pools` live inside the map image upstream
    /// (`UsePools(Header.Pools, …)` aliases them); our allocator keeps a
    /// side array, so the header copy must be refreshed before write-back.
    pub fn sync_pools(&mut self) {
        for i in 0..crate::mmap::POOL_COUNT {
            let base = hdr::POOLS + i * 24;
            let p = self.map.pools()[i];
            self.wu64(base, p.item_size);
            self.wu64(base + 8, p.start);
            self.wu64(base + 16, p.count);
        }
    }

    /// `HeaderP->Dirty = v`.
    pub fn set_header_dirty(&mut self, v: bool) {
        self.set_dirty(v);
    }

    /// `HeaderP->CacheFileSize = CacheHash()`.
    pub fn set_header_cache_file_size(&mut self) {
        let h = cache::cache_hash(self.map.data(), crate::PACKAGE_VERSION);
        self.set_cache_file_size(h);
    }

    /// `Cache.CacheHash()` over the current image.
    pub fn cache_hash(&self) -> u32 {
        cache::cache_hash(self.map.data(), crate::PACKAGE_VERSION)
    }

    /// `pkgCache::ReMap(Errorchecks=true)` on the in-memory image —
    /// queues the upstream error text on failure but never aborts
    /// (upstream ignores ReMap's return value in `Start`).
    fn remap_validate(&self) {
        if let Err(e) = cache::decode_bytes(self.map.data(), &self.cfg) {
            match e {
                cache::CacheError::Invalid(msg) => crate::err::error(msg),
                cache::CacheError::Io(msg) => crate::err::error(msg),
            }
        }
    }

    // -- allocation + strings ----------------------------------------------

    /// `AllocateInMap<T>` — returns element index.
    fn alloc(&mut self, sz: usize) -> u32 {
        self.map.allocate(sz as u64) as u32
    }

    /// `WriteStringInMap` — raw string write (no dedup).
    fn write_string_raw(&mut self, s: &[u8]) -> u32 {
        self.map.write_string(s) as u32
    }

    /// `StoreString(type, bytes)` — dedup per string type.
    pub fn store_string(&mut self, ty: StringType, s: &[u8]) -> u32 {
        let found = {
            let set = match ty {
                StringType::Mixed => &self.str_mixed,
                StringType::VersionNumber => &self.str_versions,
                StringType::Section => &self.str_sections,
            };
            set.get(s).copied()
        };
        if let Some(item) = found {
            return item;
        }
        let idx = self.write_string_raw(s);
        let set = match ty {
            StringType::Mixed => &mut self.str_mixed,
            StringType::VersionNumber => &mut self.str_versions,
            StringType::Section => &mut self.str_sections,
        };
        set.insert(s.to_vec(), idx);
        idx
    }

    /// `StoreString` for &str.
    pub fn store_str(&mut self, ty: StringType, s: &str) -> u32 {
        self.store_string(ty, s.as_bytes())
    }

    /// `WriteStringInMap(String)` — str variant.
    pub fn write_string_in_map(&mut self, s: &str) -> u32 {
        self.write_string_raw(s.as_bytes())
    }
}

/// `pkgCacheGenerator::StringType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringType {
    Mixed,
    VersionNumber,
    Section,
}

// Silence unused-warning helpers kept for port completeness.
#[allow(dead_code)]
impl Gen {
    pub fn _unused(&self) {
        let _ = self.grp_versions_in_src(0);
        let _ = self.pkg_id(0);
        let _ = self.pf_component(0);
        let _ = self.pf_arch(0);
        let _ = self.pf_index_type(0);
        let _ = self.pf_release(0);
        let _ = self.ver_section(0);
        let _ = self.ver_size(0);
        let _ = self.ver_inst_size(0);
        let _ = self.ver_priority(0);
        let _ = self.ver_next_in_source(0);
        let _ = self.ver_phased(0);
        let _ = self.sv_ver_str(0);
        let _ = self.sv_group(0);
        let _ = self.dep_id(0);
        let _ = self.rls_size(0);
        let _ = self.rls_mtime(0);
        let _ = self.rls_flags(0);
        let _ = self.rls_next(0);
        let _ = self.rls_id(0);

        let _ = self.pf_size(0);
        let _ = self.pf_mtime(0);
        let _ = self.pf_flags(0);
        let _ = self.pf_next(0);
        let _ = self.pf_id(0);

        let _ = self.vf_offset(0);
        let _ = self.vf_file(0);
        let _ = self.df_offset(0);
        let _ = self.df_file(0);
        let _ = self.ver_extra(0);
        let _ = self.pkg_flags(0);
        let _ = self.pkg_field8(0, 0);
    }
}

// ---------------------------------------------------------------------------
// Field writers (u32 unless noted)
// ---------------------------------------------------------------------------

macro_rules! rec_set {
    ($name:ident, $sz:expr, $offmod:expr) => {
        #[allow(dead_code)]
        impl Gen {
            #[inline]
            fn $name(&mut self, idx: u32, field: usize, v: u32) {
                let o = rec(idx, $sz) + field;
                self.wu32(o, v);
            }
        }
    };
}
rec_set!(grp_w, GRP_SZ, ());
rec_set!(pkg_w, PKG_SZ, ());
rec_set!(rls_w, RLS_SZ, ());
rec_set!(pf_w, PKGFILE_SZ, ());
rec_set!(vf_w, VERFILE_SZ, ());
rec_set!(df_w, DESCFILE_SZ, ());
rec_set!(sv_w, SRCVER_SZ, ());
rec_set!(ver_w, VER_SZ, ());
rec_set!(desc_w, DESC_SZ, ());
rec_set!(dep_w, DEP_SZ, ());
rec_set!(depd_w, DEPDATA_SZ, ());
rec_set!(prv_w, PRV_SZ, ());

#[allow(dead_code)]
impl Gen {
    #[inline]
    pub fn pkg_w8(&mut self, idx: u32, field: usize, v: u8) {
        let o = rec(idx, PKG_SZ) + field;
        self.wu8(o, v);
    }
    #[inline]
    pub fn ver_w8(&mut self, idx: u32, field: usize, v: u8) {
        let o = rec(idx, VER_SZ) + field;
        self.wu8(o, v);
    }
    #[inline]
    pub fn ver_w64(&mut self, idx: u32, field: usize, v: u64) {
        let o = rec(idx, VER_SZ) + field;
        self.wu64(o, v);
    }
    #[inline]
    pub fn depd_w8(&mut self, idx: u32, field: usize, v: u8) {
        let o = rec(idx, DEPDATA_SZ) + field;
        self.wu8(o, v);
    }
    #[inline]
    pub fn prv_w8(&mut self, idx: u32, field: usize, v: u8) {
        let o = rec(idx, PRV_SZ) + field;
        self.wu8(o, v);
    }
    #[inline]
    pub fn df_w64(&mut self, idx: u32, field: usize, v: u64) {
        let o = rec(idx, DESCFILE_SZ) + field;
        self.wu64(o, v);
    }
    #[inline]
    pub fn vf_w64(&mut self, idx: u32, field: usize, v: u64) {
        let o = rec(idx, VERFILE_SZ) + field;
        self.wu64(o, v);
    }
    #[inline]
    pub fn extra_w8(&mut self, extra_idx: u32, field: usize, v: u8) {
        let o = rec(extra_idx, EXTRA_SZ) + field;
        self.wu8(o, v);
    }
    #[inline]
    pub fn extra_w32(&mut self, extra_idx: u32, field: usize, v: u32) {
        let o = rec(extra_idx, EXTRA_SZ) + field;
        self.wu32(o, v);
    }
    #[inline]
    pub fn pkg_w64_unused(&mut self) {}
}

// Convenience field accessors used by the merge code -------------------------

#[allow(dead_code)]
impl Gen {
    // Group
    #[inline]
    pub fn grp_set_name(&mut self, g: u32, v: u32) {
        self.grp_w(g, off::GRP_NAME, v);
    }
    #[inline]
    pub fn grp_set_first_pkg(&mut self, g: u32, v: u32) {
        self.grp_w(g, off::GRP_FIRST_PKG, v);
    }
    #[inline]
    pub fn grp_set_last_pkg(&mut self, g: u32, v: u32) {
        self.grp_w(g, off::GRP_LAST_PKG, v);
    }
    #[inline]
    pub fn grp_set_next(&mut self, g: u32, v: u32) {
        self.grp_w(g, off::GRP_NEXT, v);
    }
    #[inline]
    pub fn grp_set_vers_in_src(&mut self, g: u32, v: u32) {
        self.grp_w(g, off::GRP_VERS_IN_SRC, v);
    }
    #[inline]
    pub fn grp_set_srcver_list(&mut self, g: u32, v: u32) {
        self.grp_w(g, off::GRP_SRCVER_LIST, v);
    }
    #[inline]
    pub fn grp_set_id(&mut self, g: u32, v: u32) {
        self.grp_w(g, off::GRP_ID, v);
    }

    // Package
    #[inline]
    pub fn pkg_set_arch(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_ARCH, v);
    }
    #[inline]
    pub fn pkg_set_ver_list(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_VER_LIST, v);
    }
    #[inline]
    pub fn pkg_set_cur_ver(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_CUR_VER, v);
    }
    #[inline]
    pub fn pkg_set_group(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_GROUP, v);
    }
    #[inline]
    pub fn pkg_set_next(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_NEXT, v);
    }
    #[inline]
    pub fn pkg_set_rev_depends(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_REV_DEPENDS, v);
    }
    #[inline]
    pub fn pkg_set_provides(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_PROVIDES, v);
    }
    #[inline]
    pub fn pkg_set_id(&mut self, p: u32, v: u32) {
        self.pkg_w(p, off::PKG_ID, v);
    }

    // ReleaseFile
    #[inline]
    pub fn rls_set_file(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_FILE, v);
    }
    #[inline]
    pub fn rls_set_archive(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_ARCHIVE, v);
    }
    #[inline]
    pub fn rls_set_codename(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_CODENAME, v);
    }
    #[inline]
    pub fn rls_set_version(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_VERSION, v);
    }
    #[inline]
    pub fn rls_set_origin(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_ORIGIN, v);
    }
    #[inline]
    pub fn rls_set_label(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_LABEL, v);
    }
    #[inline]
    pub fn rls_set_site(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_SITE, v);
    }
    #[inline]
    pub fn rls_set_next(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_NEXT, v);
    }
    #[inline]
    pub fn rls_set_id(&mut self, r: u32, v: u32) {
        self.rls_w(r, off::RLS_ID, v);
    }
    #[inline]
    pub fn rls_flags_val(&self, r: u32) -> u8 {
        self.rls_flags(r)
    }

    // PackageFile
    #[inline]
    pub fn pf_set_file(&mut self, f: u32, v: u32) {
        self.pf_w(f, off::PF_FILE, v);
    }
    #[inline]
    pub fn pf_set_release(&mut self, f: u32, v: u32) {
        self.pf_w(f, off::PF_RELEASE, v);
    }
    #[inline]
    pub fn pf_set_component(&mut self, f: u32, v: u32) {
        self.pf_w(f, off::PF_COMPONENT, v);
    }
    #[inline]
    pub fn pf_set_arch(&mut self, f: u32, v: u32) {
        self.pf_w(f, off::PF_ARCH, v);
    }
    #[inline]
    pub fn pf_set_index_type(&mut self, f: u32, v: u32) {
        self.pf_w(f, off::PF_INDEX_TYPE, v);
    }
    #[inline]
    pub fn pf_set_next(&mut self, f: u32, v: u32) {
        self.pf_w(f, off::PF_NEXT, v);
    }
    #[inline]
    pub fn pf_set_id(&mut self, f: u32, v: u32) {
        self.pf_w(f, off::PF_ID, v);
    }

    // VerFile / DescFile
    #[inline]
    pub fn vf_set_file(&mut self, v: u32, x: u32) {
        self.vf_w(v, off::VF_FILE, x);
    }
    #[inline]
    pub fn vf_set_next(&mut self, v: u32, x: u32) {
        self.vf_w(v, off::VF_NEXT, x);
    }
    #[inline]
    pub fn vf_set_offset(&mut self, v: u32, x: u64) {
        self.vf_w64(v, off::VF_OFFSET, x);
    }
    #[inline]
    pub fn df_set_file(&mut self, v: u32, x: u32) {
        self.df_w(v, off::VF_FILE, x);
    }
    #[inline]
    pub fn df_set_next(&mut self, v: u32, x: u32) {
        self.df_w(v, off::VF_NEXT, x);
    }
    #[inline]
    pub fn df_set_offset(&mut self, v: u32, x: u64) {
        self.df_w64(v, off::VF_OFFSET, x);
    }

    // SourceVersion
    #[inline]
    pub fn sv_set_id(&mut self, s: u32, v: u32) {
        self.sv_w(s, off::SV_ID, v);
    }
    #[inline]
    pub fn sv_set_group(&mut self, s: u32, v: u32) {
        self.sv_w(s, off::SV_GROUP, v);
    }
    #[inline]
    pub fn sv_set_ver_str(&mut self, s: u32, v: u32) {
        self.sv_w(s, off::SV_VER_STR, v);
    }
    #[inline]
    pub fn sv_set_ver_list(&mut self, s: u32, v: u32) {
        self.sv_w(s, off::SV_VER_LIST, v);
    }

    // Version
    #[inline]
    pub fn ver_set_ver_str(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_VER_STR, x);
    }
    #[inline]
    pub fn ver_set_section(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_SECTION, x);
    }
    #[inline]
    pub fn ver_set_source_version(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_SOURCE_VERSION, x);
    }
    #[inline]
    pub fn ver_set_next_in_srcver(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_NEXT_IN_SRCVER, x);
    }
    #[inline]
    pub fn ver_set_multiarch(&mut self, v: u32, x: u8) {
        self.ver_w8(v, off::VER_MULTIARCH, x);
    }
    #[inline]
    pub fn ver_set_file_list(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_FILE_LIST, x);
    }
    #[inline]
    pub fn ver_set_next(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_NEXT, x);
    }
    #[inline]
    pub fn ver_set_desc_list(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_DESC_LIST, x);
    }
    #[inline]
    pub fn ver_set_depends(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_DEPENDS, x);
    }
    #[inline]
    pub fn ver_set_parent_pkg(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_PARENT_PKG, x);
    }
    #[inline]
    pub fn ver_set_provides(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_PROVIDES, x);
    }
    #[inline]
    pub fn ver_set_size(&mut self, v: u32, x: u64) {
        self.ver_w64(v, off::VER_SIZE, x);
    }
    #[inline]
    pub fn ver_set_inst_size(&mut self, v: u32, x: u64) {
        self.ver_w64(v, off::VER_INST_SIZE, x);
    }
    #[inline]
    pub fn ver_set_hash(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_HASH, x);
    }
    #[inline]
    pub fn ver_set_id(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_ID, x);
    }
    #[inline]
    pub fn ver_set_priority(&mut self, v: u32, x: u8) {
        self.ver_w8(v, off::VER_PRIORITY, x);
    }
    #[inline]
    pub fn ver_set_next_in_source(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_NEXT_IN_SOURCE, x);
    }
    #[inline]
    pub fn ver_set_d(&mut self, v: u32, x: u32) {
        self.ver_w(v, off::VER_D, x);
    }
    #[inline]
    pub fn ver_set_phased(&mut self, v: u32, pct: u8) {
        let d = self.ver_field(v, off::VER_D);
        let o = rec(d, EXTRA_SZ) + off::EXTRA_PHASED;
        self.wu8(o, pct);
    }
    #[inline]
    pub fn ver_set_arch_variant(&mut self, v: u32, item: u32) {
        let d = self.ver_field(v, off::VER_D);
        let o = rec(d, EXTRA_SZ) + off::EXTRA_ARCH_VARIANT;
        self.wu32(o, item);
    }

    // Description
    #[inline]
    pub fn desc_set_lang(&mut self, d: u32, v: u32) {
        self.desc_w(d, off::DESC_LANG, v);
    }
    #[inline]
    pub fn desc_set_md5(&mut self, d: u32, v: u32) {
        self.desc_w(d, off::DESC_MD5, v);
    }
    #[inline]
    pub fn desc_set_file_list(&mut self, d: u32, v: u32) {
        self.desc_w(d, off::DESC_FILE_LIST, v);
    }
    #[inline]
    pub fn desc_set_next(&mut self, d: u32, v: u32) {
        self.desc_w(d, off::DESC_NEXT, v);
    }
    #[inline]
    pub fn desc_set_parent_pkg(&mut self, d: u32, v: u32) {
        self.desc_w(d, off::DESC_PARENT_PKG, v);
    }
    #[inline]
    pub fn desc_set_id(&mut self, d: u32, v: u32) {
        self.desc_w(d, off::DESC_ID, v);
    }

    // Dependency / DependencyData
    #[inline]
    pub fn dep_set_data(&mut self, d: u32, v: u32) {
        self.dep_w(d, off::DEP_DATA, v);
    }
    #[inline]
    pub fn dep_set_parent_ver(&mut self, d: u32, v: u32) {
        self.dep_w(d, off::DEP_PARENT_VER, v);
    }
    #[inline]
    pub fn dep_set_next_rev(&mut self, d: u32, v: u32) {
        self.dep_w(d, off::DEP_NEXT_REV, v);
    }
    #[inline]
    pub fn dep_set_next_depends(&mut self, d: u32, v: u32) {
        self.dep_w(d, off::DEP_NEXT, v);
    }
    #[inline]
    pub fn dep_set_id(&mut self, d: u32, v: u32) {
        self.dep_w(d, off::DEP_ID, v);
    }
    #[inline]
    pub fn depd_set_version(&mut self, d: u32, v: u32) {
        self.depd_w(d, off::DD_VERSION, v);
    }
    #[inline]
    pub fn depd_set_package(&mut self, d: u32, v: u32) {
        self.depd_w(d, off::DD_PACKAGE, v);
    }
    #[inline]
    pub fn depd_set_type(&mut self, d: u32, v: u8) {
        self.depd_w8(d, off::DD_TYPE, v);
    }
    #[inline]
    pub fn depd_set_op(&mut self, d: u32, v: u8) {
        self.depd_w8(d, off::DD_COMPARE_OP, v);
    }
    #[inline]
    pub fn depd_set_next_data(&mut self, d: u32, v: u32) {
        self.depd_w(d, off::DD_NEXT_DATA, v);
    }

    // Provides
    #[inline]
    pub fn prv_set_parent_pkg(&mut self, p: u32, v: u32) {
        self.prv_w(p, off::PRV_PARENT_PKG, v);
    }
    #[inline]
    pub fn prv_set_version(&mut self, p: u32, v: u32) {
        self.prv_w(p, off::PRV_VERSION, v);
    }
    #[inline]
    pub fn prv_set_provide_version(&mut self, p: u32, v: u32) {
        self.prv_w(p, off::PRV_PROVIDE_VERSION, v);
    }
    #[inline]
    pub fn prv_set_flags(&mut self, p: u32, v: u8) {
        self.prv_w8(p, off::PRV_FLAGS, v);
    }
    #[inline]
    pub fn prv_set_next_provides(&mut self, p: u32, v: u32) {
        self.prv_w(p, off::PRV_NEXT_PROVIDES, v);
    }
    #[inline]
    pub fn prv_set_next_pkg_prov(&mut self, p: u32, v: u32) {
        self.prv_w(p, off::PRV_NEXT_PKG_PROV, v);
    }
}

// ---------------------------------------------------------------------------
// pkgCacheGenerator — record creation
// ---------------------------------------------------------------------------

#[allow(dead_code)]
impl Gen {
    /// `pkgCacheGenerator::Start` — header + hash tables + version-system
    /// strings on a fresh map, or `pkgCache::ReMap` + `UsePools` on a
    /// map loaded back from an existing cache file.
    /// `arch`/`ver_sys_label` are the apt configuration values.
    pub fn start(&mut self, arch: &str, ver_sys_label: &str) -> Result<(), String> {
        if self.map.size() != 0 {
            // "Map directly from the existing file": ReMap validates
            // the image (errors are queued upstream; Start still
            // returns true), UsePools adopts the header's pool table
            // (done by DynamicMmap::from_image), and the versioning
            // system must match.
            self.remap_validate();
            let vs = self.view_string(self.ver_sys_name());
            if vs != ver_sys_label {
                crate::err::error("Cache has an incompatible versioning system".into());
            }
            self.set_dirty(true);
            return Ok(());
        }
        // RawAllocate(sizeof(Header)) — header occupies [0,736)
        self.map.raw_allocate(HEADER_SZ as u64, 0);
        // UsePools(Header.Pools, 26)
        for i in 0..crate::mmap::POOL_COUNT {
            let base = hdr::POOLS + i * 24;
            let p = self.map.pools()[i];
            self.wu64(base, p.item_size);
            self.wu64(base + 8, p.start);
            self.wu64(base + 16, p.count);
        }
        // placement-new Header
        self.wu32(hdr::SIGNATURE, cache::SIGNATURE);
        self.wu8(hdr::MAJOR, cache::MAJOR);
        self.wu8(hdr::MINOR, cache::MINOR);
        self.wu8(hdr::DIRTY, 0);
        self.wu16(hdr::HEADER_SZ, HEADER_SZ as u16);
        // struct sizes
        let sizes: [u8; 12] = [
            GRP_SZ as u8,
            PKG_SZ as u8,
            RLS_SZ as u8,
            PKGFILE_SZ as u8,
            96, // VersionSz (compat marker)
            SRCVER_SZ as u8,
            DESC_SZ as u8,
            DEP_SZ as u8,
            DEPDATA_SZ as u8,
            PRV_SZ as u8,
            VERFILE_SZ as u8,
            DESCFILE_SZ as u8,
        ];
        self.dm()[hdr::SIZES..hdr::SIZES + 12].copy_from_slice(&sizes);
        // counts already zero
        self.set_release_file_count(0);
        self.set_package_file_count(0);
        // SetHashTableSize(FindI("APT::Cache-HashTableSize", 196613))
        let hts = self.cfg.find_i("APT::Cache-HashTableSize", 196613).max(0) as u32;
        self.set_hash_table_size(hts);
        // make room for the hashtables for packages and groups
        self.map.raw_allocate(2 * hts as u64 * 4, 0);
        // VerSysName
        let vs = self.write_string_in_map(ver_sys_label);
        self.wu32(hdr::VER_SYS_NAME, vs);
        // Architecture
        let arch_item = self.store_str(StringType::Mixed, arch);
        self.wu32(hdr::ARCHITECTURE, arch_item);
        // Architectures — ","-joined + ";"-variants when needed
        let archs = util::get_architectures(&self.cfg);
        let variants = util::get_architecture_variants(&self.cfg, &archs);
        let idx_architectures = if archs.len() > 1 || !variants.is_empty() {
            let mut list = archs.join(",");
            if !variants.is_empty() {
                list.push(';');
                for (i, v) in variants.iter().enumerate() {
                    if i > 0 {
                        list.push(',');
                    }
                    list.push_str(&v.name);
                }
            }
            self.write_string_in_map(&list)
        } else {
            arch_item
        };
        self.wu32(hdr::ARCHITECTURES, idx_architectures);
        // CacheFileSize = CacheHash() — over the image so far
        let h = cache::cache_hash(self.map.data(), crate::PACKAGE_VERSION);
        self.set_cache_file_size(h);
        // Cache.HeaderP->Dirty = true
        self.set_dirty(true);
        Ok(())
    }

    /// `pkgCacheGenerator::NewGroup`.
    pub fn new_group(&mut self, name: &str) -> Result<u32, String> {
        if let g @ 1.. = self.find_grp(name) {
            return Ok(g);
        }
        let group = self.alloc(GRP_SZ);
        if group == 0 {
            return Err("out of memory".into());
        }
        let idx_name = self.write_string_in_map(name);
        if idx_name == 0 {
            return Err("out of memory".into());
        }
        self.grp_set_name(group, idx_name);
        let hash = self.s_hash(name);
        // `insertAt` upstream is a pointer to the link slot — either the
        // bucket head or the predecessor's Next. `prev == 0` → bucket.
        let mut prev = 0u32;
        let mut cur = self.grp_hash(hash);
        while cur != 0 {
            let existing = self.view_string(self.grp_field(cur, off::GRP_NAME));
            // StringViewCompareFast(Name, existing) > 0 → advance
            match name
                .len()
                .cmp(&existing.len())
                .then_with(|| name.cmp(&existing))
            {
                std::cmp::Ordering::Greater => {
                    prev = cur;
                    cur = self.grp_next(cur);
                }
                _ => break,
            }
        }
        self.grp_set_next(group, cur);
        if prev == 0 {
            self.set_grp_hash(hash, group);
        } else {
            self.grp_set_next(prev, group);
        }
        let id = self.group_count();
        self.set_group_count(id + 1);
        self.grp_set_id(group, id);
        Ok(group)
    }

    /// `pkgCacheGenerator::NewPackage`.
    pub fn new_package(&mut self, name: &str, arch: &str) -> Result<u32, String> {
        let grp = self.new_group(name)?;
        if let p @ 1.. = self.grp_find_pkg(grp, arch) {
            return Ok(p);
        }
        let package = self.alloc(PKG_SZ);
        if package == 0 {
            return Err("out of memory".into());
        }
        self.pkg_set_group(package, grp);
        let idx_arch = if arch == "all" {
            self.architecture()
        } else {
            self.store_str(StringType::Mixed, arch)
        };
        if idx_arch == 0 {
            return Err("out of memory".into());
        }
        self.pkg_set_arch(package, idx_arch);
        let id = self.package_count();
        self.set_package_count(id + 1);
        self.pkg_set_id(package, id);

        if self.grp_first_pkg(grp) == 0 {
            self.grp_set_first_pkg(grp, package);
            let hash = self.s_hash(name);
            // Same slot-pointer semantics as NewGroup: `prev == 0`
            // writes the bucket head, else the predecessor's
            // NextPackage.
            let mut prev = 0u32;
            let mut cur = self.pkg_hash(hash);
            while cur != 0 {
                let g = self.pkg_group(cur);
                let gname = self.grp_name(g);
                match name.len().cmp(&gname.len()).then_with(|| name.cmp(&gname)) {
                    std::cmp::Ordering::Greater => {
                        prev = cur;
                        cur = self.pkg_next_package(cur);
                    }
                    _ => break,
                }
            }
            self.pkg_set_next(package, cur);
            if prev == 0 {
                self.set_pkg_hash(hash, package);
            } else {
                self.pkg_set_next(prev, package);
            }
        } else {
            // sibling implicit provides (non-archspecific provides of
            // foreign versions on the preferred package)
            let m = self.grp_find_preferred_pkg(grp);
            if m != 0 {
                let mut prv = self.pkg_provides(m);
                while prv != 0 {
                    if (self.prv_flags(prv) & flag::ARCH_SPECIFIC) == 0 {
                        let ver = self.prv_version(prv);
                        if (self.ver_multiarch(ver) & ver_ma::FOREIGN) != 0
                            && (self.prv_flags(prv) & flag::MULTIARCH_IMPLICIT) == 0
                        {
                            let par = self.pkg_arch(self.ver_parent_pkg(ver));
                            if check_arch(&self.cfg, &par) {
                                let pv = self.prv_provide_version(prv);
                                let fl = self.prv_flags(prv);
                                self.new_provides(ver, package, pv, fl)?;
                            }
                        }
                    }
                    prv = self.prv_next_pkg_prov(prv);
                }
            }
            // let M-A:foreign package siblings provide this package
            let mut p = self.grp_package_list(grp);
            while p != 0 {
                let par = self.pkg_arch(p);
                if check_arch(&self.cfg, &par) {
                    let mut v = self.pkg_version_list(p);
                    while v != 0 {
                        if (self.ver_multiarch(v) & ver_ma::FOREIGN) != 0 {
                            let vs = self.ver_field(v, off::VER_VER_STR);
                            self.new_provides(v, package, vs, flag::MULTIARCH_IMPLICIT)?;
                        }
                        v = self.ver_next(v);
                    }
                }
                p = self.grp_next_pkg(grp, p);
            }
            // negative dependencies of the preferred package's
            // reverse-depends get mirrored onto the new package
            let m = self.grp_find_preferred_pkg(grp);
            if m != 0 {
                let mut dep = self.pkg_rev_depends(m);
                while dep != 0 {
                    let dd = self.dep_data(dep);
                    let op = self.depd_op(dd);
                    let ty = self.depd_type(dd);
                    if (op & (flag::ARCH_SPECIFIC | flag::MULTIARCH_IMPLICIT)) == 0
                        && (ty == dep::BREAKS || ty == dep::CONFLICTS || ty == dep::REPLACES)
                    {
                        let ver = self.dep_parent_ver(dep);
                        let ver_str = self.depd_version(dd);
                        {
                            let mut t = DepTail::default();
                            self.new_depends(package, ver, ver_str, op, ty, &mut t)?;
                        }
                    }
                    dep = self.dep_next_rev(dep);
                }
            }
            // append at end of group package list
            let last = self.grp_last_pkg(grp);
            let last_next = self.pkg_next_package(last);
            self.pkg_set_next(package, last_next);
            self.pkg_set_next(last, package);
        }
        self.grp_set_last_pkg(grp, package);

        // lazy-create foo (of amd64) provides foo:amd64
        if arch == "any" {
            // upstream: `found = Name.rfind(':')`; `substr(found + 1)`
            // wraps npos+1 → 0, so a name without ':' yields
            // ArchA == NameA == the whole name (e.g. "$kernel").
            let found = name.rfind(':').unwrap_or(usize::MAX);
            let arch_a = if found == usize::MAX {
                name
            } else {
                &name[found + 1..]
            };
            if arch_a != "any" {
                {
                    let name_a = if found == usize::MAX {
                        name
                    } else {
                        &name[..found]
                    };
                    let mut pkg_a = self.find_pkg_arch(name_a, arch_a);
                    if pkg_a == 0 {
                        pkg_a = self.new_package(name_a, arch_a)?;
                    }
                    // upstream Fatals when still missing — can't happen
                    let mut prv = self.pkg_provides(pkg_a);
                    while prv != 0 {
                        if (self.prv_flags(prv) & flag::MULTIARCH_IMPLICIT) == 0 {
                            let v = self.prv_version(prv);
                            if arch_a == self.pkg_arch(self.ver_parent_pkg(v)) {
                                let pv = self.prv_provide_version(prv);
                                self.new_provides(
                                    v,
                                    package,
                                    pv,
                                    flag::MULTIARCH_IMPLICIT | flag::ARCH_SPECIFIC,
                                )?;
                            }
                        }
                        prv = self.prv_next_pkg_prov(prv);
                    }
                    let mut v = self.pkg_version_list(pkg_a);
                    while v != 0 {
                        let vs = self.ver_field(v, off::VER_VER_STR);
                        self.new_provides(
                            v,
                            package,
                            vs,
                            flag::MULTIARCH_IMPLICIT | flag::ARCH_SPECIFIC,
                        )?;
                        v = self.ver_next(v);
                    }
                }
            }
        }
        Ok(package)
    }

    /// `pkgCacheGenerator::AddImplicitDepends(G,P,V)`.
    fn add_implicit_depends_grp(&mut self, g: u32, p: u32, v: u32) -> Result<(), String> {
        let arch = self.pkg_arch(p);
        let co_install = (self.ver_multiarch(v) & ver_ma::SAME) != 0;
        let ver_str_idx = self.ver_field(v, off::VER_VER_STR);
        let mut dep_tail = DepTail::default();
        let mut d = self.grp_package_list(g);
        while d != 0 {
            if arch == self.pkg_arch(d) || self.pkg_version_list(d) == 0 {
                d = self.grp_next_pkg(g, d);
                continue;
            }
            if co_install {
                self.new_depends(
                    d,
                    v,
                    ver_str_idx,
                    dep::LESS | dep::MULTIARCH_IMPLICIT,
                    dep::REPLACES,
                    &mut dep_tail,
                )?;
                self.new_depends(
                    d,
                    v,
                    ver_str_idx,
                    dep::NOT_EQUAL | dep::MULTIARCH_IMPLICIT,
                    dep::BREAKS,
                    &mut dep_tail,
                )?;
            } else {
                self.new_depends(
                    d,
                    v,
                    0,
                    dep::NO_OP | dep::MULTIARCH_IMPLICIT,
                    dep::CONFLICTS,
                    &mut dep_tail,
                )?;
            }
            d = self.grp_next_pkg(g, d);
        }
        Ok(())
    }

    /// `pkgCacheGenerator::AddImplicitDepends(V,D)`.
    fn add_implicit_depends_ver(&mut self, v: u32, d: u32) -> Result<(), String> {
        let co_install = (self.ver_multiarch(v) & ver_ma::SAME) != 0;
        let mut dep_tail = DepTail::default();
        if co_install {
            let ver_str_idx = self.ver_field(v, off::VER_VER_STR);
            self.new_depends(
                d,
                v,
                ver_str_idx,
                dep::LESS | dep::MULTIARCH_IMPLICIT,
                dep::REPLACES,
                &mut dep_tail,
            )?;
            self.new_depends(
                d,
                v,
                ver_str_idx,
                dep::NOT_EQUAL | dep::MULTIARCH_IMPLICIT,
                dep::BREAKS,
                &mut dep_tail,
            )?;
        } else {
            self.new_depends(
                d,
                v,
                0,
                dep::NO_OP | dep::MULTIARCH_IMPLICIT,
                dep::CONFLICTS,
                &mut dep_tail,
            )?;
        }
        Ok(())
    }

    /// `pkgCacheGenerator::NewVersion` — returns the new Version
    /// element index (0 on failure).
    fn new_version(
        &mut self,
        ver_str: &str,
        parent_pkg: u32,
        hash: u32,
        next: u32,
    ) -> Result<u32, String> {
        let version = self.alloc(VER_SZ);
        if version == 0 {
            return Err("out of memory".into());
        }
        let d = self.alloc(EXTRA_SZ);
        self.ver_set_d(version, d);
        self.ver_set_phased(version, 100);
        let source_version = self.alloc(SRCVER_SZ);
        self.ver_set_source_version(version, source_version);
        let sv_id = self.source_version_count();
        self.set_source_version_count(sv_id + 1);
        self.sv_set_id(source_version, sv_id);
        if source_version == 0 {
            return Err("out of memory".into());
        }
        self.ver_set_next(version, next);
        self.ver_set_parent_pkg(version, parent_pkg);
        self.ver_set_hash(version, hash);
        let id = self.version_count();
        self.set_version_count(id + 1);
        self.ver_set_id(version, id);
        // VersionExtra side table
        if self.version_extra.len() <= id as usize {
            self.version_extra.resize(id as usize + 1, [0; 64]);
        }
        // reuse VerStr from another package in the same group
        let pkg = parent_pkg;
        let grp = self.pkg_group(pkg);
        let mut found = 0u32;
        let mut p = self.grp_package_list(grp);
        'outer: while p != 0 {
            if p != pkg {
                let mut v = self.pkg_version_list(p);
                while v != 0 {
                    let vs = self.ver_str(v);
                    if vs == ver_str {
                        found = self.ver_field(v, off::VER_VER_STR);
                        break 'outer;
                    } else if vs.as_str() < ver_str {
                        break;
                    }
                    v = self.ver_next(v);
                }
            }
            p = self.grp_next_pkg(grp, p);
        }
        if found != 0 {
            self.ver_set_ver_str(version, found);
            return Ok(version);
        }
        let idx = self.store_str(StringType::VersionNumber, ver_str);
        if idx == 0 {
            return Err("out of memory".into());
        }
        self.ver_set_ver_str(version, idx);
        Ok(version)
    }

    /// `pkgCacheGenerator::NewFileVer`.
    fn new_file_ver(&mut self, ver: u32, offset: u64, size: u64) -> Result<(), String> {
        if self.cur_file == 0 {
            return Ok(());
        }
        let vf = self.alloc(VERFILE_SZ);
        if vf == 0 {
            return Err("out of memory".into());
        }
        self.vf_set_file(vf, self.cur_file);
        // link at END of Ver->FileList
        let mut last = self.ver_field(ver, off::VER_FILE_LIST);
        let mut cur = last;
        while cur != 0 {
            last = cur;
            cur = self.vf_next(cur);
        }
        if last == 0 {
            self.ver_set_file_list(ver, vf);
        } else {
            self.vf_set_next(last, vf);
        }
        self.vf_set_next(vf, 0);
        self.vf_set_offset(vf, offset);
        if self.ru64(hdr::MAX_VER_FILE_SIZE) < size {
            self.wu64(hdr::MAX_VER_FILE_SIZE, size);
        }
        let c = self.ru32(hdr::VER_FILE_COUNT);
        self.wu32(hdr::VER_FILE_COUNT, c + 1);
        Ok(())
    }

    /// `pkgCacheGenerator::NewFileDesc`.
    fn new_file_desc(&mut self, desc: u32, offset: u64, size: u64) -> Result<(), String> {
        if self.cur_file == 0 {
            return Ok(());
        }
        // dedup by (File, Offset) in Desc->FileList
        let mut df = self.desc_field(desc, off::DESC_FILE_LIST);
        while df != 0 {
            if self.df_field(df, off::VF_FILE) == self.cur_file && self.df_offset(df) == offset {
                return Ok(());
            }
            df = self.df_next(df);
        }
        let ndf = self.alloc(DESCFILE_SZ);
        if ndf == 0 {
            return Err("out of memory".into());
        }
        self.df_set_file(ndf, self.cur_file);
        self.df_set_offset(ndf, offset);
        self.df_set_next(ndf, 0);
        if self.desc_field(desc, off::DESC_FILE_LIST) == 0 {
            self.desc_set_file_list(desc, ndf);
        } else {
            let mut last = self.desc_field(desc, off::DESC_FILE_LIST);
            while self.df_next(last) != 0 {
                last = self.df_next(last);
            }
            self.df_set_next(last, ndf);
        }
        if self.ru64(hdr::MAX_DESC_FILE_SIZE) < size {
            self.wu64(hdr::MAX_DESC_FILE_SIZE, size);
        }
        let c = self.ru32(hdr::DESC_FILE_COUNT);
        self.wu32(hdr::DESC_FILE_COUNT, c + 1);
        Ok(())
    }

    /// `pkgCacheGenerator::NewDescription`.
    fn new_description(
        &mut self,
        lang: &str,
        md5sum: &str,
        idx_md5str: u32,
    ) -> Result<u32, String> {
        let desc = self.alloc(DESC_SZ);
        if desc == 0 {
            return Err("out of memory".into());
        }
        let id = self.description_count();
        self.set_description_count(id + 1);
        self.desc_set_id(desc, id);
        let lang_idx = self.store_str(StringType::Mixed, lang);
        if lang_idx == 0 {
            return Err("out of memory".into());
        }
        self.desc_set_lang(desc, lang_idx);
        if idx_md5str != 0 {
            self.desc_set_md5(desc, idx_md5str);
        } else {
            let m = self.write_string_in_map(md5sum);
            if m == 0 {
                return Err("out of memory".into());
            }
            self.desc_set_md5(desc, m);
        }
        Ok(desc)
    }

    /// `findDescription` — the Description with `cur_md5`+`cur_lang`
    /// in the chain headed by `desc`, or 0. Mirrors the upstream walk:
    /// the head's md5 must equal `cur_md5`, then scan for the language.
    fn find_description(&self, head: u32, cur_md5: &str, cur_lang: &str) -> u32 {
        if head == 0 || self.desc_md5(head) != cur_md5 {
            return 0;
        }
        let mut d = head;
        while d != 0 {
            if self.desc_lang(d) == cur_lang {
                return d;
            }
            d = self.desc_next(d);
        }
        0
    }

    /// `pkgCacheGenerator::AddNewDescription`. `md5idx` is threaded by
    /// reference like upstream (`Desc->md5sum` after the call).
    fn add_new_description(
        &mut self,
        ver: u32,
        cur_lang: &str,
        cur_md5: &str,
        md5idx: &mut u32,
        offset: u64,
        size: u64,
    ) -> Result<(), String> {
        let head = self.ver_desc_list(ver);
        let mut desc = self.find_description(head, cur_md5, cur_lang);
        if desc == 0 {
            let pname = self.pkg_name(self.ver_parent_pkg(ver));
            let di = self
                .new_description(cur_lang, cur_md5, *md5idx)
                .map_err(|_| Self::processing_err(&pname, "NewDescription1"))?;
            *md5idx = self.desc_field(di, off::DESC_MD5);
            let parent = self.ver_parent_pkg(ver);
            self.desc_set_parent_pkg(di, parent);
            if self.ver_field(ver, off::VER_DESC_LIST) == 0 {
                self.ver_set_desc_list(ver, di);
            } else {
                let mut vd = self.ver_desc_list(ver);
                while self.desc_next(vd) != 0 {
                    vd = self.desc_next(vd);
                }
                self.desc_set_next(vd, di);
            }
            desc = di;
        }
        let pname = self.pkg_name(self.ver_parent_pkg(ver));
        self.new_file_desc(desc, offset, size)
            .map_err(|_| Self::processing_err(&pname, "NewFileDesc1"))
    }

    /// `pkgCacheGenerator::NewDepends` — gen-level dependency create.
    /// `dep_tail` models `OldDepLast` for the caller's Ver.
    fn new_depends(
        &mut self,
        pkg: u32,
        ver: u32,
        version: u32,
        op: u8,
        ty: u8,
        dep_tail: &mut DepTail,
    ) -> Result<(), String> {
        let dependency = self.alloc(DEP_SZ);
        if dependency == 0 {
            return Err("out of memory".into());
        }
        let mut is_dup = false;
        let mut dep_data = 0u32;
        let mut prev_data = 0u32;
        let rev = self.pkg_rev_depends(pkg);
        if rev != 0 {
            let l_dd = self.dep_data(rev);
            dep_data = l_dd;
            loop {
                if version > self.depd_version(dep_data) {
                    break;
                }
                if self.depd_version(dep_data) == version
                    && self.depd_type(dep_data) == ty
                    && self.depd_op(dep_data) == op
                {
                    is_dup = true;
                    break;
                }
                prev_data = dep_data;
                dep_data = self.depd_next_data(dep_data);
                if dep_data == 0 {
                    break;
                }
            }
        }
        if !is_dup {
            dep_data = self.alloc(DEPDATA_SZ);
            if dep_data == 0 {
                return Err("out of memory".into());
            }
        }
        self.dep_set_parent_ver(dependency, ver);
        self.dep_set_data(dependency, dep_data);
        let id = self.depends_count();
        self.set_depends_count(id + 1);
        self.dep_set_id(dependency, id);
        if !is_dup {
            self.depd_set_type(dep_data, ty);
            self.depd_set_op(dep_data, op);
            self.depd_set_version(dep_data, version);
            self.depd_set_package(dep_data, pkg);
            let c = self.depends_data_count();
            self.set_depends_data_count(c + 1);
            if prev_data != 0 {
                let next = self.depd_next_data(prev_data);
                self.depd_set_next_data(dep_data, next);
                self.depd_set_next_data(prev_data, dep_data);
            } else if rev != 0 {
                let next = self.dep_data(rev);
                self.depd_set_next_data(dep_data, next);
            }
        }
        if is_dup || prev_data != 0 {
            let l = self.pkg_rev_depends(pkg);
            let l_next = self.dep_next_rev(l);
            self.dep_set_next_rev(dependency, l_next);
            self.dep_set_next_rev(l, dependency);
        } else {
            self.dep_set_next_rev(dependency, rev);
            self.pkg_set_rev_depends(pkg, dependency);
        }
        // depends-list link via dep_tail (OldDepLast)
        dep_tail.ensure(self, ver);
        let (slot_ver, slot_dep) = dep_tail.location();
        let old = match slot_dep {
            Some(d) => self.dep_next_depends(d),
            None => self.ver_depends(slot_ver),
        };
        self.dep_set_next_depends(dependency, old);
        match slot_dep {
            Some(d) => self.dep_set_next_depends(d, dependency),
            None => self.ver_set_depends(slot_ver, dependency),
        }
        dep_tail.advance(dependency);
        Ok(())
    }

    /// `pkgCacheGenerator::NewProvides`.
    fn new_provides(
        &mut self,
        ver: u32,
        pkg: u32,
        provide_version: u32,
        flags: u8,
    ) -> Result<(), String> {
        let prv = self.alloc(PRV_SZ);
        if prv == 0 {
            return Err("out of memory".into());
        }
        let c = self.ru32(hdr::PROVIDES_COUNT);
        self.wu32(hdr::PROVIDES_COUNT, c + 1);
        self.prv_set_version(prv, ver);
        self.prv_set_provide_version(prv, provide_version);
        self.prv_set_flags(prv, flags);
        let vp = self.ver_provides(ver);
        self.prv_set_next_pkg_prov(prv, vp);
        self.ver_set_provides(ver, prv);
        self.prv_set_parent_pkg(prv, pkg);
        let pp = self.pkg_provides(pkg);
        self.prv_set_next_provides(prv, pp);
        self.pkg_set_provides(pkg, prv);
        Ok(())
    }

    /// `pkgCacheGenerator::SelectReleaseFile`.
    pub fn select_release_file(&mut self, file: &str, site: &str) -> Result<(), String> {
        self.cur_rls_file = 0;
        if file.is_empty() && site.is_empty() {
            return Ok(());
        }
        let r = self.alloc(RLS_SZ);
        if r == 0 {
            return Err("out of memory".into());
        }
        self.cur_rls_file = r;
        let idx_file = self.write_string_in_map(file);
        let idx_site = self.store_str(StringType::Mixed, site);
        if idx_file == 0 || idx_site == 0 {
            return Err("out of memory".into());
        }
        self.rls_set_file(r, idx_file);
        self.rls_set_site(r, idx_site);
        let next = self.rls_file_list();
        self.rls_set_next(r, next);
        self.rls_set_flags(r, 0);
        let id = self.release_file_count();
        self.rls_set_id(r, id);
        self.rls_name = file.to_string();
        self.set_rls_file_list(r);
        self.set_release_file_count(id + 1);
        Ok(())
    }

    /// `pkgCacheGenerator::SelectFile`.
    #[allow(clippy::too_many_arguments)]
    pub fn select_file(
        &mut self,
        file: &str,
        index_type_label: &str,
        architecture: &str,
        component: &str,
        flags: u8,
        include_exclude: Option<(&[String], &[String])>,
        index_size: u64,
    ) -> Result<u32, String> {
        self.cur_file = 0;
        let f = self.alloc(PKGFILE_SZ);
        if f == 0 {
            return Err("out of memory".into());
        }
        self.cur_file = f;
        let idx_file = self.write_string_in_map(file);
        if idx_file == 0 {
            return Err("out of memory".into());
        }
        self.pf_set_file(f, idx_file);
        let next = self.file_list();
        self.pf_set_next(f, next);
        let id = self.package_file_count();
        self.pf_set_id(f, id);
        let idx_type = self.store_str(StringType::Mixed, index_type_label);
        if idx_type == 0 {
            return Err("out of memory".into());
        }
        self.pf_set_index_type(f, idx_type);
        if architecture.is_empty() {
            self.pf_set_arch(f, 0);
        } else {
            let a = self.store_str(StringType::Mixed, architecture);
            if a == 0 {
                return Err("out of memory".into());
            }
            self.pf_set_arch(f, a);
        }
        let c = self.store_str(StringType::Mixed, component);
        if c == 0 {
            return Err("out of memory".into());
        }
        self.pf_set_component(f, c);
        self.pf_set_flags(f, flags);
        self.pf_set_release(f, self.cur_rls_file);
        self.pkg_name_str = file.to_string();
        self.set_file_list(f);
        self.set_package_file_count(id + 1);
        self.include.clear();
        self.exclude.clear();
        if let Some((inc, exc)) = include_exclude {
            self.include.extend(inc.iter().cloned());
            self.exclude.extend(exc.iter().cloned());
        }
        crate::progress::sub_progress(index_size, "");
        Ok(f)
    }

    // -- MergeList family ---------------------------------------------------

    /// `_error->Error("Error occurred while processing %s (%s%d)")` —
    /// queues the wrapper message; the inner failure's own queued
    /// diagnostics (if any) were already emitted deeper in the stack.
    /// Returns the empty sentinel propagated as `Err`.
    fn processing_err(pkg: &str, stage: &str) -> String {
        crate::err::error(format!("Error occurred while processing {pkg} ({stage})"));
        String::new()
    }

    /// `pkgCacheGenerator::MergeList`.
    pub fn merge_list<L: ListParser + ?Sized>(&mut self, list: &mut L) -> Result<(), String> {
        let mut counter = 0u32;
        while list.step() {
            let package_name = list.package();
            if package_name.is_empty() {
                return Err(String::new());
            }
            if self.exclude.contains(&package_name) {
                continue;
            }
            if !self.include.is_empty() && !self.include.contains(&package_name) {
                continue;
            }
            counter += 1;
            if counter % 100 == 0 {
                crate::progress::progress(list.offset());
            }
            let arch = list.architecture();
            let version = list.version();
            if version.is_empty() && arch.is_empty() {
                self.merge_list_group(list, &package_name)?;
                continue;
            }
            let pkg = self
                .new_package(&package_name, &arch)
                .map_err(|_| Self::processing_err(&package_name, "NewPackage1"))?;
            if version.is_empty() {
                self.merge_list_package(list, pkg)?;
            } else {
                self.merge_list_version(list, pkg, &version, None)?;
            }
        }
        Ok(())
    }

    /// `pkgCacheGenerator::MergeListGroup`.
    fn merge_list_group<L: ListParser + ?Sized>(
        &mut self,
        list: &mut L,
        grp_name: &str,
    ) -> Result<(), String> {
        let grp = self.find_grp(grp_name);
        if grp == 0 {
            return Ok(());
        }
        let mut p = self.grp_package_list(grp);
        while p != 0 {
            self.merge_list_package(list, p)?;
            p = self.grp_next_pkg(grp, p);
        }
        Ok(())
    }

    /// `pkgCacheGenerator::MergeListPackage`.
    fn merge_list_package<L: ListParser + ?Sized>(
        &mut self,
        list: &mut L,
        pkg: u32,
    ) -> Result<(), String> {
        // Ver is the "end" iterator (element 0) for description stanzas
        let pname = self.pkg_name(pkg);
        list.use_package(self, pkg, 0)
            .map_err(|_| Self::processing_err(&pname, "UsePackage1"))?;
        let cur_md5 = list.description_md5();
        let avail = list.available_description_languages(&self.cfg);
        let mut ver = self.pkg_version_list(pkg);
        while ver != 0 {
            let ver_desc = self.ver_desc_list(ver);
            if ver_desc == 0 || self.desc_md5(ver_desc) != cur_md5 {
                ver = self.ver_next(ver);
                continue;
            }
            let mut md5idx = self.desc_field(ver_desc, off::DESC_MD5);
            for lang in &avail {
                self.add_new_description(
                    ver,
                    lang,
                    &cur_md5,
                    &mut md5idx,
                    list.offset(),
                    list.size(),
                )?;
            }
            break;
        }
        Ok(())
    }

    /// `pkgCacheGenerator::MergeListVersion`.
    fn merge_list_version<L: ListParser + ?Sized>(
        &mut self,
        list: &mut L,
        pkg: u32,
        version: &str,
        out_ver: Option<&mut u32>,
    ) -> Result<(), String> {
        let hash = list.version_hash();
        let list_sha256 = list.sha256();
        let list_arch_variant = list.arch_variant_field();
        let _ = &list_sha256;
        let mut variants: Vec<String> =
            self.cfg.find_vector("APT::Architecture-Variants", "", true);
        if variants.is_empty() || variants.last().map(|s| s.as_str()) != Some("") {
            variants.push(String::new());
        }

        // sorted insertion search over Pkg->VersionList
        let mut ver = self.pkg_version_list(pkg);
        // (last_ver slot, current ver)
        let mut last_ver: Option<u32> = None; // None → Pkg->VersionList
        let mut res = 1i32;
        if ver != 0 {
            loop {
                let ver_str = self.ver_str(ver);
                res = match crate::debian_version_cmp(version, &ver_str) {
                    Some(std::cmp::Ordering::Greater) => 1,
                    Some(std::cmp::Ordering::Less) => -1,
                    _ => 0,
                };
                if res > 0 {
                    break;
                }
                if res == 0 {
                    if list.same_version(self, hash, ver) {
                        // SHA256 check
                        let id = self.ver_id(ver);
                        let extra_empty = id as usize >= self.version_extra.len()
                            || self.version_extra[id as usize][0] == 0;
                        if list_sha256.is_empty() || extra_empty {
                            break;
                        }
                        if list_sha256.len() == 64
                            && self.version_extra[id as usize]
                                == list_sha256.as_bytes()[..64].try_into().unwrap_or([0; 64])
                        {
                            break;
                        }
                    }
                    // sort volatile (non-NotSource) files above status
                    if self.cur_file == 0 || (self.pf_flags(self.cur_file) & flag::NOT_SOURCE) == 0
                    {
                        let mut vf = self.ver_file_list(ver);
                        let mut has_real = false;
                        while vf != 0 {
                            let f = self.vf_file(vf);
                            if (self.pf_flags(f) & flag::NOT_SOURCE) == 0 {
                                has_real = true;
                                break;
                            }
                            vf = self.vf_next(vf);
                        }
                        if !has_real {
                            break;
                        }
                    }
                    // variant ordering
                    let ver_var = self.ver_arch_variant(ver);
                    let ver_pos = variants.iter().position(|v| *v == ver_var);
                    let list_pos = variants.iter().position(|v| *v == list_arch_variant);
                    let ver_pos = ver_pos.unwrap_or(usize::MAX);
                    let list_pos = list_pos.unwrap_or(usize::MAX);
                    if ver_pos > list_pos {
                        res = 1;
                        break;
                    }
                }
                last_ver = Some(ver);
                ver = self.ver_next(ver);
                if ver == 0 {
                    break;
                }
            }
        }

        let pname = self.pkg_name(pkg);
        // dedup hit?
        if res == 0 && ver != 0 && self.ver_hash(ver) == hash {
            list.use_package(self, pkg, ver)
                .map_err(|_| Self::processing_err(&pname, "UsePackage2"))?;
            self.new_file_ver(ver, list.offset(), list.size())
                .map_err(|_| Self::processing_err(&pname, "NewFileVer1"))?;
            if let Some(out) = out_ver {
                *out = ver;
            }
            return Ok(());
        }
        // insert new version
        let next = match last_ver {
            Some(lv) => self.ver_next(lv),
            None => self.pkg_version_list(pkg),
        };
        let verindex = self
            .new_version(version, pkg, hash, next)
            .map_err(|_| Self::processing_err(&pname, "NewVersion1"))?;
        match last_ver {
            Some(lv) => self.ver_set_next(lv, verindex),
            None => self.pkg_set_ver_list(pkg, verindex),
        }
        if list_sha256.len() == 64 {
            let id = self.ver_id(verindex) as usize;
            if self.version_extra.len() <= id {
                self.version_extra.resize(id + 1, [0; 64]);
            }
            self.version_extra[id][..64].copy_from_slice(&list_sha256.as_bytes()[..64]);
        }
        list.new_version(self, verindex)
            .map_err(|_| Self::processing_err(&pname, "NewVersion2"))?;
        list.use_package(self, pkg, verindex)
            .map_err(|_| Self::processing_err(&pname, "UsePackage3"))?;
        self.new_file_ver(verindex, list.offset(), list.size())
            .map_err(|_| Self::processing_err(&pname, "NewFileVer2"))?;

        let grp = self.pkg_group(pkg);
        // first version of this package → implicit deps on all other
        // packages' versions in the group. Upstream tests
        // `Pkg.VersionList()->NextVer == 0` — the head version has no
        // successor, i.e. it is the ONLY version (and thus this one).
        let head = self.pkg_version_list(pkg);
        if head == verindex && self.ver_next(head) == 0 {
            let mut p = self.grp_package_list(grp);
            while p != 0 {
                if self.pkg_id(p) != self.pkg_id(pkg) {
                    let mut vv = self.pkg_version_list(p);
                    while vv != 0 {
                        self.add_implicit_depends_ver(vv, pkg)
                            .map_err(|_| Self::processing_err(&pname, "AddImplicitDepends1"))?;
                        vv = self.ver_next(vv);
                    }
                }
                p = self.grp_next_pkg(grp, p);
            }
        }
        self.add_implicit_depends_grp(grp, pkg, verindex)
            .map_err(|_| Self::processing_err(&pname, "AddImplicitDepends2"))?;

        if let Some(out) = out_ver {
            *out = verindex;
        }

        // description merge by md5
        let cur_md5 = list.description_md5();
        let mut p = self.grp_package_list(grp);
        while p != 0 && self.ver_field(verindex, off::VER_DESC_LIST) == 0 {
            let mut vv = self.pkg_version_list(p);
            while vv != 0 {
                let vd = self.ver_desc_list(vv);
                if vd == 0 || self.desc_md5(vd) != cur_md5 {
                    vv = self.ver_next(vv);
                    continue;
                }
                self.ver_set_desc_list(verindex, vd);
                break;
            }
            if self.ver_field(verindex, off::VER_DESC_LIST) != 0 {
                break;
            }
            p = self.grp_next_pkg(grp, p);
        }
        let mut md5idx = if self.ver_field(verindex, off::VER_DESC_LIST) == 0 {
            0u32
        } else {
            self.desc_field(self.ver_desc_list(verindex), off::DESC_MD5)
        };
        for lang in list.available_description_languages(&self.cfg) {
            self.add_new_description(
                verindex,
                &lang,
                &cur_md5,
                &mut md5idx,
                list.offset(),
                list.size(),
            )?;
        }
        Ok(())
    }
}

/// Models `OldDepLast` — the cached tail of a Version's DependsList.
/// `None` inside means "recompute by walking the chain" (upstream
/// `OldDepLast == NULL`).
#[derive(Default)]
pub struct DepTail {
    /// Version element index this tail belongs to.
    pub ver: u32,
    /// `Some(dep)` → write into Dep(dep).NextDepends;
    /// `None` → write into Ver(ver).DependsList.
    pub slot: Option<u32>,
    pub resolved: bool,
}

impl DepTail {
    /// Ensure the tail points at the end of `ver`'s depends chain.
    fn ensure(&mut self, gen: &Gen, ver: u32) {
        if self.resolved && self.ver == ver {
            return;
        }
        self.ver = ver;
        // walk Ver.DependsList to the last dep
        let mut d = gen.ver_depends(ver);
        let mut last = 0u32;
        while d != 0 {
            last = d;
            d = gen.dep_next_depends(d);
        }
        self.slot = if last == 0 { None } else { Some(last) };
        self.resolved = true;
    }

    fn location(&self) -> (u32, Option<u32>) {
        (self.ver, self.slot)
    }

    fn advance(&mut self, dep: u32) {
        self.slot = Some(dep);
    }
}

/// `checkArchitecture` re-export for gen.rs internal use.
#[inline]
fn check_arch(cfg: &Config, arch: &str) -> bool {
    crate::genutil::check_architecture(cfg, arch)
}

// ---------------------------------------------------------------------------
// pkgCacheListParser-level operations (pkgcachegen.cc ListParser methods)
// ---------------------------------------------------------------------------

#[allow(dead_code)]
impl Gen {
    /// `pkgCache::HeaderP->Architecture` as a string (NativeArch).
    pub fn header_architecture(&self) -> String {
        self.view_string(self.ru32(hdr::ARCHITECTURE))
    }

    /// `Ver->VerStr` map item (not the string).
    #[inline]
    pub fn ver_ver_str_item(&self, v: u32) -> u32 {
        self.ver_field(v, off::VER_VER_STR)
    }

    /// Package SelectedState (u8 at PKG_SEL).
    #[inline]
    pub fn pkg_sel(&self, p: u32) -> u8 {
        self.pkg_field8(p, off::PKG_SEL)
    }
    #[inline]
    pub fn pkg_set_sel(&mut self, p: u32, v: u8) {
        self.pkg_set8(p, off::PKG_SEL, v);
    }
    /// Package InstState.
    #[inline]
    pub fn pkg_inst(&self, p: u32) -> u8 {
        self.pkg_field8(p, off::PKG_INST)
    }
    #[inline]
    pub fn pkg_set_inst(&mut self, p: u32, v: u8) {
        self.pkg_set8(p, off::PKG_INST, v);
    }
    /// Package CurrentState.
    #[inline]
    pub fn pkg_cur(&self, p: u32) -> u8 {
        self.pkg_field8(p, off::PKG_CUR)
    }
    #[inline]
    pub fn pkg_set_cur(&mut self, p: u32, v: u8) {
        self.pkg_set8(p, off::PKG_CUR, v);
    }
    /// `Pkg->CurrentVer` element index.
    #[inline]
    pub fn pkg_cur_ver(&self, p: u32) -> u32 {
        self.pkg_field(p, off::PKG_CUR_VER)
    }

    /// `pkgCacheListParser::NewDepends` — resolves the target group,
    /// package and version string, then records the dependency.
    #[allow(clippy::too_many_arguments)]
    pub fn list_new_depends(
        &mut self,
        ver: u32,
        pkg_name: &str,
        arch: &str,
        version: &str,
        op: u8,
        ty: u8,
        tail: &mut DepTail,
    ) -> Result<(), String> {
        let grp = self.new_group(pkg_name)?;

        let mut idx_version = 0u32;
        if !version.is_empty() {
            let cmp_op = op & 0x0F;
            // =-deps are used for lockstep on same-source packages
            if cmp_op == dep::EQUAL && version == self.ver_str(ver) {
                idx_version = self.ver_ver_str_item(ver);
            }
            if idx_version == 0 {
                idx_version = self.store_str(StringType::VersionNumber, version);
                if idx_version == 0 {
                    return Err("out of memory".into());
                }
            }
        }

        let is_negative = ty == dep::BREAKS || ty == dep::CONFLICTS || ty == dep::REPLACES;
        // wait: BREAKS const name — check dep mod: DpkgBreaks = BREAKS
        let arch_specific = (op & dep::ARCH_SPECIFIC) != 0;
        if !is_negative || arch_specific || self.grp_package_list(grp) == 0 {
            // Locate the target package
            let mut pkg = self.grp_find_pkg(grp, arch);
            if pkg == 0 {
                pkg = self.new_package(pkg_name, arch)?;
            }
            self.new_depends(pkg, ver, idx_version, op, ty, tail)
        } else {
            let mut pkg = self.grp_package_list(grp);
            while pkg != 0 {
                self.new_depends(pkg, ver, idx_version, op, ty, tail)?;
                pkg = self.grp_next_pkg(grp, pkg);
            }
            Ok(())
        }
    }

    /// `pkgCacheListParser::NewProvides`.
    #[allow(clippy::too_many_arguments)]
    pub fn list_new_provides(
        &mut self,
        ver: u32,
        pkg_name: &str,
        pkg_arch: &str,
        version: &str,
        flags: u8,
    ) -> Result<(), String> {
        let parent = self.ver_parent_pkg(ver);
        // We do not add self referencing provides
        if self.pkg_name(parent) == pkg_name
            && (pkg_arch == self.pkg_arch(parent)
                || (pkg_arch == "all" && self.header_architecture() == self.pkg_arch(parent)))
            && (version.is_empty() || version == self.ver_str(ver))
        {
            return Ok(());
        }
        let pkg = self.new_package(pkg_name, pkg_arch)?;
        let mut idx_provide_version = 0u32;
        if !version.is_empty() {
            idx_provide_version = self.store_str(StringType::VersionNumber, version);
            if idx_provide_version == 0 {
                return Err("out of memory".into());
            }
        }
        self.new_provides(ver, pkg, idx_provide_version, flags)
    }

    /// `pkgCacheListParser::NewProvidesAllArch`.
    pub fn list_new_provides_all_arch(
        &mut self,
        ver: u32,
        pkg_name: &str,
        version: &str,
        flags: u8,
    ) -> Result<(), String> {
        let grp = self.find_grp(pkg_name);
        if grp == 0 || self.grp_package_list(grp) == 0 {
            return self.list_new_provides(ver, pkg_name, &self.native_arch(), version, flags);
        }
        let mut idx_provide_version = 0u32;
        if !version.is_empty() {
            idx_provide_version = self.store_str(StringType::VersionNumber, version);
            if idx_provide_version == 0 {
                return Err("out of memory".into());
            }
        }
        let is_implicit = (flags & flag::MULTIARCH_IMPLICIT) != 0;
        let is_arch_specific = (flags & flag::ARCH_SPECIFIC) != 0;
        let owner_pkg = self.ver_parent_pkg(ver);
        let owner_arch = self.pkg_arch(owner_pkg);
        let mut pkg = self.grp_package_list(grp);
        while pkg != 0 {
            if is_implicit && self.pkg_id(owner_pkg) == self.pkg_id(pkg) {
                pkg = self.grp_next_pkg(grp, pkg);
                continue;
            }
            if !is_arch_specific && !check_arch(&self.cfg, &owner_arch) {
                pkg = self.grp_next_pkg(grp, pkg);
                continue;
            }
            self.new_provides(ver, pkg, idx_provide_version, flags)?;
            pkg = self.grp_next_pkg(grp, pkg);
        }
        Ok(())
    }
}
