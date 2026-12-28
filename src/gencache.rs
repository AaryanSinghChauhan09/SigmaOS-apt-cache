//! `pkgCacheFile::BuildCaches` + `pkgCacheGenerator::MakeStatusCache` —
//! the `apt-cache gencaches` driver pipeline.
//!
//! Ports `apt-pkg/cachefile.cc`, `apt-pkg/pkgcachegen.cc`
//! (`CheckValidity`/`ComputeSize`/`BuildCache`/`writeBackMMapToFile`/
//! `loadBackMMapFromFile`/`MakeStatusCache`) and the `debSystem`
//! lock/status-file plumbing from `apt-pkg/deb/debsystem.cc` +
//! `apt-pkg/contrib/fileutl.cc` (`GetLock`).

use std::io::{Seek, Write};

use rustix::fs::{fcntl_lock, FlockOperation, OFlags};
use rustix::io::Errno;
use rustix::process::{fcntl_getlk, Flock, FlockOffsetType, FlockType};

use crate::cache;
use crate::config::Config;
use crate::err::{self, MsgType};
use crate::gen::Gen;
use crate::genfile::{IndexFile, IndexKind, PkgFileCache};
use crate::gensrc::SourceList;
use crate::genutil;
use crate::mmap::DynamicMmap;
use crate::progress;

/// `APT_CACHE_START_DEFAULT` (pkgcachegen.cc).
const APT_CACHE_START_DEFAULT: i64 = 24 * 1024 * 1024;

/// `debVersioningSystem::debVersioningSystem` label.
const VS_LABEL: &str = "Standard .deb";

// ---------------------------------------------------------------------------
// debSystem — status file + locking (debsystem.cc, fileutl.cc GetLock)
// ---------------------------------------------------------------------------

/// `getDpkgStatusLocation` — the dpkg status file path independent of
/// `Dir::State` when the state dir does not end in `apt`.
pub fn dpkg_status_location(cfg: &Config) -> String {
    // PathCnf: Dir = Find("Dir","/"); Dir::State::status = "status".
    let dir = cfg.find("Dir", "/");
    let cnfstatedir = cfg.find("Dir::State", "var/lib/apt");
    // if the state dir ends in apt, replace it with dpkg —
    // for the default this gives us the same as the fallback below.
    let mut statedir = String::new();
    if let Some(s) = cnfstatedir.strip_suffix("/apt/") {
        statedir = s.to_string();
    } else if let Some(s) = cnfstatedir.strip_suffix("/apt") {
        statedir = s.to_string();
    }
    let state = if statedir.is_empty() {
        "var/lib/dpkg".to_string()
    } else {
        genutil::fl_combine(&statedir, "dpkg")
    };
    // PathCnf.FindFile("Dir::State::status") — "status" relative to
    // Dir::State, relative entries anchored at Dir.
    if state.starts_with('/') {
        crate::config::fl_normalize(&format!("{state}/status"))
    } else {
        let base = dir.trim_end_matches('/');
        crate::config::fl_normalize(&format!("{base}/{state}/status"))
    }
}

/// `debSystem::AddStatusFiles` — registers `Dir::State::status`.
fn add_status_files(files: &mut Vec<IndexFile>, cfg: &Config) -> bool {
    let dpkgstatus = cfg.find_file("Dir::State::status", "");
    if dpkgstatus.is_empty() {
        return true;
    }
    // we ignore only if the file doesn't exist, not if it is
    // inaccessible — access(R_OK) failing with ENOENT skips.
    match std::fs::metadata(&dpkgstatus) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        _ => {}
    }
    err::push_to_stack();
    let mut errored = false;
    files.push(IndexFile::Real {
        kind: IndexKind::Status,
        file: genutil::fl_abs_path(&dpkgstatus),
        trusted: true,
    });
    errored |= err::pending_error();
    if errored {
        err::revert_to_stack();
        return false;
    }
    err::merge_with_stack();
    true
}

/// Lock files held for the process lifetime. Upstream keeps flock'd fds
/// open until exit; POSIX fcntl locks are released by the kernel on
/// process termination, so a registry of open `File`s is equivalent
/// for this one-shot CLI.
static LOCKS: std::sync::Mutex<Vec<std::fs::File>> = std::sync::Mutex::new(Vec::new());

/// `GetLock` result — the fd or the errno upstream would see.
enum GetLock {
    /// Lock acquired (or read-only fallback — fd to "hold").
    Held(std::fs::File),
    /// `errno` value as upstream `GetLock` leaves it.
    Failed(Errno),
}

/// `contrib/fileutl.cc::GetLock` — open(O_RDWR|O_CREAT|O_NOFOLLOW,0640)
/// + fcntl(F_SETLK, F_WRLCK).
fn get_lock(file: &str) -> GetLock {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o640)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32);
    }
    let f = match opts.open(file) {
        Ok(f) => f,
        Err(e) => {
            // Read only .. can't have locking problems there.
            if e.raw_os_error() == Some(Errno::ROFS.raw_os_error()) {
                err::warning(format!("Not using locking for read only lock file {file}"));
                // dup(0) upstream — we hold nothing meaningful; use a
                // /dev/null handle purely as a success marker.
                return match std::fs::File::open("/dev/null") {
                    Ok(f) => GetLock::Held(f),
                    Err(_) => GetLock::Failed(Errno::PERM),
                };
            }
            err::error(format!("Could not open lock file {file}: {}", e));
            // Feh.. We do this to distinguish the lock vs open case..
            return GetLock::Failed(Errno::PERM);
        }
    };
    match fcntl_lock(&f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => GetLock::Held(f),
        Err(e) => {
            if e == Errno::NOLCK {
                err::warning(format!(
                    "Not using locking for nfs mounted lock file {file}"
                ));
                return match std::fs::File::open("/dev/null") {
                    Ok(f) => GetLock::Held(f),
                    Err(_) => GetLock::Failed(Errno::PERM),
                };
            }
            if e == Errno::ACCESS || e == Errno::AGAIN {
                // Find the blocking pid for the error message.
                let probe = Flock {
                    start: 0,
                    length: 0,
                    pid: None,
                    typ: FlockType::WriteLock,
                    offset_type: FlockOffsetType::Set,
                };
                if let Ok(Some(holder)) = fcntl_getlk(&f, &probe) {
                    if let Some(pid) = holder.pid {
                        match get_process_name(pid.as_raw_nonzero().get()) {
                            Some(name) => err::error(format!(
                                "Could not get lock {file}. It is held by process {} ({name})",
                                pid.as_raw_nonzero().get()
                            )),
                            None => err::error(format!(
                                "Could not get lock {file}. It is held by process {}",
                                pid.as_raw_nonzero().get()
                            )),
                        }
                    } else {
                        err::error(format!("Could not get lock {file}"));
                    }
                } else {
                    err::error(format!("Could not get lock {file}"));
                }
            } else {
                err::error(format!("Could not get lock {file}: {e}"));
            }
            GetLock::Failed(e)
        }
    }
}

/// `GetProcessName` — `Name:` field of `/proc/<pid>/status`.
fn get_process_name(pid: i32) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

/// `GetLockMaybeWait` — single attempt when `timeout == 0` (Progress is
/// always non-null in the gencaches path).
fn get_lock_maybe_wait(file: &str, timeout_sec: &mut i64) -> Result<(), Errno> {
    // ScopedAbsoluteProgress
    if *timeout_sec == 0 {
        return match get_lock(file) {
            GetLock::Held(f) => {
                LOCKS.lock().unwrap_or_else(|e| e.into_inner()).push(f);
                Ok(())
            }
            GetLock::Failed(e) => Err(e),
        };
    }
    // Debug::Locking is read by callers via config; kept simple here.
    let mut i: i64 = 0;
    loop {
        if !(*timeout_sec < 0 || i < *timeout_sec) {
            break;
        }
        err::push_to_stack();
        let r = get_lock(file);
        match r {
            GetLock::Held(f) => {
                if *timeout_sec > 0 {
                    *timeout_sec -= i;
                }
                err::merge_with_stack();
                LOCKS.lock().unwrap_or_else(|e| e.into_inner()).push(f);
                return Ok(());
            }
            GetLock::Failed(e) => {
                if e == Errno::PERM {
                    if *timeout_sec > 0 {
                        *timeout_sec -= i;
                    }
                    err::merge_with_stack();
                    return Err(e);
                }
                // PopMessage + RevertToStack — take the top queued
                // message text for the "Waiting for cache lock" line.
                let popped = err::pop_message();
                err::revert_to_stack();
                let complete = format!("Waiting for cache lock: {popped}");
                std::thread::sleep(std::time::Duration::from_secs(1));
                progress::overall_progress(
                    i.max(0) as u64,
                    (*timeout_sec).max(0) as u64,
                    0,
                    &complete,
                );
                i += 1;
            }
        }
    }
    if *timeout_sec > 0 {
        *timeout_sec = 1;
    }
    Err(Errno::AGAIN)
}

/// `debSystem::CheckUpdates` — any all-digit entry in `updates/` is a
/// dirty dpkg journal.
fn check_updates(admin_dir: &str) -> bool {
    let dir = format!("{admin_dir}updates/");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

/// `debSystem::Lock` — frontend lock then dpkg lock, then journal check.
fn system_lock(cfg: &Config) -> bool {
    if cfg.find_b("Debug::NoLocking", false) {
        return true;
    }
    let mut lock_timeout_sec = cfg.find_i("DPkg::Lock::Timeout", 0);
    let status = cfg.find_file("Dir::State::status", "");
    let admin_dir = genutil::fl_not_file(&status);
    let frontend_lock_file = format!("{admin_dir}lock-frontend");
    if let Err(e) = get_lock_maybe_wait(&frontend_lock_file, &mut lock_timeout_sec) {
        if e == Errno::ACCESS || e == Errno::AGAIN {
            err::error(format!(
                "Unable to acquire the dpkg frontend lock ({frontend_lock_file}), \
                 is another process using it?"
            ));
        } else {
            err::error(format!(
                "Unable to acquire the dpkg frontend lock ({frontend_lock_file}), \
                 are you root?"
            ));
        }
        return false;
    }
    let admin_lock = format!("{admin_dir}lock");
    if let Err(e) = get_lock_maybe_wait(&admin_lock, &mut lock_timeout_sec) {
        if e == Errno::ACCESS || e == Errno::AGAIN {
            err::error(format!(
                "Unable to lock the administration directory ({admin_dir}), \
                 is another process using it?"
            ));
        } else {
            err::error(format!(
                "Unable to lock the administration directory ({admin_dir}), \
                 are you root?"
            ));
        }
        return false;
    }
    if check_updates(&admin_dir) {
        let cmd = if std::env::var_os("SUDO_USER").is_some() {
            "sudo dpkg --configure -a"
        } else {
            "dpkg --configure -a"
        };
        err::error(format!(
            "dpkg was interrupted, you must manually run '{cmd}' to correct the problem. "
        ));
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// CheckValidity / ComputeSize / BuildCache / write-back (pkgcachegen.cc)
// ---------------------------------------------------------------------------

/// `CheckValidity` — verify an existing cache file against the source
/// list and the status/volatile index files. Returns the image bytes
/// on success (upstream's `OutMap`).
fn check_validity(
    cfg: &mut Config,
    cache_file_name: &str,
    list: &SourceList,
    files: &[IndexFile],
) -> Option<Vec<u8>> {
    if cache_file_name.is_empty() {
        return None;
    }
    err::push_to_stack(); // ScopedErrorRevert
    let debug = cfg.find_b("Debug::pkgCacheGen", false);
    macro_rules! bail {
        () => {{
            err::revert_to_stack();
            return None;
        }};
    }
    // No file, certainly invalid
    let image = match std::fs::read(cache_file_name) {
        Ok(d) => d,
        Err(_) => {
            if debug {
                eprintln!("CacheFile {cache_file_name} doesn't exist");
            }
            bail!();
        }
    };
    let mtime = genutil::modification_time(cache_file_name);

    if cfg.find_i("APT::Cache-Start", 0) == 0 {
        let size = image.len() as i64;
        if size <= i32::MAX as i64 && size > APT_CACHE_START_DEFAULT {
            cfg.set("APT::Cache-Start", &size.to_string());
        }
    }

    if list.get_last_modified_time(cfg) > mtime {
        if debug {
            eprintln!("sources.list is newer than the cache");
        }
        bail!();
    }

    // Map it + pkgCache ctor (ReMap) — decode_bytes mirrors ReMap.
    let cache = match cache::decode_bytes(&image, cfg) {
        Ok(c) => c,
        Err(cache::CacheError::Invalid(msg)) | Err(cache::CacheError::Io(msg)) => {
            err::error(msg);
            if debug {
                eprintln!("Errors are pending or Map is empty() for {cache_file_name}");
            }
            bail!();
        }
    };

    let mut rls_visited = vec![false; cache.release_file_count as usize];
    let mut index_files: Vec<IndexFile> = Vec::new();
    for ri in &list.items {
        if debug {
            eprint!("Checking RlsFile {}: ", ri.describe(cfg));
        }
        let rls = ri.find_in_cache(&cache, cfg, true);
        if rls == 0 {
            if debug {
                eprintln!("FindInCache returned end-Pointer");
            }
            bail!();
        }
        let id = cache.rls_id(rls) as usize;
        if id < rls_visited.len() {
            rls_visited[id] = true;
        }
        if debug {
            eprintln!("with ID {id} is valid");
        }
        for f in ri.get_index_files(cfg) {
            if f.has_packages(cfg) {
                index_files.push(f);
            }
        }
    }
    for (i, v) in rls_visited.iter().enumerate() {
        if !v {
            if debug {
                eprintln!("RlsFile with ID{i} wasn't visited");
            }
            bail!();
        }
    }

    index_files.extend(files.iter().cloned());

    // Every index file must exist on disk, be found in the cache with
    // matching IMS, and every cached PkgFile must be visited.
    let mut visited = vec![false; cache.package_file_count as usize];
    for pf in index_files.iter().rev() {
        if debug {
            eprint!("Checking PkgFile {}: ", pf.describe(cfg, false));
        }
        if !pf.exists(cfg) {
            if debug {
                eprintln!("file doesn't exist");
            }
            continue;
        }
        let found = pf.find_in_cache(&cache as &dyn PkgFileCache, cfg);
        if found == 0 {
            if debug {
                eprintln!("FindInCache returned end-Pointer");
            }
            bail!();
        }
        let id = cache.pf_id(found) as usize;
        if id < visited.len() {
            visited[id] = true;
        }
        if debug {
            eprintln!("with ID {id} is valid");
        }
    }
    for (i, v) in visited.iter().enumerate() {
        if !v {
            if debug {
                eprintln!("PkgFile with ID{i} wasn't visited");
            }
            bail!();
        }
    }

    if err::pending_error() {
        if debug {
            eprintln!("Validity failed because of pending errors:");
            err::dump_errors(MsgType::Debug);
        }
        bail!();
    }

    err::revert_to_stack();
    Some(image)
}

/// `ComputeSize` — total index size for the progress meter.
fn compute_size(list: Option<&SourceList>, files: &[IndexFile], cfg: &Config) -> u64 {
    let mut total = 0u64;
    if let Some(l) = list {
        for ri in &l.items {
            for f in ri.get_index_files(cfg) {
                if f.has_packages(cfg) {
                    total += f.size(cfg);
                }
            }
        }
    }
    for f in files {
        if !f.has_packages(cfg) {
            continue;
        }
        total += f.size(cfg);
    }
    total
}

/// `BuildCache` — merge release indexes then the file range.
fn build_cache(
    gen: &mut Gen,
    list: Option<&SourceList>,
    files: &[IndexFile],
    current_size: &mut u64,
    total_size: u64,
    cfg: &Config,
) -> bool {
    let mut merge_failure = false;

    macro_rules! index_file_merge {
        ($i:expr) => {{
            let i: &IndexFile = $i;
            if i.has_packages(cfg) && !merge_failure && i.exists(cfg) {
                if i.find_in_cache(gen, cfg) != 0 {
                    err::warning(format!(
                        "Duplicate sources.list entry {}",
                        i.describe(cfg, false)
                    ));
                } else {
                    let size = i.size(cfg);
                    progress::overall_progress(
                        *current_size,
                        total_size,
                        size,
                        "Reading package lists",
                    );
                    *current_size += size;
                    if i.merge(gen, cfg).is_err() {
                        merge_failure = true;
                    }
                }
            }
        }};
    }

    if let Some(l) = list {
        for ri in &l.items {
            if ri.find_in_cache(gen, cfg, false) != 0 {
                err::warning(format!("Duplicate sources.list entry {}", ri.describe(cfg)));
                continue;
            }
            if !ri.merge(gen, cfg) {
                return false;
            }
            for f in ri.get_index_files(cfg) {
                index_file_merge!(&f);
            }
            if merge_failure {
                return false;
            }
        }
    }

    if !files.is_empty() {
        // upstream ignores the SelectReleaseFile("","") result
        let _ = gen.select_release_file("", "");
        for f in files {
            index_file_merge!(f);
        }
        if merge_failure {
            return false;
        }
    }
    true
}

/// `writeBackMMapToFile` — WriteAtomic (temp+rename), 0644, header
/// rewrite with Dirty=false + CacheFileSize=CacheHash().
fn write_back_mmap_to_file(gen: &mut Gen, file_name: &str) -> bool {
    if file_name == "/dev/null" {
        return true;
    }
    // FileFd(FileName, WriteAtomic) — mkstemp in the same dir + rename.
    let dir = genutil::fl_not_file(file_name);
    let base = genutil::fl_not_dir(file_name);
    let tmp = format!("{}{}.tmp.{}", dir, base, std::process::id());
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(_) => return false,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o644));
    }
    // sync_pools first: upstream Header.Pools aliases the allocator.
    gen.sync_pools();
    // Write out the main data
    if f.write_all(gen.map_data()).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    // Write out the proper header: Dirty=false, CacheFileSize=CacheHash
    gen.set_header_dirty(false);
    gen.set_header_cache_file_size();
    let header_ok = f.seek(std::io::SeekFrom::Start(0)).is_ok()
        && f.write_all(&gen.map_data()[..crate::gen::HEADER_SZ])
            .is_ok();
    gen.set_header_dirty(true);
    let sync_ok = f.sync_all().is_ok();
    drop(f);
    if !header_ok || !sync_ok {
        let _ = std::fs::remove_file(&tmp);
        err::error("IO Error saving source cache".into());
        return false;
    }
    if std::fs::rename(&tmp, file_name).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    true
}

/// `loadBackMMapFromFile` — adopt the validated image into a DynamicMmap
/// and construct a generator over it (`Gen->Start` else-branch).
fn load_back_mmap_from_file(image: &[u8], cfg: Config) -> Option<Gen> {
    let map = DynamicMmap::from_image(image.to_vec(), crate::gen::HEADER_POOLS_OFF);
    let mut gen = Gen::with_map(cfg, map);
    // Start() — the pre-populated-map branch inside `start` mirrors
    // upstream (ReMap check, VS-label check, Dirty=true).
    let arch = gen.cfg.find("APT::Architecture", "");
    if gen.start(&arch, VS_LABEL).is_err() {
        return None;
    }
    Some(gen)
}

/// `pkgCacheGenerator::MakeStatusCache` — the full pipeline.
/// Returns the final map image (`OutMap`) on success.
fn make_status_cache(list: &mut SourceList, cfg: &mut Config) -> Option<DynamicMmap> {
    let debug = cfg.find_b("Debug::pkgCacheGen", false);

    // Files = status files (_system->AddStatusFiles)
    let mut files: Vec<IndexFile> = Vec::new();
    if !add_status_files(&mut files, cfg) {
        return None;
    }

    // Decide if we can write to the files..
    let cache_file_name = cfg.find_file("Dir::Cache::pkgcache", "pkgcache.bin");
    let src_cache_file_name = cfg.find_file("Dir::Cache::srcpkgcache", "srcpkgcache.bin");

    // ensure the cache directory exists
    if !cache_file_name.is_empty() || !src_cache_file_name.is_empty() {
        let mut dir = cfg.find_dir("Dir::Cache", "");
        let len = dir.len();
        if len > 5 && dir.ends_with("/apt/") {
            dir.truncate(len - 5);
        }
        if !cache_file_name.is_empty() {
            create_directory(&dir, &genutil::fl_not_file(&cache_file_name));
        }
        if !src_cache_file_name.is_empty() {
            create_directory(&dir, &genutil::fl_not_file(&src_cache_file_name));
        }
    }

    progress::overall_progress(0, 1, 1, "Reading package lists");

    let mut pkgcache_fine = false;
    let mut srcpkgcache_fine = false;
    let volatile_fine = list.volatile_files.is_empty();

    let mut pkgcache_image: Option<Vec<u8>> = None;
    let mut srcpkgcache_image: Option<Vec<u8>> = None;

    if let Some(v) = check_validity(cfg, &cache_file_name, list, &files) {
        if debug {
            eprintln!("pkgcache.bin is valid - no need to build any cache");
        }
        pkgcache_fine = true;
        srcpkgcache_fine = true;
        // Upstream keeps the CacheFile fd open for the volatile path
        // even when OutMap isn't requested.
        pkgcache_image = Some(v);
    }

    if !pkgcache_fine {
        if let Some(v) = check_validity(cfg, &src_cache_file_name, list, &[]) {
            if debug {
                eprintln!("srcpkgcache.bin is valid - it can be reused");
            }
            srcpkgcache_fine = true;
            srcpkgcache_image = Some(v);
        }
    }

    if volatile_fine && srcpkgcache_fine && pkgcache_fine {
        progress::overall_progress(1, 1, 1, "Reading package lists");
        // OutMap = the validated pkgcache image.
        return pkgcache_image
            .map(|image| DynamicMmap::from_image(image, crate::gen::HEADER_POOLS_OFF));
    }

    let mut writeable = false;
    if !srcpkgcache_fine || !pkgcache_fine {
        if !cache_file_name.is_empty() {
            writeable = dir_writable(&genutil::fl_not_file(&cache_file_name));
        } else if !src_cache_file_name.is_empty() {
            writeable = dir_writable(&genutil::fl_not_file(&src_cache_file_name));
        }
        if debug {
            eprintln!(
                "Do we have write-access to the cache files? {}",
                if writeable { "YES" } else { "NO" }
            );
        }
    }

    // At this point we know we need to construct something.
    let mut gen: Option<Gen> = None;
    let mut current_size: u64 = 0;
    let volatile_files = list.volatile_files.clone();
    let mut total_size = compute_size(None, &volatile_files, cfg);

    if srcpkgcache_fine && !pkgcache_fine {
        if debug {
            eprintln!("srcpkgcache.bin was valid - populate MMap with it");
        }
        let image = srcpkgcache_image.take()?;
        gen = load_back_mmap_from_file(&image, cfg.clone());
        gen.as_ref()?;
        total_size += compute_size(None, &files, cfg);
    } else if !srcpkgcache_fine {
        if debug {
            eprintln!("srcpkgcache.bin is NOT valid - rebuild");
        }
        let arch = cfg.find("APT::Architecture", "");
        let mut g = Gen::new(cfg.clone());
        if g.start(&arch, VS_LABEL).is_err() {
            return None;
        }
        total_size += compute_size(Some(list), &[], cfg);
        if !build_cache(&mut g, Some(list), &[], &mut current_size, total_size, cfg) {
            return None;
        }
        if writeable
            && !src_cache_file_name.is_empty()
            && !write_back_mmap_to_file(&mut g, &src_cache_file_name)
        {
            return None;
        }
        gen = Some(g);
    }

    if !pkgcache_fine {
        if debug {
            eprintln!("Building status cache in pkgcache.bin now");
        }
        let g = gen.as_mut()?;
        if !build_cache(g, None, &files, &mut current_size, total_size, cfg) {
            return None;
        }
        if writeable && !cache_file_name.is_empty() && !write_back_mmap_to_file(g, &cache_file_name)
        {
            return None;
        }
    }

    if debug {
        eprintln!(
            "Caches done. {}",
            if volatile_fine {
                "No volatile files, so we are done here."
            } else {
                "Now bring in the volatile files"
            }
        );
    }

    if !volatile_fine {
        if gen.is_none() {
            if debug {
                eprintln!("Populate new MMap with cachefile contents");
            }
            let image = pkgcache_image.take()?;
            gen = load_back_mmap_from_file(&image, cfg.clone());
            gen.as_ref()?;
        }
        let g = gen.as_mut()?;
        let files = list.volatile_files.clone();
        if !build_cache(g, None, &files, &mut current_size, total_size, cfg) {
            return None;
        }
    }

    if debug {
        eprintln!("Everything is ready for shipping");
    }
    // ~pkgCacheGenerator — clear Dirty and stamp CacheFileSize in the
    // in-memory header so `new pkgCache(Map)` (ReMap) accepts it.
    gen.map(|mut g| {
        if !err::pending_error() {
            g.set_header_dirty(false);
            g.set_header_cache_file_size();
        }
        g.into_map()
    })
}

/// `access(path, W_OK) == 0` on the cache directory.
fn dir_writable(dir: &str) -> bool {
    // access(W_OK) on a directory — probe with create+remove.
    let probe = format!("{dir}.sigmaos-apt-cache-probe");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// `CreateDirectory(Parent, Path)` — mkdir -p of `Path`'s components
/// below `Parent` (upstream refuses paths outside Parent).
fn create_directory(parent: &str, path: &str) {
    if parent.is_empty() || path.is_empty() {
        return;
    }
    if genutil::directory_exists(path) {
        return;
    }
    if !genutil::directory_exists(parent) {
        return;
    }
    if !path.starts_with(parent) {
        return;
    }
    let mut progress = parent.trim_end_matches('/').to_string();
    for d in path[parent.len()..].split('/') {
        if d.is_empty() {
            continue;
        }
        if !progress.ends_with('/') {
            progress.push('/');
        }
        progress.push_str(d);
        if genutil::directory_exists(&progress) {
            continue;
        }
        let _ = std::fs::create_dir(&progress);
    }
}

// ---------------------------------------------------------------------------
// pkgCacheFile::BuildCaches — the command entry point
// ---------------------------------------------------------------------------

/// `pkgCacheFile::BuildCaches(Progress, WithLock=true)`.
/// Returns true on success; queued messages determine the exit code.
pub fn build_caches(cfg: &mut Config) -> bool {
    // ScopedErrorMerge — the whole body runs under PushToStack and
    // merges its messages back at the end.
    err::push_to_stack();

    if !cfg.find_b("pkgCacheFile::Generate", true) {
        // Read-only path: open the existing cache without building.
        let path = cfg.find_file("Dir::Cache::pkgcache", "pkgcache.bin");
        let ok = match std::fs::read(&path) {
            Ok(d) => match cache::decode_bytes(&d, cfg) {
                Ok(_) => true,
                Err(cache::CacheError::Invalid(m)) | Err(cache::CacheError::Io(m)) => {
                    err::error(m);
                    false
                }
            },
            Err(_) => false,
        };
        err::merge_with_stack();
        return ok && !err::pending_error();
    }

    // WithLock
    if !system_lock(cfg) {
        err::merge_with_stack();
        return false;
    }

    if err::pending_error() {
        err::merge_with_stack();
        return false;
    }

    // BuildSourceList
    let mut list = SourceList::new();
    if !list.read_main_list(cfg) {
        err::error("The list of sources could not be read.".into());
        err::merge_with_stack();
        return false;
    }

    // debSystem::Initialize — Dir::State::status default (pkgInitSystem).
    if !cfg.exists("Dir::State::status") {
        let loc = dpkg_status_location(cfg);
        cfg.set("Dir::State::status", &loc);
    }

    // MakeStatusCache
    let out_map = make_status_cache(&mut list, cfg);
    progress::done();
    let res = out_map.is_some();
    if !res {
        err::error("The package lists or status file could not be parsed or opened.".into());
        err::merge_with_stack();
        return false;
    }

    /* This sux, remove it someday */
    if err::pending_error() {
        err::warning("You may want to run apt-get update to correct these problems".into());
    }

    // `Cache.reset(new pkgCache(Map.get()))` — validate the produced
    // image; ctor queues the ReMap error on failure.
    let image = out_map.map(|m| m.data().to_vec()).unwrap_or_default();
    if let Err(cache::CacheError::Invalid(m)) | Err(cache::CacheError::Io(m)) =
        cache::decode_bytes(&image, cfg)
    {
        err::error(m);
    }
    let ok = !err::pending_error();
    err::merge_with_stack();
    ok
}
