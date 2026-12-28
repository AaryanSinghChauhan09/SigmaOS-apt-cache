//! DynamicMMap — the growable cache-image allocator.
//!
//! Port of `apt-pkg/contrib/mmap.cc` relevant to the in-memory
//! (`Fd == 0`) case used by `pkgCacheGenerator::MakeStatusCache`.
//! Only `iSize` (the used prefix) is observable: the anonymous
//! workspace never reaches the output file, so growth is just a Vec
//! resize. Allocation offsets, pool bookkeeping and the string
//! length-prefix layout are reproduced exactly.

/// One `DynamicMMap::Pool` entry: (ItemSize, Start, Count).
#[derive(Debug, Clone, Copy, Default)]
pub struct Pool {
    pub item_size: u64,
    pub start: u64,
    pub count: u64,
}

pub const POOL_COUNT: usize = 26;

pub struct DynamicMmap {
    /// File image; `data.len() == isize` at all times (allocated but
    /// unwritten gaps stay zeroed like the anonymous mmap).
    data: Vec<u8>,
    /// `iSize` — next free byte offset.
    pub isize: u64,
    pools: [Pool; POOL_COUNT],
    // Number of pool slots in use (mirrors `Pools`/`PoolCount` —
    // upstream scans all 26 slots, ItemSize==0 marks free).
    // `work_space` from the ctor only sizes the anonymous reservation —
    // unobservable, so it is not stored.
}

impl DynamicMmap {
    /// `DynamicMMap(Flags, WorkSpace, Grow, Limit)` non-file ctor.
    /// `work_space` only sizes the anonymous reservation — unobservable.
    pub fn new(work_space: u64) -> Self {
        let _ = work_space;
        Self {
            data: Vec::new(),
            isize: 0,
            pools: [Pool::default(); POOL_COUNT],
        }
    }

    /// Bytes written so far — `Map->Size()`.
    #[inline]
    pub fn size(&self) -> u64 {
        self.isize
    }

    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    #[inline]
    pub fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Adopt an existing cache-file image (`loadBackMMapFromFile`):
    /// `iSize` becomes the file size and `UsePools` reads the pool
    /// table out of the header image at `pools_offset`.
    pub fn from_image(data: Vec<u8>, pools_offset: usize) -> Self {
        let mut pools = [Pool::default(); POOL_COUNT];
        if data.len() >= pools_offset + POOL_COUNT * 24 {
            for (i, p) in pools.iter_mut().enumerate() {
                let o = pools_offset + i * 24;
                p.item_size = u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
                p.start = u64::from_le_bytes(data[o + 8..o + 16].try_into().unwrap());
                p.count = u64::from_le_bytes(data[o + 16..o + 24].try_into().unwrap());
            }
        }
        let isize = data.len() as u64;
        Self { data, isize, pools }
    }

    /// `DynamicMMap::Pools` snapshot for the header.
    #[inline]
    pub fn pools(&self) -> &[Pool; POOL_COUNT] {
        &self.pools
    }

    /// `DynamicMMap::RawAllocate(Size, Aln)`.
    ///
    /// NOTE the upstream quirk: `Result += Aln - (iSize % Aln)` — when
    /// `iSize` is already aligned this still advances a full `Aln`,
    /// leaving a gap. Ported literally.
    pub fn raw_allocate(&mut self, size: u64, aln: u64) -> u64 {
        let mut result = self.isize;
        if aln != 0 {
            result += aln - (self.isize % aln);
        }
        self.isize = result + size;
        // grow: ensure backing store covers iSize, zero-filled
        if self.data.len() < self.isize as usize {
            self.data.resize(self.isize as usize, 0);
        }
        result
    }

    /// `DynamicMMap::Allocate(ItemSize)` — pooled aligned allocation.
    /// Returns the element index (`Result / ItemSize`).
    pub fn allocate(&mut self, item_size: u64) -> u64 {
        debug_assert!(item_size != 0);
        // find pool with matching ItemSize
        let mut i = 0usize;
        while i < POOL_COUNT && self.pools[i].item_size != item_size {
            i += 1;
        }
        if i == POOL_COUNT {
            // no matching pool — claim a free slot
            i = 0;
            while i < POOL_COUNT && self.pools[i].item_size != 0 {
                i += 1;
            }
            if i == POOL_COUNT {
                // "Ran out of allocation pools"
                return 0;
            }
            self.pools[i].item_size = item_size;
            self.pools[i].count = 0;
        }

        let result;
        if self.pools[i].count == 0 {
            let size = 20 * 1024u64;
            self.pools[i].count = size / item_size;
            result = self.raw_allocate(size, item_size);
            self.pools[i].start = result;
        } else {
            result = self.pools[i].start;
        }
        self.pools[i].count -= 1;
        self.pools[i].start += item_size;
        result / item_size
    }

    /// `DynamicMMap::WriteString` — u16 length prefix + bytes + NUL,
    /// 2-byte aligned via RawAllocate. Returns the offset of the string
    /// data (after the length prefix); 0 on failure.
    pub fn write_string(&mut self, s: &[u8]) -> u64 {
        let len = s.len() as u64;
        if len >= u16::MAX as u64 {
            // upstream abort()s — treat as fatal error upstream of us
            panic!("string too long for cache");
        }
        let result = self.raw_allocate(len + 1 + 2, 2);
        let p = result as usize;
        self.data[p..p + 2].copy_from_slice(&(len as u16).to_le_bytes());
        let sp = p + 2;
        self.data[sp..sp + len as usize].copy_from_slice(s);
        self.data[sp + len as usize] = 0;
        result + 2
    }
}
