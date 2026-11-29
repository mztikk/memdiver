//! Generic snapshot memory and region-readability caching.
//!
//! These types contain no game structure knowledge. They answer one hot-path
//! question cheaply: which address ranges have been confirmed readable since
//! the caller last said game code may have run.

use memdiver_core::{Address, Memory};

/// Lowest address accepted in a 32-bit user address space.
pub const MIN_USER_ADDRESS: u64 = 0x0001_0000;
/// First address past a 32-bit user address space.
pub const MAX_USER_ADDRESS_EXCLUSIVE: u64 = 0x1_0000_0000;
/// Highest pointer value a 32-bit object walk follows.
pub const MAX_USER_POINTER: u64 = 0xFFFF_0000;

/// Why a block could not be copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadFault {
    /// The range overflows the address space (or leaves a consumer's
    /// explicitly configured user address space).
    OutOfRange,
    /// Part of the range is not committed, readable memory.
    Unreadable,
    /// The reader is bound to another thread or to none yet.
    WrongThread,
    /// The backend refused the read.
    Backend,
}

impl ReadFault {
    /// Short stable text for diagnostics.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::OutOfRange => "out_of_range",
            Self::Unreadable => "unreadable",
            Self::WrongThread => "wrong_thread",
            Self::Backend => "backend",
        }
    }
}

/// Caller-buffer block copies used by snapshot-style walks.
pub trait SnapshotMemory {
    /// Copies exactly `out.len()` bytes at `address` into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`ReadFault`] when any byte of the range cannot be read. The
    /// contents of `out` are unspecified on failure unless a backend documents
    /// a transferred prefix.
    fn read_into(&self, address: Address, out: &mut [u8]) -> std::result::Result<(), ReadFault>;

    /// Forgets every non-lasting range confirmed readable so far.
    fn invalidate(&self) {}

    /// Reads the `u32` at `context + field`, or `None` for a null, invalid,
    /// misaligned or unreadable context.
    ///
    /// Context pointers are checked against the 32-bit WoW object-pointer
    /// window ([`is_user_pointer`]): a context outside it (for example a
    /// 64-bit heap pointer) yields `None`.
    fn frame_stamp(&self, context_static: Address, field: u32) -> Option<u32> {
        let context = u64::from(read_u32(self, context_static).ok()?);
        if !is_user_pointer(context) || context % 4 != 0 {
            return None;
        }
        read_u32(self, Address::new(context.checked_add(u64::from(field))?)).ok()
    }
}

/// Reads a little-endian `u32`.
pub fn read_u32<M: SnapshotMemory + ?Sized>(
    memory: &M,
    address: Address,
) -> std::result::Result<u32, ReadFault> {
    let mut bytes = [0_u8; 4];
    memory.read_into(address, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

/// Reads a little-endian `u64`.
pub fn read_u64<M: SnapshotMemory + ?Sized>(
    memory: &M,
    address: Address,
) -> std::result::Result<u64, ReadFault> {
    let mut bytes = [0_u8; 8];
    memory.read_into(address, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

/// Returns `true` for a plausible 32-bit user-space object pointer.
#[must_use]
pub const fn is_user_pointer(pointer: u64) -> bool {
    pointer >= MIN_USER_ADDRESS && pointer < MAX_USER_POINTER
}

/// Returns `true` when `[address, address + len)` lies in 32-bit user space.
#[must_use]
pub fn range_in_user_space(address: Address, len: usize) -> bool {
    let start = address.get();
    start >= MIN_USER_ADDRESS
        && start
            .checked_add(len as u64)
            .is_some_and(|end| end <= MAX_USER_ADDRESS_EXCLUSIVE)
}

/// [`SnapshotMemory`] over any memdiver [`Memory`].
///
/// The adapter is portable: it rejects only ranges that overflow the address
/// space ([`ReadFault::OutOfRange`]); every other question goes to the
/// wrapped [`Memory`]. Consumers with a 32-bit address window (the WoW
/// clients) apply [`range_in_user_space`] explicitly before reading.
#[derive(Clone, Copy)]
pub struct AccessMemory<'a>(pub &'a (dyn Memory + 'a));

impl std::fmt::Debug for AccessMemory<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessMemory")
            .field("pid", &self.0.pid())
            .finish_non_exhaustive()
    }
}

impl SnapshotMemory for AccessMemory<'_> {
    fn read_into(&self, address: Address, out: &mut [u8]) -> std::result::Result<(), ReadFault> {
        if address.get().checked_add(out.len() as u64).is_none() {
            return Err(ReadFault::OutOfRange);
        }
        self.0.read_into(address, out).map_err(|error| match error {
            memdiver_core::Error::AddressRange { .. } => ReadFault::OutOfRange,
            memdiver_core::Error::MemoryRange { .. } | memdiver_core::Error::PartialRead { .. } => {
                ReadFault::Unreadable
            }
            _ => ReadFault::Backend,
        })
    }
}

fn bytes_at<const N: usize>(block: &[u8], offset: u32) -> Option<[u8; N]> {
    let start = usize::try_from(offset).ok()?;
    block
        .get(start..start.checked_add(N)?)
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
}

/// Reads a little-endian `u32` field from a copied block.
pub fn field_u32(block: &[u8], offset: u32) -> Option<u32> {
    bytes_at(block, offset).map(u32::from_le_bytes)
}

/// Reads a little-endian `u64` field from a copied block.
pub fn field_u64(block: &[u8], offset: u32) -> Option<u64> {
    bytes_at(block, offset).map(u64::from_le_bytes)
}

/// Reads a little-endian `f32` field from a copied block.
pub fn field_f32(block: &[u8], offset: u32) -> Option<f32> {
    field_u32(block, offset).map(f32::from_bits)
}

/// One address range a memory query answered for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// First address of the range.
    pub start: u64,
    /// First address past the range.
    pub end: u64,
    /// Whether every page is committed and readable without a guard.
    pub readable: bool,
}

/// Ranges confirmed readable since the last non-lasting clear.
///
/// A miss calls `query` once and remembers readable answers. Unreadable
/// answers are never kept. Ranges wholly inside optional lasting bounds
/// survive [`RegionCache::clear`].
#[derive(Debug, Default)]
pub struct RegionCache {
    regions: Vec<(u64, u64)>,
    lasting: Vec<(u64, u64)>,
    lasting_bounds: Option<(u64, u64)>,
    queries: u64,
}

impl RegionCache {
    /// Most ranges retained before the cache starts over.
    pub const CAPACITY: usize = 128;

    /// An empty cache.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            regions: Vec::new(),
            lasting: Vec::new(),
            lasting_bounds: None,
            queries: 0,
        }
    }

    /// An empty cache whose answers wholly inside `[start, end)` survive
    /// clears. An empty or inverted range keeps nothing.
    #[must_use]
    pub fn with_lasting_bounds(start: u64, end: u64) -> Self {
        Self {
            lasting_bounds: (start < end).then_some((start, end)),
            ..Self::new()
        }
    }

    /// Forgets every non-lasting range.
    pub fn clear(&mut self) {
        self.regions.clear();
    }

    fn lasting_end(&self, cursor: u64) -> Option<u64> {
        self.lasting
            .iter()
            .find(|(start, end)| *start <= cursor && cursor < *end)
            .map(|(_, end)| *end)
    }

    fn keep_lasting(&mut self, region: &Region) -> bool {
        let (low, high) = match self.lasting_bounds {
            Some(bounds) => bounds,
            None => return false,
        };
        if region.start < low || region.end > high {
            return false;
        }
        if self.lasting.len() >= Self::CAPACITY {
            self.lasting.clear();
        }
        self.lasting
            .retain(|(start, end)| *end <= region.start || *start >= region.end);
        self.lasting.push((region.start, region.end));
        true
    }

    /// Number of query calls since this cache was created.
    #[must_use]
    pub const fn queries(&self) -> u64 {
        self.queries
    }

    /// Number of non-lasting ranges remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.regions.len()
    }

    /// Returns `true` when no non-lasting range is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    /// Returns `true` when every byte of `[address, address + len)` is
    /// readable, following adjacent ranges.
    pub fn covers(
        &mut self,
        address: u64,
        len: usize,
        mut query: impl FnMut(u64) -> Option<Region>,
    ) -> bool {
        let Some(end) = address.checked_add(len as u64) else {
            return false;
        };
        let mut cursor = address;
        while cursor < end {
            if let Some(lasting_end) = self.lasting_end(cursor) {
                cursor = lasting_end;
                continue;
            }
            let position = self.regions.partition_point(|(start, _)| *start <= cursor);
            if let Some((_, region_end)) = position
                .checked_sub(1)
                .and_then(|index| self.regions.get(index))
            {
                if *region_end > cursor {
                    cursor = *region_end;
                    continue;
                }
            }
            self.queries += 1;
            let Some(region) = query(cursor) else {
                return false;
            };
            if !region.readable || region.start > cursor || region.end <= cursor {
                return false;
            }
            if self.keep_lasting(&region) {
                cursor = region.end;
                continue;
            }
            if self.regions.len() >= Self::CAPACITY {
                self.regions.clear();
            }
            let position = self
                .regions
                .partition_point(|(start, _)| *start < region.start);
            let mut last = position;
            while self
                .regions
                .get(last)
                .is_some_and(|(start, _)| *start < region.end)
            {
                last += 1;
            }
            self.regions
                .splice(position..last, [(region.start, region.end)]);
            if let Some(previous) = position.checked_sub(1) {
                if let Some((_, previous_end)) = self.regions.get_mut(previous) {
                    if *previous_end > region.start {
                        *previous_end = region.start;
                    }
                }
            }
            cursor = region.end;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memdiver_core::testing::BufferMemory;
    use memdiver_core::{MemoryExt, Protection, Region as CoreRegion, RegionKind};

    fn region(start: u64, end: u64, readable: bool) -> Option<Region> {
        Some(Region {
            start,
            end,
            readable,
        })
    }

    #[test]
    fn fields_decode_little_endian_and_reject_short_blocks() {
        let block = [1_u8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0x80, 0x3F];
        assert_eq!(field_u32(&block, 0), Some(1));
        assert_eq!(field_u64(&block, 0), Some(0x0000_0002_0000_0001));
        assert_eq!(field_f32(&block, 8), Some(1.0));
        assert_eq!(field_u32(&block, 9), None);
        assert_eq!(field_u64(&block, 8), None);
        assert_eq!(field_u32(&block, u32::MAX), None);
    }

    #[test]
    fn adapter_copies_and_maps_faults() {
        let memory = BufferMemory::from_bytes(Address::new(0x1000_0000), vec![0; 0x1000]);
        memory
            .write_u32(Address::new(0x1000_0010), 0xDEAD_BEEF)
            .unwrap();
        let access = AccessMemory(&memory);
        assert_eq!(
            read_u32(&access, Address::new(0x1000_0010)),
            Ok(0xDEAD_BEEF)
        );
        assert_eq!(
            read_u64(&access, Address::new(0x1000_0010)),
            Ok(0xDEAD_BEEF)
        );
        assert_eq!(
            read_u32(&access, Address::new(0x3000_0000)),
            Err(ReadFault::Unreadable)
        );
        // The portable adapter imposes no 32-bit window: a low address is
        // delegated to the backend, which reports it as unreadable.
        assert_eq!(
            read_u32(&access, Address::new(0x10)),
            Err(ReadFault::Unreadable)
        );
        // Only an overflowing range is out of range for the adapter.
        assert_eq!(
            read_u32(&access, Address::new(u64::MAX - 2)),
            Err(ReadFault::OutOfRange)
        );
        // The 32-bit WoW window stays an explicit helper for consumers.
        assert!(!range_in_user_space(Address::new(0x10), 4));
        assert!(range_in_user_space(Address::new(0x1000_0000), 4));
        assert!(!range_in_user_space(Address::new(0x10), usize::MAX));
    }

    #[test]
    fn adapter_distinguishes_backend_failures() {
        struct Broken;
        impl Memory for Broken {
            fn read(&self, _address: Address, _out: &mut [u8]) -> memdiver_core::Result<()> {
                Err(memdiver_core::Error::Unsupported {
                    operation: "test",
                    reason: "broken backend",
                })
            }

            fn write(&self, _address: Address, _bytes: &[u8]) -> memdiver_core::Result<()> {
                Err(memdiver_core::Error::Unsupported {
                    operation: "test",
                    reason: "broken backend",
                })
            }

            fn query(&self, _address: Address) -> memdiver_core::Result<Option<CoreRegion>> {
                Ok(None)
            }

            fn regions(&self) -> memdiver_core::Result<Vec<CoreRegion>> {
                Ok(Vec::new())
            }
        }

        let access = AccessMemory(&Broken);
        assert_eq!(
            read_u32(&access, Address::new(0x1000_0000)),
            Err(ReadFault::Backend)
        );
    }

    #[test]
    fn frame_stamp_follows_context_static() {
        let memory = BufferMemory::from_bytes(Address::new(0x1000_0000), vec![0; 0x1000]);
        let access = AccessMemory(&memory);
        let context_static = Address::new(0x1000_0000);
        assert_eq!(access.frame_stamp(context_static, 0x50), None);
        memory.write_u32(context_static, 0x1000_0400).unwrap();
        memory
            .write_u32(Address::new(0x1000_0450), 123_456)
            .unwrap();
        assert_eq!(access.frame_stamp(context_static, 0x50), Some(123_456));
        memory.write_u32(context_static, 0x1000_0401).unwrap();
        assert_eq!(access.frame_stamp(context_static, 0x50), None);
    }

    #[test]
    fn cache_asks_once_per_region_and_spans_adjacent_ranges() {
        let mut cache = RegionCache::new();
        let asked = std::cell::RefCell::new(Vec::new());
        let query = |address: u64| {
            asked.borrow_mut().push(address);
            region(0x1000, 0x3000, true)
        };
        assert!(cache.covers(0x1800, 0x100, query));
        assert!(cache.covers(0x1000, 0x2000, query));
        assert_eq!(*asked.borrow(), [0x1800]);
        assert_eq!((cache.len(), cache.queries()), (1, 1));

        let layout = |address: u64| match address {
            0x1000..0x2000 => region(0x1000, 0x2000, true),
            0x2000..0x3000 => region(0x2000, 0x3000, true),
            _ => None,
        };
        assert!(cache.covers(0x1FF0, 0x20, layout));
    }

    #[test]
    fn bad_answers_are_refused_and_not_remembered() {
        let mut cache = RegionCache::new();
        assert!(!cache.covers(0x1800, 4, |_| region(0x2000, 0x3000, true)));
        assert!(!cache.covers(0x1800, 4, |_| region(0x1000, 0x1800, true)));
        assert!(!cache.covers(0x2FF0, 0x20, |_| region(0x3000, 0x4000, false)));
        assert!(cache.is_empty());
    }

    #[test]
    fn grown_region_replaces_covered_ranges() {
        let mut cache = RegionCache::new();
        assert!(cache.covers(0x1000, 4, |_| region(0x1000, 0x2000, true)));
        assert!(cache.covers(0x3000, 4, |_| region(0x3000, 0x4000, true)));
        assert!(cache.covers(0x2000, 0x1000, |_| region(0x1000, 0x4000, true)));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn lasting_answers_survive_clear() {
        let mut cache = RegionCache::with_lasting_bounds(0x40_0000, 0x80_0000);
        let asked = std::cell::RefCell::new(Vec::new());
        let layout = |address: u64| {
            asked.borrow_mut().push(address);
            match address {
                0x40_0000..0x50_0000 => region(0x40_0000, 0x50_0000, true),
                _ => region(0x1000_0000, 0x1001_0000, true),
            }
        };
        assert!(cache.covers(0x40_1000, 4, layout));
        assert!(cache.covers(0x1000_0010, 4, layout));
        cache.clear();
        asked.borrow_mut().clear();
        assert!(cache.covers(0x40_2000, 4, layout));
        assert!(cache.covers(0x1000_0010, 4, layout));
        assert_eq!(*asked.borrow(), [0x1000_0010]);
    }

    #[test]
    fn full_cache_starts_over() {
        let mut cache = RegionCache::new();
        for index in 0..=RegionCache::CAPACITY as u64 {
            let start = 0x10_0000 + index * 0x2000;
            assert!(cache.covers(start, 4, |_| region(start, start + 0x1000, true)));
        }
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn core_regions_can_be_constructed() {
        let region = CoreRegion::new(
            Address::new(0x1000),
            0x1000,
            Protection::READ,
            RegionKind::Private,
            None,
        );
        assert!(region.contains(Address::new(0x1800)));
    }

    #[test]
    fn frame_stamp_refuses_unmapped_contexts() {
        let memory = BufferMemory::from_bytes(Address::new(0x1000_0000), vec![0; 0x1000]);
        let access = AccessMemory(&memory);
        let context_static = Address::new(0x1000_0000);
        // The context static itself is unmapped.
        assert_eq!(access.frame_stamp(Address::new(0x3000_0000), 0x50), None);
        // The context pointer names unmapped memory: the field read fails.
        memory.write_u32(context_static, 0x3000_0400).unwrap();
        assert_eq!(access.frame_stamp(context_static, 0x50), None);
    }

    #[test]
    fn covers_refuses_overflowing_ranges_and_queries_nothing() {
        let mut cache = RegionCache::new();
        let asked = std::cell::Cell::new(0_u64);
        let query = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x1000, 0x3000, true)
        };
        assert!(!cache.covers(u64::MAX - 2, 8, &query));
        assert_eq!(asked.get(), 0);
    }

    #[test]
    fn empty_ranges_are_covered_without_a_query() {
        let mut cache = RegionCache::new();
        let asked = std::cell::Cell::new(0_u64);
        let query = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x1000, 0x3000, true)
        };
        assert!(cache.covers(0x9999, 0, &query));
        assert_eq!(asked.get(), 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn a_query_without_an_answer_is_a_refusal() {
        let mut cache = RegionCache::new();
        assert!(!cache.covers(0x1800, 4, |_| None));
        assert!(cache.is_empty());
    }

    #[test]
    fn one_past_a_region_is_refused_and_requeried_after_clear() {
        let mut cache = RegionCache::new();
        let asked = std::cell::Cell::new(0_u64);
        let query = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x1000, 0x2000, true)
        };
        assert!(cache.covers(0x1800, 4, &query));
        // The first byte past the region is not covered by it.
        assert!(!cache.covers(0x2000, 4, &query));
        assert_eq!(asked.get(), 2);
        cache.clear();
        assert!(cache.covers(0x1800, 4, &query));
        assert_eq!(asked.get(), 3);
    }

    #[test]
    fn a_grown_region_answers_without_a_requery() {
        let mut cache = RegionCache::new();
        assert!(cache.covers(0x1000, 4, |_| region(0x1000, 0x2000, true)));
        assert!(cache.covers(0x3000, 4, |_| region(0x3000, 0x4000, true)));
        assert!(cache.covers(0x2000, 0x1000, |_| region(0x1000, 0x4000, true)));
        assert_eq!(cache.len(), 1);
        let asked = std::cell::Cell::new(0_u64);
        let query = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x1000, 0x4000, true)
        };
        assert!(cache.covers(0x3800, 4, &query));
        assert_eq!(asked.get(), 0);
    }

    #[test]
    fn lasting_bounds_reject_regions_that_cross_them() {
        let mut cache = RegionCache::with_lasting_bounds(0x40_0000, 0x80_0000);
        let asked = std::cell::Cell::new(0_u64);
        let crossing_low = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x3F_0000, 0x50_0000, true)
        };
        assert!(cache.covers(0x40_1000, 4, &crossing_low));
        cache.clear();
        assert!(cache.covers(0x40_1000, 4, &crossing_low));
        assert_eq!(asked.get(), 2, "a crossing region must not survive clear");

        let crossing_high = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x70_0000, 0x90_0000, true)
        };
        assert!(cache.covers(0x70_1000, 4, &crossing_high));
        cache.clear();
        assert!(cache.covers(0x70_1000, 4, &crossing_high));
        assert_eq!(asked.get(), 4, "a crossing region must not survive clear");
    }

    #[test]
    fn a_spanning_block_queries_only_past_the_lasting_part() {
        let mut cache = RegionCache::with_lasting_bounds(0x40_0000, 0x80_0000);
        let asked = std::cell::RefCell::new(Vec::new());
        let layout = |address: u64| {
            asked.borrow_mut().push(address);
            match address {
                0x40_0000..0x50_0000 => region(0x40_0000, 0x50_0000, true),
                _ => region(0x50_0000, 0x60_0000, true),
            }
        };
        // The lasting image range is page-checked once.
        assert!(cache.covers(0x40_1000, 4, layout));
        asked.borrow_mut().clear();
        // A block spanning the lasting boundary queries only past it.
        assert!(cache.covers(0x4F_F000, 0x2000, layout));
        assert_eq!(
            *asked.borrow(),
            [0x50_0000],
            "the lasting prefix must be answered without a query"
        );
    }

    #[test]
    fn empty_lasting_bounds_keep_nothing() {
        let mut cache = RegionCache::with_lasting_bounds(0x40_0000, 0x40_0000);
        let asked = std::cell::Cell::new(0_u64);
        let query = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x40_0000, 0x50_0000, true)
        };
        assert!(cache.covers(0x40_1000, 4, &query));
        cache.clear();
        assert!(cache.covers(0x40_1000, 4, &query));
        assert_eq!(asked.get(), 2);

        let mut inverted = RegionCache::with_lasting_bounds(0x50_0000, 0x40_0000);
        assert!(inverted.covers(0x40_1000, 4, |_| region(0x40_0000, 0x50_0000, true)));
        inverted.clear();
        let asked = std::cell::Cell::new(0_u64);
        let query = |_address: u64| {
            asked.set(asked.get() + 1);
            region(0x40_0000, 0x50_0000, true)
        };
        assert!(inverted.covers(0x40_1000, 4, &query));
        assert_eq!(asked.get(), 1);
    }
}
