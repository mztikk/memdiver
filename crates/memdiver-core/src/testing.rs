//! Deterministic in-memory [`Memory`] implementations for tests.
//!
//! [`BufferMemory`] has no game or process policy: tests map sparse regions,
//! set protection, inject one-shot read failures or short transfers, and use
//! it through exactly the same generic code as a live [`crate::Process`].

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use memdiver_sys::{RawRegion, RegionKind};

use crate::memory::Memory;
use crate::{Address, Error, Protection, Region, Result};

/// Describes a synthetic loaded module in the current process.
///
/// Keep the backing slice alive and at the same address for every live read.
/// The returned metadata does not borrow the bytes or register an OS mapping.
#[must_use]
pub fn module_for_bytes(bytes: &[u8]) -> crate::Module {
    let base = bytes.as_ptr() as u64;
    let size = bytes.len() as u64;
    crate::Module::from_raw(memdiver_sys::RawModule {
        name: "synthetic.exe".into(),
        path: "synthetic.exe".into(),
        base,
        size,
        mappings: if bytes.is_empty() {
            Vec::new()
        } else {
            vec![(base, base + size)]
        },
    })
}

/// A deterministic read fault consumed by the next exact matching read.
///
/// Matching faults are checked before mapping and protection, so tests can
/// inject a failure even at an unmapped or non-readable range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFault {
    /// The complete read fails as [`Error::MemoryRange`].
    Fail,
    /// The read transfers `completed` bytes and fails as
    /// [`Error::PartialRead`].
    ///
    /// When the transferred prefix is mapped and readable, that prefix is
    /// copied into the caller's buffer before the error, matching a real
    /// partial Windows transfer.
    Short {
        /// Number of bytes copied before the failure.
        completed: usize,
    },
}

/// One mapped region supplied to [`BufferMemory::map_region`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferRegion {
    /// Region base address.
    pub base: Address,
    /// Initial bytes; the region's length is this buffer's length.
    pub bytes: Vec<u8>,
    /// Access protection.
    pub protection: Protection,
}

#[derive(Debug)]
struct RegionStore {
    base: u64,
    size: usize,
    protection: Protection,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct Fault {
    address: Address,
    length: usize,
    kind: ReadFault,
}

#[derive(Debug, Default)]
struct Store {
    regions: Vec<RegionStore>,
    faults: Vec<Fault>,
    reads: u64,
    writes: u64,
}

/// A sparse, deterministic in-memory implementation of [`Memory`].
#[derive(Debug)]
pub struct BufferMemory {
    pid: u32,
    store: RwLock<Store>,
}

impl BufferMemory {
    /// Creates an empty sparse memory with process id `0`.
    #[must_use]
    pub fn empty() -> Self {
        Self::with_pid(0)
    }

    /// Creates an empty sparse memory associated with `pid`.
    #[must_use]
    pub fn with_pid(pid: u32) -> Self {
        Self {
            pid,
            store: RwLock::new(Store::default()),
        }
    }

    /// Creates a zero-filled writable region of `size` bytes at `base`.
    #[must_use]
    pub fn new(base: Address, size: usize) -> Self {
        Self::from_bytes(base, vec![0; size])
    }

    /// Creates a writable region initialized from `bytes`.
    #[must_use]
    pub fn from_bytes(base: Address, bytes: Vec<u8>) -> Self {
        let mut store = Store::default();
        store.regions.push(RegionStore {
            base: base.get(),
            size: bytes.len(),
            protection: Protection::READ | Protection::WRITE,
            bytes,
        });
        Self {
            pid: 0,
            store: RwLock::new(store),
        }
    }

    /// Maps one additional sparse region.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for an empty region and
    /// [`Error::MemoryRange`] when the region overlaps an existing mapping or
    /// its address range overflows.
    pub fn map_region(&self, region: BufferRegion) -> Result<()> {
        if region.bytes.is_empty() {
            return Err(Error::InvalidLength {
                pid: self.pid,
                operation: "BufferMemory::map_region",
                address: region.base,
                len: 0,
            });
        }
        let end = region
            .base
            .get()
            .checked_add(region.bytes.len() as u64)
            .ok_or_else(|| Error::MemoryRange {
                pid: self.pid,
                address: region.base,
                len: region.bytes.len(),
                reason: "mapped range overflows".to_owned(),
            })?;
        let mut store = self.write_store();
        let overlaps = store.regions.iter().any(|mapped| {
            let mapped_end = mapped.base.saturating_add(mapped.size as u64);
            region.base.get() < mapped_end && mapped.base < end
        });
        if overlaps {
            return Err(Error::MemoryRange {
                pid: self.pid,
                address: region.base,
                len: region.bytes.len(),
                reason: "mapped range overlaps an existing region".to_owned(),
            });
        }
        store.regions.push(RegionStore {
            base: region.base.get(),
            size: region.bytes.len(),
            protection: region.protection,
            bytes: region.bytes,
        });
        store.regions.sort_by_key(|mapped| mapped.base);
        Ok(())
    }

    /// Makes every current region read-only.
    #[must_use]
    pub fn read_only(self) -> Self {
        {
            let mut store = self.write_store();
            for region in &mut store.regions {
                region.protection = Protection::READ;
            }
        }
        self
    }

    /// Sets the protection of one mapped region.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MemoryRange`] when no mapped region starts at `base`.
    pub fn set_protection(&self, base: Address, protection: Protection) -> Result<()> {
        let mut store = self.write_store();
        let region = store
            .regions
            .iter_mut()
            .find(|region| region.base == base.get())
            .ok_or_else(|| Error::MemoryRange {
                pid: self.pid,
                address: base,
                len: 1,
                reason: "no mapped region starts at this address".to_owned(),
            })?;
        region.protection = protection;
        Ok(())
    }

    /// Returns the first mapped base, if any.
    #[must_use]
    pub fn base(&self) -> Option<Address> {
        self.read_store()
            .regions
            .first()
            .map(|region| Address::new(region.base))
    }

    /// Returns the total mapped byte count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read_store()
            .regions
            .iter()
            .map(|region| region.size)
            .sum()
    }

    /// Returns `true` when nothing is mapped.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the contents of all mapped regions in ascending base order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<u8> {
        let store = self.read_store();
        let mut bytes = Vec::with_capacity(store.regions.iter().map(|region| region.size).sum());
        for region in &store.regions {
            bytes.extend_from_slice(&region.bytes);
        }
        bytes
    }

    /// Consumes one exact-range fault on the next matching read.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for a zero-length fault or a short
    /// fault whose `completed` count is not smaller than the request.
    pub fn inject_read_fault(
        &self,
        address: Address,
        length: usize,
        kind: ReadFault,
    ) -> Result<()> {
        if length == 0 {
            return Err(Error::InvalidLength {
                pid: self.pid,
                operation: "BufferMemory::inject_read_fault",
                address,
                len: 0,
            });
        }
        if let ReadFault::Short { completed } = kind
            && completed >= length
        {
            return Err(Error::InvalidLength {
                pid: self.pid,
                operation: "BufferMemory::inject_read_fault",
                address,
                len: completed,
            });
        }
        self.write_store().faults.push(Fault {
            address,
            length,
            kind,
        });
        Ok(())
    }

    /// Removes all injected read faults.
    pub fn clear_read_faults(&self) {
        self.write_store().faults.clear();
    }

    /// Returns completed successful read calls.
    #[must_use]
    pub fn read_count(&self) -> u64 {
        self.read_store().reads
    }

    /// Returns completed successful write calls.
    #[must_use]
    pub fn write_count(&self) -> u64 {
        self.read_store().writes
    }

    fn read_store(&self) -> RwLockReadGuard<'_, Store> {
        self.store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_store(&self) -> RwLockWriteGuard<'_, Store> {
        self.store
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn region_range(
        &self,
        store: &Store,
        address: Address,
        length: usize,
        writable: bool,
    ) -> Result<(usize, usize)> {
        let end = address
            .get()
            .checked_add(length as u64)
            .ok_or_else(|| Error::AddressRange {
                pid: self.pid,
                address,
                len: length,
            })?;
        for (index, region) in store.regions.iter().enumerate() {
            let region_end = region.base.saturating_add(region.size as u64);
            if address.get() >= region.base && end <= region_end {
                if writable {
                    if !region.protection.is_writable() {
                        return Err(Error::ReadOnly {
                            pid: self.pid,
                            operation: "BufferMemory::write",
                            address,
                            len: length,
                        });
                    }
                } else if !region.protection.is_readable() {
                    return Err(Error::MemoryRange {
                        pid: self.pid,
                        address,
                        len: length,
                        reason: "region is not readable".to_owned(),
                    });
                }
                let offset = usize::try_from(address.get() - region.base).map_err(|_| {
                    Error::MemoryRange {
                        pid: self.pid,
                        address,
                        len: length,
                        reason: "region offset does not fit this host".to_owned(),
                    }
                })?;
                return Ok((index, offset));
            }
        }
        Err(Error::MemoryRange {
            pid: self.pid,
            address,
            len: length,
            reason: "range is not fully mapped".to_owned(),
        })
    }
}

impl Memory for BufferMemory {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn read(&self, address: Address, buffer: &mut [u8]) -> Result<()> {
        if buffer.is_empty() {
            return Ok(());
        }
        let mut store = self.write_store();
        if let Some(position) = store
            .faults
            .iter()
            .position(|fault| fault.address == address && fault.length == buffer.len())
        {
            let fault = store.faults.remove(position);
            return match fault.kind {
                ReadFault::Fail => Err(Error::MemoryRange {
                    pid: self.pid,
                    address,
                    len: buffer.len(),
                    reason: "injected read failure".to_owned(),
                }),
                ReadFault::Short { completed } => {
                    // Real Windows backends leave the transferred prefix in the
                    // caller's buffer. Copy it when the range is mapped; an
                    // unmapped injected short read leaves the buffer unchanged.
                    if let Ok((index, offset)) =
                        self.region_range(&store, address, completed, false)
                    {
                        buffer[..completed].copy_from_slice(
                            &store.regions[index].bytes[offset..offset + completed],
                        );
                    }
                    Err(Error::PartialRead {
                        pid: self.pid,
                        address,
                        requested: buffer.len(),
                        transferred: completed,
                    })
                }
            };
        }
        let (index, offset) = self.region_range(&store, address, buffer.len(), false)?;
        buffer.copy_from_slice(&store.regions[index].bytes[offset..offset + buffer.len()]);
        store.reads += 1;
        Ok(())
    }

    fn write(&self, address: Address, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut store = self.write_store();
        let (index, offset) = self.region_range(&store, address, bytes.len(), true)?;
        store.regions[index].bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
        store.writes += 1;
        Ok(())
    }

    fn query(&self, address: Address) -> Result<Option<Region>> {
        let store = self.read_store();
        Ok(store
            .regions
            .iter()
            .find(|region| {
                let end = region.base.saturating_add(region.size as u64);
                address.get() >= region.base && address.get() < end
            })
            .map(|region| {
                Region::from_raw(RawRegion {
                    base: region.base,
                    size: region.size as u64,
                    protection: region.protection,
                    kind: RegionKind::Private,
                    path: None,
                })
            }))
    }

    fn regions(&self) -> Result<Vec<Region>> {
        let store = self.read_store();
        Ok(store
            .regions
            .iter()
            .map(|region| {
                Region::from_raw(RawRegion {
                    base: region.base,
                    size: region.size as u64,
                    protection: region.protection,
                    kind: RegionKind::Private,
                    path: None,
                })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryExt;
    use memdiver_sys::PointerWidth;

    #[test]
    fn buffer_memory_reads_and_writes() {
        let memory = BufferMemory::new(Address::new(0x1000), 0x100);
        memory.write_u32(Address::new(0x1004), 0xDEAD_BEEF).unwrap();
        assert_eq!(memory.read_u32(Address::new(0x1004)).unwrap(), 0xDEAD_BEEF);
        assert_eq!(memory.read_u8(Address::new(0x1007)).unwrap(), 0xDE);
        memory.write(Address::new(0x1010), b"hello").unwrap();
        assert_eq!(
            memory.read_c_bytes(Address::new(0x1010), 16).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn typed_alias_helpers_round_trip_without_alignment() {
        let memory = BufferMemory::new(Address::new(0x1000), 0x100);
        assert_eq!(memory.pid(), 0);
        memory.write_u8(Address::new(0x1001), 0x12).unwrap();
        memory.write_u16(Address::new(0x1002), 0x3456).unwrap();
        memory.write_i32(Address::new(0x1005), -7).unwrap();
        memory.write_f32(Address::new(0x100A), 1.5).unwrap();
        assert_eq!(memory.read_u8(Address::new(0x1001)).unwrap(), 0x12);
        assert_eq!(memory.read_u16(Address::new(0x1002)).unwrap(), 0x3456);
        assert_eq!(memory.read_i32(Address::new(0x1005)).unwrap(), -7);
        assert_eq!(memory.read_f32(Address::new(0x100A)).unwrap(), 1.5);

        memory.write(Address::new(0x1020), b"hi\0").unwrap();
        memory
            .write(Address::new(0x1030), &[0x41, 0x00, 0x42, 0x00, 0, 0])
            .unwrap();
        assert_eq!(memory.read_c_string(Address::new(0x1020), 8).unwrap(), "hi");
        assert_eq!(
            memory.read_utf16_string(Address::new(0x1030), 8).unwrap(),
            "AB"
        );
    }

    #[test]
    fn buffer_memory_bounds_are_enforced() {
        let memory = BufferMemory::new(Address::new(0x1000), 4);
        let mut buffer = [0_u8; 5];
        assert!(matches!(
            memory.read(Address::new(0x1000), &mut buffer),
            Err(Error::MemoryRange { .. })
        ));
        assert!(matches!(
            memory.read(Address::new(0x0FF0), &mut buffer),
            Err(Error::MemoryRange { .. })
        ));
        assert!(memory.is_readable(Address::new(0x1000), 4));
        assert!(!memory.is_readable(Address::new(0x1002), 4));
        assert!(!memory.is_readable(Address::new(0x0FFF), 1));
    }

    #[test]
    fn read_only_regions_reject_writes() {
        let memory = BufferMemory::new(Address::new(0x1000), 0x10).read_only();
        assert!(matches!(
            memory.write_u32(Address::new(0x1000), 1),
            Err(Error::ReadOnly { .. })
        ));
        assert_eq!(memory.read_u32(Address::new(0x1000)).unwrap(), 0);
    }

    #[test]
    fn pointers_respect_target_width() {
        let memory = BufferMemory::new(Address::new(0x1000), 0x20);
        memory.write_u32(Address::new(0x1000), 0xDEAD_BEEF).unwrap();
        memory
            .write_u64(Address::new(0x1008), 0x1_2345_6789)
            .unwrap();
        assert_eq!(
            memory
                .read_pointer(Address::new(0x1000), PointerWidth::Bits32)
                .unwrap(),
            Address::new(0xDEAD_BEEF)
        );
        assert_eq!(
            memory
                .read_pointer(Address::new(0x1008), PointerWidth::Bits64)
                .unwrap(),
            Address::new(0x1_2345_6789)
        );
    }

    #[test]
    fn pointer_chains_resolve_and_stop_at_null() {
        let memory = BufferMemory::new(Address::new(0x1000), 0x100);
        memory.write_u32(Address::new(0x1000), 0x1020).unwrap();
        memory.write_u32(Address::new(0x1020), 0x1038).unwrap();
        assert_eq!(
            memory
                .resolve_pointer_chain(Address::new(0x1000), &[0, 8], PointerWidth::Bits32)
                .unwrap(),
            Address::new(0x1040)
        );
        memory.write_u32(Address::new(0x1020), 0).unwrap();
        assert!(matches!(
            memory.resolve_pointer_chain(Address::new(0x1000), &[0, 8], PointerWidth::Bits32),
            Err(Error::PointerChainNull { .. })
        ));
        assert_eq!(
            memory
                .resolve_pointer_chain(Address::new(0x1000), &[], PointerWidth::Bits32)
                .unwrap(),
            Address::new(0x1000)
        );
    }

    #[test]
    fn unterminated_strings_fail_strict_reads() {
        let memory = BufferMemory::from_bytes(Address::new(0x1000), vec![b'A'; 32]);
        assert!(matches!(
            memory.read_c_bytes_strict(Address::new(0x1000), 32),
            Err(Error::UnterminatedString { .. })
        ));
    }

    #[test]
    fn sparse_regions_queries_and_protection_are_consistent() {
        let memory = BufferMemory::empty();
        memory
            .map_region(BufferRegion {
                base: Address::new(0x2000),
                bytes: vec![1, 2, 3, 4],
                protection: Protection::READ,
            })
            .expect("map");
        memory
            .map_region(BufferRegion {
                base: Address::new(0x3000),
                bytes: vec![5, 6],
                protection: Protection::READ | Protection::WRITE,
            })
            .expect("map");
        let region = memory.query(Address::new(0x2002)).unwrap().unwrap();
        assert_eq!(region.base(), Address::new(0x2000));
        assert_eq!(region.size(), 4);
        assert!(region.contains(Address::new(0x2000)));
        assert!(!region.contains(Address::new(0x2004)));
        assert_eq!(memory.regions().unwrap().len(), 2);
        assert!(memory.query(Address::new(0x1000)).unwrap().is_none());
        assert!(matches!(
            memory.map_region(BufferRegion {
                base: Address::new(0x2002),
                bytes: vec![0],
                protection: Protection::READ,
            }),
            Err(Error::MemoryRange { .. })
        ));
        assert!(matches!(
            memory.map_region(BufferRegion {
                base: Address::new(0x4000),
                bytes: Vec::new(),
                protection: Protection::READ,
            }),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn injected_failures_short_reads_and_counters_are_deterministic() {
        let memory = BufferMemory::new(Address::new(0x1000), 32);
        memory
            .write(Address::new(0x1000), &[0xAA, 0xBB, 0xCC])
            .expect("seed");
        memory
            .inject_read_fault(Address::new(0x1000), 4, ReadFault::Fail)
            .expect("inject");
        let mut bytes = [0_u8; 4];
        assert!(matches!(
            memory.read(Address::new(0x1000), &mut bytes),
            Err(Error::MemoryRange { .. })
        ));
        memory
            .read_into(Address::new(0x1000), &mut bytes)
            .expect("after consumed fault");
        assert_eq!(memory.read_count(), 1);

        memory
            .inject_read_fault(Address::new(0x1000), 8, ReadFault::Short { completed: 3 })
            .expect("inject");
        let mut bytes = [0_u8; 8];
        assert!(matches!(
            memory.read(Address::new(0x1000), &mut bytes),
            Err(Error::PartialRead {
                requested: 8,
                transferred: 3,
                ..
            })
        ));
        assert_eq!(&bytes[..3], &[0xAA, 0xBB, 0xCC]);

        memory
            .inject_read_fault(Address::new(0x1000), 8, ReadFault::Short { completed: 3 })
            .expect("inject");
        assert_eq!(
            memory
                .read_c_bytes(Address::new(0x1000), 8)
                .expect("prefix recovery"),
            [0xAA, 0xBB, 0xCC]
        );
        assert_eq!(memory.read_count(), 1);
        assert_eq!(memory.write_count(), 1);
    }

    #[test]
    fn zero_string_windows_and_fault_parameters_are_rejected() {
        let memory = BufferMemory::new(Address::new(0x1000), 8);
        assert!(matches!(
            memory.read_c_bytes(Address::new(0x1000), 0),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            memory.read_c_bytes_strict(Address::new(0x1000), 0),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            memory.inject_read_fault(Address::new(0x1000), 0, ReadFault::Fail),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            memory.inject_read_fault(Address::new(0x1000), 4, ReadFault::Short { completed: 4 }),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn injected_faults_fire_before_mapping_checks() {
        let memory = BufferMemory::empty();
        memory
            .inject_read_fault(Address::new(0x5000), 4, ReadFault::Fail)
            .expect("inject");
        let mut bytes = [0_u8; 4];
        assert!(matches!(
            memory.read(Address::new(0x5000), &mut bytes),
            Err(Error::MemoryRange { reason, .. }) if reason.contains("injected")
        ));
    }
}
