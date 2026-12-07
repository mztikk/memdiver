//! The selectable in-process memory backends.

use std::cell::RefCell;
use std::sync::{Mutex, MutexGuard, TryLockError};

use memdiver_core::{Address, Error, Memory, Region, Result};

use crate::platform::{self, ProcessSelf};
use crate::profile::profile_scope;
use crate::region_cache::{ReadFault, RegionCache, SnapshotMemory};

/// Which validated copy strategy a [`LocalMemory`] uses for reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalMode {
    /// Current-process OS reads: `ReadProcessMemory` by default on Windows,
    /// `NtReadVirtualMemory` with `windows-direct-syscalls`, and `/proc/self/mem`
    /// on Linux.
    ProcessSelf,
    /// Volatile copy after a cached local region query. Invalidate whenever
    /// code on another thread may unmap or protect source pages.
    Direct,
    /// i686 Windows guarded copy: no page query and a fault becomes a refused
    /// read. Available only after the caller enabled the process-wide handler.
    Guarded,
}

#[derive(Debug)]
struct DirectMemory {
    regions: Mutex<RegionCache>,
    guarded: bool,
    owner: Mutex<Option<std::thread::ThreadId>>,
}

impl DirectMemory {
    fn new(lasting_bounds: Option<(Address, u64)>) -> Self {
        let cache = match lasting_bounds {
            Some((start, length)) => {
                RegionCache::with_lasting_bounds(start.get(), start.get().saturating_add(length))
            }
            None => RegionCache::new(),
        };
        Self {
            regions: Mutex::new(cache),
            guarded: false,
            owner: Mutex::new(None),
        }
    }

    fn on_bound_thread(&self) -> bool {
        match *self
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Some(owner) => owner == std::thread::current().id(),
            None => false,
        }
    }

    fn bind_current_thread(&self) {
        *self
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::thread::current().id());
    }

    fn invalidate(&self) {
        match self.regions.try_lock() {
            Ok(mut regions) => regions.clear(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().clear(),
            // Held by an open session on this thread, which clears through
            // itself; a blocking wait here would deadlock.
            Err(TryLockError::WouldBlock) => {}
        }
    }

    /// The page check and the copy (or the guarded copy), without the thread
    /// check.
    fn copy_checked(&self, address: Address, out: &mut [u8]) -> std::result::Result<(), ReadFault> {
        preflight(address, out)?;
        // After the preflight so zero-length reads, which touch nothing,
        // record nothing.
        profile_scope!("DirectMemory::copy_checked");
        if self.guarded {
            return copy_guarded(address, out);
        }
        match self.regions.try_lock() {
            Ok(mut regions) => copy_through(&mut regions, address, out),
            Err(TryLockError::Poisoned(poisoned)) => {
                copy_through(&mut poisoned.into_inner(), address, out)
            }
            // An open session holds the ranges: a read that bypasses it is a
            // bug, refused rather than waited for.
            Err(TryLockError::WouldBlock) => Err(ReadFault::Backend),
        }
    }

    fn try_read_into(
        &self,
        address: Address,
        out: &mut [u8],
    ) -> std::result::Result<(), ReadFault> {
        if !self.on_bound_thread() {
            return Err(ReadFault::WrongThread);
        }
        self.copy_checked(address, out)
    }
}

/// Zero-length reads are no-ops; a range that overflows the address space or
/// does not fit this process's pointer width is out of range before any query
/// or copy (no `u64` to `usize` truncation on i686).
fn preflight(address: Address, out: &[u8]) -> std::result::Result<(), ReadFault> {
    if out.is_empty() {
        return Ok(());
    }
    if address.get().checked_add(out.len() as u64).is_none() {
        return Err(ReadFault::OutOfRange);
    }
    if !crate::local::local_address_fits(address, out.len()) {
        return Err(ReadFault::OutOfRange);
    }
    Ok(())
}

fn cache_query(address: u64) -> Option<crate::region_cache::Region> {
    let region = platform::query_region_unprofiled(Address::new(address))
        .ok()
        .flatten()?;
    let readable = region.protection().is_readable() && !region.protection().is_guarded();
    Some(crate::region_cache::Region {
        start: region.base().get(),
        end: region.end().get(),
        readable,
    })
}

/// The page check against `regions`, then the copy. The empty and
/// overflowing cases are settled by [`preflight`] first.
fn copy_through(
    regions: &mut RegionCache,
    address: Address,
    out: &mut [u8],
) -> std::result::Result<(), ReadFault> {
    if !regions.covers(address.get(), out.len(), cache_query) {
        return Err(ReadFault::Unreadable);
    }
    let source = usize::try_from(address.get()).map_err(|_| ReadFault::OutOfRange)?;
    // SAFETY: `covers` established a readable range, or the bounds were
    // supplied as lasting by the caller. A concurrent unmap/protection
    // change between the query and this copy is the documented residual
    // risk of `Direct`; callers bind the reader to the thread that owns
    // those structures and invalidate when game code may run.
    unsafe { platform::copy_volatile(source, out) };
    Ok(())
}

#[cfg(all(windows, target_arch = "x86"))]
fn copy_guarded(address: Address, out: &mut [u8]) -> std::result::Result<(), ReadFault> {
    let source = usize::try_from(address.get()).map_err(|_| ReadFault::OutOfRange)?;
    // SAFETY: `LocalMemory::guarded` set `guarded` only after the process-wide
    // handler was installed and proved; `out` is our own writable buffer.
    if unsafe { crate::guarded_copy::copy(source, out) } {
        Ok(())
    } else {
        Err(ReadFault::Unreadable)
    }
}

#[cfg(not(all(windows, target_arch = "x86")))]
fn copy_guarded(_address: Address, _out: &mut [u8]) -> std::result::Result<(), ReadFault> {
    Err(ReadFault::Backend)
}

fn read_fault(error: &Error) -> ReadFault {
    match error {
        Error::AddressRange { .. } => ReadFault::OutOfRange,
        _ => ReadFault::Unreadable,
    }
}

/// In-process access to the current process with a selectable read strategy.
#[derive(Debug)]
pub struct LocalMemory {
    mode: LocalMode,
    direct: Option<DirectMemory>,
    writer: ProcessSelf,
}

impl LocalMemory {
    /// Creates the fault-safe current-process backend.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the self memory source cannot be opened.
    pub fn process_self() -> Result<Self> {
        Ok(Self {
            mode: LocalMode::ProcessSelf,
            direct: None,
            writer: ProcessSelf::current()?,
        })
    }

    /// Creates the cache-validated direct reader.
    ///
    /// `lasting_bounds` may name an executable image that stays mapped for
    /// the life of the process; those readable answers survive
    /// [`LocalMemory::invalidate`]. Direct and guarded reads require
    /// [`LocalMemory::bind_current_thread`] first and are refused before a
    /// binding exists.
    pub fn direct(lasting_bounds: Option<(Address, u64)>) -> Result<Self> {
        Ok(Self {
            mode: LocalMode::Direct,
            direct: Some(DirectMemory::new(lasting_bounds)),
            writer: ProcessSelf::current()?,
        })
    }

    /// Enables and selects the i686 Windows guarded copy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] off i686 Windows, or when the
    /// process-wide handler cannot be installed and proved. The handler is
    /// never removed.
    ///
    /// # Safety
    ///
    /// This module must remain loaded for the life of the process because the
    /// handler points into it.
    pub unsafe fn guarded(lasting_bounds: Option<(Address, u64)>) -> Result<Self> {
        #[cfg(all(windows, target_arch = "x86"))]
        {
            crate::guarded_copy::enable().map_err(|reason| Error::Unsupported {
                operation: "LocalMemory::guarded",
                reason,
            })?;
            let mut memory = Self::direct(lasting_bounds)?;
            memory.mode = LocalMode::Guarded;
            if let Some(direct) = memory.direct.as_mut() {
                direct.guarded = true;
            }
            Ok(memory)
        }
        #[cfg(not(all(windows, target_arch = "x86")))]
        {
            let _ = lasting_bounds;
            Err(Error::Unsupported {
                operation: "LocalMemory::guarded",
                reason: "the guarded copy exists only for i686 Windows",
            })
        }
    }

    /// Returns the selected read strategy.
    #[must_use]
    pub const fn mode(&self) -> LocalMode {
        self.mode
    }

    /// Binds direct/guarded reads to the calling thread.
    ///
    /// A later call moves the binding; for the source object-manager use,
    /// call once from the game/main thread only.
    pub fn bind_current_thread(&self) {
        if let Some(direct) = &self.direct {
            direct.bind_current_thread();
        }
    }

    /// Forgets non-lasting cached readable ranges. Call whenever code on any
    /// thread may have run since the previous batch of direct reads.
    pub fn invalidate(&self) {
        if let Some(direct) = &self.direct {
            direct.invalidate();
        }
    }

    /// One batch of direct reads on the bound thread: the thread binding and
    /// the cache lock are checked once here instead of once per copy.
    ///
    /// Returns `None` in [`LocalMode::ProcessSelf`], while unbound, on
    /// another thread, or while another session is open. Reads through the
    /// session bypass the per-copy thread check; keep the session on the
    /// bound thread.
    #[must_use]
    pub fn session(&self) -> Option<DirectSession<'_>> {
        let direct = self.direct.as_ref()?;
        if !direct.on_bound_thread() {
            return None;
        }
        let regions = match direct.regions.try_lock() {
            Ok(regions) => regions,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(DirectSession {
            memory: direct,
            regions: RefCell::new(regions),
        })
    }

    /// Checks direct reads against known memory and agrees with a
    /// current-process copy. Independent of the thread binding.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MemoryRange`] when the known bytes disagree or a
    /// known-unreadable range is accepted.
    pub fn self_test(&self) -> Result<()> {
        static KNOWN: [u8; 16] = *b"memdiver-local!!";
        let address = Address::new(KNOWN.as_ptr() as usize as u64);
        let mut expected = [0_u8; 16];
        self.writer.read(address, &mut expected)?;
        let mut actual = [0_u8; 16];
        self.copy_unchecked(address, &mut actual)
            .map_err(|fault| Error::MemoryRange {
                pid: std::process::id(),
                address,
                len: 16,
                reason: format!("known local bytes were refused ({})", fault.code()),
            })?;
        if expected != actual {
            return Err(Error::MemoryRange {
                pid: std::process::id(),
                address,
                len: 16,
                reason: "known local bytes differ from a current-process read".to_owned(),
            });
        }
        if self.mode != LocalMode::Guarded {
            let mut probe = [0_u8; 4];
            if self.copy_unchecked(Address::NULL, &mut probe) != Err(ReadFault::Unreadable) {
                return Err(Error::MemoryRange {
                    pid: std::process::id(),
                    address: Address::NULL,
                    len: 4,
                    reason: "an unreadable address was accepted".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Copies one block without translating [`ReadFault`] into [`Error`].
    ///
    /// # Errors
    ///
    /// Returns [`ReadFault`] for an unreadable/out-of-range/wrong-thread or
    /// refused block.
    pub fn try_read_into(
        &self,
        address: Address,
        out: &mut [u8],
    ) -> std::result::Result<(), ReadFault> {
        // A zero-length read is a no-op for every mode, with or without a
        // thread binding (memdiver invariant 9).
        if out.is_empty() {
            return Ok(());
        }
        match self.mode {
            LocalMode::ProcessSelf => self.copy_unchecked(address, out),
            LocalMode::Direct | LocalMode::Guarded => self
                .direct
                .as_ref()
                .ok_or(ReadFault::Backend)?
                .try_read_into(address, out),
        }
    }

    /// The copy strategy without the thread check (used by [`Self::self_test`]
    /// and by [`Self::try_read_into`] after its own check).
    fn copy_unchecked(
        &self,
        address: Address,
        out: &mut [u8],
    ) -> std::result::Result<(), ReadFault> {
        match self.mode {
            LocalMode::ProcessSelf => {
                preflight(address, out)?;
                self.writer
                    .read(address, out)
                    .map_err(|error| read_fault(&error))
            }
            LocalMode::Direct | LocalMode::Guarded => self
                .direct
                .as_ref()
                .ok_or(ReadFault::Backend)?
                .copy_checked(address, out),
        }
    }
}

impl Memory for LocalMemory {
    fn pid(&self) -> u32 {
        std::process::id()
    }

    fn read(&self, address: Address, buffer: &mut [u8]) -> Result<()> {
        match self.mode {
            // Current-process reads keep the full error context, including
            // `PartialRead` with both counts and the OS source.
            LocalMode::ProcessSelf => self.writer.read(address, buffer),
            LocalMode::Direct | LocalMode::Guarded => {
                self.try_read_into(address, buffer)
                    .map_err(|fault| match fault {
                        ReadFault::OutOfRange => Error::AddressRange {
                            pid: std::process::id(),
                            address,
                            len: buffer.len(),
                        },
                        ReadFault::Unreadable | ReadFault::WrongThread | ReadFault::Backend => {
                            Error::MemoryRange {
                                pid: std::process::id(),
                                address,
                                len: buffer.len(),
                                reason: format!("local read refused ({})", fault.code()),
                            }
                        }
                    })
            }
        }
    }

    fn write(&self, address: Address, bytes: &[u8]) -> Result<()> {
        self.writer.write(address, bytes)
    }

    /// Scoped local code write; restores every page's exact raw protection
    /// on every path. Like [`memdiver_core::Memory::write_code`], it does not
    /// flush the target's instruction cache: visibility of the patched
    /// instructions is guaranteed only on x86/x86_64 (memdiver invariant 18).
    fn write_code(&self, address: Address, bytes: &[u8]) -> Result<()> {
        platform::write_code_current(address, bytes)
    }

    fn query(&self, address: Address) -> Result<Option<Region>> {
        platform::query_region(address)
    }

    fn regions(&self) -> Result<Vec<Region>> {
        platform::enumerate_regions()
    }
}

impl SnapshotMemory for LocalMemory {
    fn read_into(&self, address: Address, out: &mut [u8]) -> std::result::Result<(), ReadFault> {
        self.try_read_into(address, out)
    }

    fn invalidate(&self) {
        LocalMemory::invalidate(self);
    }
}

/// A batch of direct/guarded reads on the bound thread (see
/// [`LocalMemory::session`]). The snapshot walk reads several hundred blocks
/// through one session, so the thread binding and the cache lock are checked
/// once per batch instead of once per copy.
#[derive(Debug)]
pub struct DirectSession<'a> {
    memory: &'a DirectMemory,
    regions: RefCell<MutexGuard<'a, RegionCache>>,
}

impl SnapshotMemory for DirectSession<'_> {
    fn read_into(&self, address: Address, out: &mut [u8]) -> std::result::Result<(), ReadFault> {
        preflight(address, out)?;
        if self.memory.guarded {
            return copy_guarded(address, out);
        }
        match self.regions.try_borrow_mut() {
            Ok(mut regions) => copy_through(&mut regions, address, out),
            // A nested read during a query is a bug, refused rather than
            // waited for.
            Err(_) => Err(ReadFault::Backend),
        }
    }

    fn invalidate(&self) {
        if let Ok(mut regions) = self.regions.try_borrow_mut() {
            regions.clear();
        }
    }
}

/// A read-only current-process backend.
#[derive(Debug)]
pub struct ProcessSelfMemory {
    reader: ProcessSelf,
}

impl ProcessSelfMemory {
    /// Creates the read-only backend.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the self memory source cannot be opened.
    pub fn current() -> Result<Self> {
        Ok(Self {
            reader: ProcessSelf::reader()?,
        })
    }
}

impl Memory for ProcessSelfMemory {
    fn pid(&self) -> u32 {
        std::process::id()
    }

    fn read(&self, address: Address, buffer: &mut [u8]) -> Result<()> {
        self.reader.read(address, buffer)
    }

    fn write(&self, address: Address, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        Err(Error::ReadOnly {
            pid: std::process::id(),
            operation: "ProcessSelfMemory::write",
            address,
            len: bytes.len(),
        })
    }

    fn query(&self, address: Address) -> Result<Option<Region>> {
        platform::query_region(address)
    }

    fn regions(&self) -> Result<Vec<Region>> {
        platform::enumerate_regions()
    }
}

impl SnapshotMemory for ProcessSelfMemory {
    fn read_into(&self, address: Address, out: &mut [u8]) -> std::result::Result<(), ReadFault> {
        preflight(address, out)?;
        self.reader
            .read(address, out)
            .map_err(|error| read_fault(&error))
    }
}

/// Returns whether `[address, address + length)` fits this process's pointer
/// width, i.e. the range can name local memory without truncating `u64` to
/// `usize`. This is a host-width check, not a mapped-memory check.
#[must_use]
pub fn local_address_fits(address: Address, length: usize) -> bool {
    address
        .get()
        .checked_add(length as u64)
        .is_some_and(|end| end <= usize::MAX as u64)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::region_cache::SnapshotMemory;
    use memdiver_core::MemoryExt;

    #[inline(never)]
    fn code_target() -> u32 {
        0x1357_9BDF
    }

    #[test]
    fn process_self_reads_and_writes_local_storage() {
        let cell = Cell::new(0x1122_3344_u32);
        let address = Address::new(std::ptr::from_ref(&cell) as usize as u64);
        let memory = LocalMemory::process_self().expect("self");
        assert_eq!(memory.read_u32(address).expect("read"), 0x1122_3344);
        memory.write_u32(address, 0x5566_7788).expect("write");
        assert_eq!(cell.get(), 0x5566_7788);
        assert!(memory.query(address).expect("query").is_some());
        assert!(!memory.regions().expect("regions").is_empty());

        let read_only = ProcessSelfMemory::current().expect("read only");
        assert_eq!(read_only.read_u32(address).expect("read"), 0x5566_7788);
        assert!(matches!(
            read_only.write_u32(address, 1),
            Err(Error::ReadOnly { .. })
        ));
    }

    #[test]
    fn process_self_memory_serves_concurrent_readers_and_writers() {
        let memory = LocalMemory::process_self().expect("self");
        let read_only = ProcessSelfMemory::current().expect("read only");
        let mut values = [0_u64; 8];
        std::thread::scope(|scope| {
            for (index, slot) in values.iter_mut().enumerate() {
                let memory = &memory;
                let read_only = &read_only;
                scope.spawn(move || {
                    let address = Address::new(slot as *mut u64 as usize as u64);
                    let expected = 0xA000 + index as u64;
                    for round in 0..200_u64 {
                        let value = expected ^ round;
                        memory.write_u64(address, value).expect("write");
                        assert_eq!(memory.read_u64(address).expect("read"), value);
                        assert_eq!(read_only.read_u64(address).expect("read"), value);
                    }
                    memory.write_u64(address, expected).expect("write");
                });
            }
        });
        for (index, slot) in values.iter().enumerate() {
            assert_eq!(*slot, 0xA000 + index as u64);
        }
    }

    #[test]
    fn direct_mode_agrees_with_a_current_process_read() {
        let memory = LocalMemory::direct(None).expect("direct");
        memory.self_test().expect("self test");
        assert_eq!(memory.mode(), LocalMode::Direct);
        memory.bind_current_thread();
        let value = 0x0BAD_C0DE_u32;
        let address = Address::new(std::ptr::from_ref(&value) as usize as u64);
        assert_eq!(memory.read_u32(address).expect("read"), value);
        assert!(memory.query(address).expect("query").is_some());
        memory.invalidate();
        assert_eq!(memory.read_u32(address).expect("read"), value);
    }

    #[test]
    fn unbound_direct_reads_are_refused() {
        let memory = LocalMemory::direct(None).expect("direct");
        let value = [0x55_u8; 8];
        let address = Address::new(value.as_ptr() as usize as u64);
        let mut out = [0_u8; 8];
        assert_eq!(
            memory.try_read_into(address, &mut out),
            Err(ReadFault::WrongThread)
        );
        memory.bind_current_thread();
        assert_eq!(memory.try_read_into(address, &mut out), Ok(()));
    }

    #[test]
    fn wrong_thread_reads_are_refused() {
        let memory = LocalMemory::direct(None).expect("direct");
        memory.bind_current_thread();
        let value = [0x55_u8; 8];
        let address = Address::new(value.as_ptr() as usize as u64);
        let result = std::thread::spawn(move || {
            let mut out = [0_u8; 8];
            memory.try_read_into(address, &mut out)
        })
        .join()
        .expect("thread");
        assert_eq!(result, Err(ReadFault::WrongThread));
    }

    #[test]
    fn session_batches_reads_and_refuses_reentry() {
        let memory = LocalMemory::direct(None).expect("direct");
        assert!(memory.session().is_none(), "unbound");
        memory.bind_current_thread();
        let value = 0x1122_3344_5566_7788_u64;
        let address = Address::new(std::ptr::from_ref(&value) as usize as u64);
        {
            let session = memory.session().expect("session");
            assert!(memory.session().is_none(), "nested session refused");
            let mut out = [0_u8; 8];
            SnapshotMemory::read_into(&session, address, &mut out).expect("read");
            assert_eq!(u64::from_le_bytes(out), value);
            session.invalidate();
            let mut again = [0_u8; 8];
            SnapshotMemory::read_into(&session, address, &mut again).expect("read again");
        }
        assert!(memory.session().is_some(), "session closed");
        let wrong_thread = std::thread::scope(|scope| {
            scope
                .spawn(|| memory.session().is_none())
                .join()
                .expect("thread")
        });
        assert!(wrong_thread, "session on another thread must be refused");
    }

    #[test]
    fn zero_length_writes_and_code_writes_are_no_ops() {
        let value = 0xABCD_u32;
        let address = Address::new(std::ptr::from_ref(&value) as usize as u64);
        let memory = LocalMemory::process_self().expect("self");
        memory.write(address, &[]).expect("empty write");
        memory.write_code(address, &[]).expect("empty code write");
        let read_only = ProcessSelfMemory::current().expect("read only");
        read_only.write(address, &[]).expect("empty write");
        read_only
            .write_code(address, &[])
            .expect("empty code write");
        assert!(matches!(
            read_only.write(address, &[1]),
            Err(Error::ReadOnly { .. })
        ));
        assert!(matches!(
            read_only.write_code(address, &[1]),
            Err(Error::ReadOnly { .. })
        ));
    }

    #[test]
    fn zero_length_reads_are_no_ops_in_every_mode() {
        let mut empty: [u8; 0] = [];
        let process_self = LocalMemory::process_self().expect("self");
        assert_eq!(
            process_self.try_read_into(Address::NULL, &mut empty),
            Ok(())
        );
        assert!(process_self.read(Address::NULL, &mut empty).is_ok());
        let read_only = ProcessSelfMemory::current().expect("read only");
        assert_eq!(
            SnapshotMemory::read_into(&read_only, Address::NULL, &mut empty),
            Ok(())
        );
        // Unbound direct reads refuse real ranges, but a zero-length read is
        // still a no-op (memdiver invariant 9).
        let direct = LocalMemory::direct(None).expect("direct");
        assert_eq!(direct.try_read_into(Address::NULL, &mut empty), Ok(()));
        direct.bind_current_thread();
        let session = direct.session().expect("session");
        assert_eq!(
            SnapshotMemory::read_into(&session, Address::NULL, &mut empty),
            Ok(())
        );
    }

    #[test]
    fn local_backends_report_the_current_process() {
        let memory = LocalMemory::process_self().expect("self");
        assert_eq!(memory.pid(), std::process::id());
        let read_only = ProcessSelfMemory::current().expect("read only");
        assert_eq!(read_only.pid(), std::process::id());
    }

    #[test]
    fn local_address_fits_checks_the_host_pointer_width() {
        assert!(local_address_fits(Address::new(0x1000), 0x1000));
        assert!(!local_address_fits(Address::new(u64::MAX - 2), 8));
        assert!(local_address_fits(Address::new(0), 0));
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn out_of_window_ranges_are_refused_without_touching_memory() {
        let memory = LocalMemory::direct(None).expect("direct");
        memory.bind_current_thread();
        let mut out = [0_u8; 4];
        assert_eq!(
            memory.try_read_into(Address::new(0x1_0000_0000), &mut out),
            Err(ReadFault::OutOfRange)
        );
        assert!(
            memory
                .query(Address::new(0x1_0000_1000))
                .expect("query")
                .is_none()
        );
        #[cfg(windows)]
        {
            let error = crate::WritableGuard::new(Address::new(0x1_0000_1000), 8)
                .expect_err("out of window");
            assert!(matches!(error, Error::AddressRange { .. }));
        }
    }

    #[test]
    fn unmapped_reads_fail_and_queries_report_no_region() {
        let memory = LocalMemory::process_self().expect("self");
        assert!(memory.query(Address::NULL).expect("query").is_none());
        let mut out = [0_u8; 4];
        assert!(memory.read(Address::NULL, &mut out).is_err());
    }

    #[test]
    fn mapping_boundary_yields_a_partial_read() {
        let memory = LocalMemory::process_self().expect("self");
        let regions = memory.regions().expect("regions");
        let mut ends: Vec<u64> = regions
            .iter()
            .filter(|region| region.protection().is_readable())
            .map(|region| region.end().get())
            .filter(|end| *end < 0x8000_0000_0000)
            .collect();
        ends.sort_unstable();
        ends.dedup();
        ends.reverse();
        for end in ends {
            let after_is_readable = memory
                .query(Address::new(end))
                .expect("query")
                .is_some_and(|region| region.protection().is_readable());
            if after_is_readable {
                continue;
            }
            let mut out = [0_u8; 8];
            match memory.read(Address::new(end - 4), &mut out) {
                // Some boundaries are readable in practice even when the
                // region query disagrees (Wine's shared-data mapping does
                // this); the OS accepts the transfer and there is no short
                // read to observe. Try the next candidate.
                Ok(()) => continue,
                Err(Error::PartialRead {
                    requested,
                    transferred,
                    ..
                }) => {
                    assert_eq!(requested, 8);
                    assert!((4..8).contains(&transferred), "transferred {transferred}");
                    return;
                }
                Err(other) => panic!("expected a partial read, got {other}"),
            }
        }
        panic!("no readable-to-unreadable mapping boundary found");
    }

    #[test]
    fn scoped_code_write_restores_the_original_protection() {
        let memory = LocalMemory::process_self().expect("self");
        let address = Address::new(code_target as *const () as usize as u64);
        let before = memory.query(address).expect("query").expect("mapped");
        let bytes = memory.read_bytes(address, 8).expect("read code");
        memory.write_code(address, &bytes).expect("code write");
        let after = memory.query(address).expect("query").expect("mapped");
        assert_eq!(before.protection(), after.protection());
        assert_eq!(code_target(), 0x1357_9BDF);
    }

    #[cfg(not(all(windows, target_arch = "x86")))]
    #[test]
    fn guarded_mode_is_explicitly_unavailable() {
        // SAFETY: on this configuration `guarded` performs no unsafe work and
        // returns `Error::Unsupported`; the module-loading invariant is moot.
        let error = unsafe { LocalMemory::guarded(None) }.expect_err("unsupported");
        assert!(matches!(error, Error::Unsupported { .. }));
    }

    #[cfg(all(windows, target_arch = "x86"))]
    #[test]
    fn guarded_mode_is_proven_and_reads_known_bytes() {
        // SAFETY: the test binary remains loaded for the entire test process.
        let memory = unsafe { LocalMemory::guarded(None) }.expect("guarded");
        assert_eq!(memory.mode(), LocalMode::Guarded);
        memory.self_test().expect("guarded self test");
        memory.bind_current_thread();
        let value = 0x5A5A_A5A5_u32;
        let address = Address::new(std::ptr::from_ref(&value) as usize as u64);
        assert_eq!(memory.read_u32(address).expect("read"), value);
    }

    #[test]
    fn snapshot_reads_map_local_errors_to_faults() {
        let memory = LocalMemory::process_self().expect("self");
        let value = [1_u8, 2, 3, 4];
        let address = Address::new(value.as_ptr() as usize as u64);
        let mut out = [0_u8; 4];
        SnapshotMemory::read_into(&memory, address, &mut out).expect("read");
        assert_eq!(out, value);
        let overflow = SnapshotMemory::read_into(&memory, Address::new(u64::MAX - 1), &mut out);
        assert_eq!(overflow, Err(ReadFault::OutOfRange));
    }

    #[cfg(windows)]
    mod windows_guard {
        use std::ffi::c_void;
        use std::mem::MaybeUninit;
        use std::ptr;

        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_READONLY,
            PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery,
        };

        use super::*;

        const PAGE: usize = 0x1000;

        fn page_protection(address: usize) -> u32 {
            let mut info = MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
            // SAFETY: `info` is a writable exact-size out parameter; the
            // address is only a lookup key.
            let written = unsafe {
                VirtualQuery(
                    address as *const c_void,
                    info.as_mut_ptr(),
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            assert!(written >= size_of::<MEMORY_BASIC_INFORMATION>());
            // SAFETY: `VirtualQuery` filled the structure.
            unsafe { info.assume_init() }.Protect
        }

        /// Two freshly committed pages, released on drop.
        struct Allocation(usize);

        impl Allocation {
            fn two_pages() -> Self {
                // SAFETY: a fresh private two-page allocation that nothing
                // else knows about; released in `Drop`.
                let base = unsafe {
                    VirtualAlloc(
                        ptr::null(),
                        2 * PAGE,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE,
                    )
                };
                assert!(!base.is_null());
                Self(base as usize)
            }

            fn address(&self) -> Address {
                Address::new(self.0 as u64)
            }
        }

        impl Drop for Allocation {
            fn drop(&mut self) {
                // SAFETY: releases exactly the allocation made above, which
                // the tests never hand to anyone else.
                unsafe { VirtualFree(self.0 as *mut c_void, 0, MEM_RELEASE) };
            }
        }

        #[test]
        fn writable_guard_covers_a_multi_page_range_and_restores_it() {
            use windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE;
            let allocation = Allocation::two_pages();
            let before_first = page_protection(allocation.0);
            let before_second = page_protection(allocation.0 + PAGE);
            let guard = crate::WritableGuard::new(allocation.address(), 2 * PAGE).expect("guard");
            // Every page of the range is writable while the guard is active.
            assert_eq!(page_protection(allocation.0), PAGE_EXECUTE_READWRITE);
            assert_eq!(page_protection(allocation.0 + PAGE), PAGE_EXECUTE_READWRITE);
            guard.restore().expect("restore");
            assert_eq!(page_protection(allocation.0), before_first);
            assert_eq!(page_protection(allocation.0 + PAGE), before_second);
        }

        #[test]
        fn writable_guard_refuses_ranges_across_regions() {
            let allocation = Allocation::two_pages();
            let mut previous = 0;
            // SAFETY: changes only the second page of this private
            // allocation, splitting it into two regions.
            let changed = unsafe {
                VirtualProtect(
                    (allocation.0 + PAGE) as *const c_void,
                    PAGE,
                    PAGE_READONLY,
                    &raw mut previous,
                )
            };
            assert!(changed != 0);
            let before_first = page_protection(allocation.0);
            let before_second = page_protection(allocation.0 + PAGE);
            let error = crate::WritableGuard::new(allocation.address(), 2 * PAGE)
                .expect_err("cross-region");
            assert!(matches!(error, Error::MemoryRange { .. }));
            assert_eq!(page_protection(allocation.0), before_first);
            assert_eq!(page_protection(allocation.0 + PAGE), before_second);
        }
    }
}
