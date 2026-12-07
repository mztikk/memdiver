//! Memory allocation and local protection changes.
//!
//! [`Process::allocate`] and [`Process::allocate_near`] allocate memory in a
//! target process (Windows only; Linux has no way to allocate in another
//! process without attaching to it and returns [`Error::Unsupported`]).
//! [`allocate_local`] and [`allocate_local_near`] allocate in the current
//! process on every platform. All allocation entry points return an owning
//! [`Allocation`] that releases the memory exactly once.
//!
//! The near search (`allocate_near`/`allocate_local_near`) keeps the
//! allocation's base within one signed 32-bit displacement of a target
//! address so a `rel32` jump can always bridge the gap. It searches free
//! regions in allocation-granularity steps, closest first. The local search
//! is guided by the current process's committed regions (`/proc/self/maps`
//! on Linux, `VirtualQuery` on Windows) and claims each candidate exactly
//! (`MAP_FIXED_NOREPLACE` on Linux), so a racing allocation can never be
//! silently moved.

use crate::profile::profile_scope;
use memdiver_sys::Protection;

use crate::address::Address;
use crate::error::{Error, Result};
use crate::process::Process;
use memdiver_sys::Error as OsError;

/// The widest signed 32-bit displacement a `rel32` jump can bridge, minus
/// one allocation granularity of slack.
pub const MAX_NEAR_DISTANCE: u64 = 0x7FFF_0000;

/// How an [`Allocation`] is released.
#[derive(Debug)]
enum Owner<'p> {
    /// The allocation lives in the current process.
    Local,
    /// The allocation lives in the process the handle pins.
    Process(&'p Process),
}

/// An owning memory allocation in a process.
///
/// Dropping the allocation releases it exactly once (failures are ignored:
/// library code never logs). [`Allocation::free`] releases it eagerly and
/// reports failures.
#[derive(Debug)]
pub struct Allocation<'p> {
    owner: Owner<'p>,
    base: Address,
    size: usize,
    freed: bool,
}

impl Allocation<'_> {
    /// The base address of the allocation.
    #[must_use]
    pub fn base(&self) -> Address {
        self.base
    }

    /// The allocation size in bytes (rounded up to a whole number of pages).
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// The process the allocation lives in.
    #[must_use]
    pub fn pid(&self) -> u32 {
        match self.owner {
            Owner::Local => std::process::id(),
            Owner::Process(process) => process.pid(),
        }
    }

    /// Releases the allocation now and reports failures.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Free`] when the operating system refuses to release
    /// the range.
    pub fn free(mut self) -> Result<()> {
        self.release()
    }

    fn release(&mut self) -> Result<()> {
        if self.freed {
            return Ok(());
        }
        self.freed = true;
        let result = match self.owner {
            Owner::Local => memdiver_sys::free_local(self.base.get(), self.size),
            Owner::Process(process) => process.free_allocation(self.base, self.size),
        };
        result.map_err(|source| Error::Free {
            pid: self.pid(),
            address: self.base,
            size: self.size,
            source,
        })
    }
}

impl Drop for Allocation<'_> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Rounds a requested allocation size up to a whole number of pages.
fn rounded_size(pid: u32, size: usize, page: u64) -> Result<usize> {
    if size == 0 {
        return Err(Error::InvalidLength {
            pid,
            operation: "allocation",
            address: Address::NULL,
            len: 0,
        });
    }
    let page = usize::try_from(page).unwrap_or(0x1000).max(1);
    let rounded = size
        .checked_add(page - 1)
        .map(|value| value & !(page - 1))
        .ok_or(Error::AddressRange {
            pid,
            address: Address::NULL,
            len: size,
        })?;
    Ok(rounded)
}

/// Allocation hints near `target`, closest first: the granularity-aligned
/// target address, then the aligned addresses one granularity above and
/// below, and so on.
fn near_hints(target: Address, granularity: u64, max_distance: u64) -> NearHints {
    let granularity = granularity.max(1);
    NearHints {
        target: target.get(),
        mask: !(granularity - 1),
        granularity,
        step: granularity,
        max_distance,
        first: true,
        pending_down: None,
    }
}

struct NearHints {
    target: u64,
    mask: u64,
    granularity: u64,
    step: u64,
    max_distance: u64,
    first: bool,
    pending_down: Option<u64>,
}

impl Iterator for NearHints {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        if let Some(down) = self.pending_down.take() {
            return Some(down);
        }
        if self.first {
            self.first = false;
            return Some(self.target & self.mask);
        }
        if self.step > self.max_distance {
            return None;
        }
        let up = self.target.saturating_add(self.step) & self.mask;
        let down = self.target.saturating_sub(self.step) & self.mask;
        self.step = self.step.saturating_add(self.granularity);
        self.pending_down = Some(down);
        Some(up)
    }
}

/// The parameters of one near-allocation search.
struct NearWindow {
    pid: u32,
    target: Address,
    size: usize,
    granularity: u64,
    max_distance: u64,
    minimum: u64,
    maximum: u64,
}

impl NearWindow {
    /// The in-window hints, in the order they are probed.
    fn hints(&self) -> impl Iterator<Item = u64> + '_ {
        let size = self.size as u64;
        let minimum = self.minimum;
        let maximum = self.maximum;
        let distance = self.max_distance;
        let target = self.target.get();
        near_hints(self.target, self.granularity, self.max_distance).filter(move |hint| {
            *hint >= minimum
                && hint.saturating_add(size) <= maximum
                && hint.abs_diff(target) <= distance
        })
    }
}

/// The near-allocation search: tries every in-window hint in order until one
/// `attempt` produces an allocation.
fn allocate_near_with<'p>(
    window: NearWindow,
    mut attempt: impl FnMut(u64) -> Result<Option<Allocation<'p>>>,
) -> Result<Allocation<'p>> {
    for hint in window.hints() {
        if let Some(allocation) = attempt(hint)? {
            return Ok(allocation);
        }
    }
    Err(Error::Allocate {
        pid: window.pid,
        size: window.size,
        source: no_free_range(),
    })
}

/// Maps an allocation failure from the OS layer: a capability refusal stays
/// [`Error::Unsupported`], everything else becomes [`Error::Allocate`].
fn allocation_error(pid: u32, size: usize, source: OsError) -> Error {
    match source.kind() {
        memdiver_sys::ErrorKind::Unsupported => Error::Unsupported {
            operation: "allocating memory in a process",
            reason: "the platform cannot allocate memory in another process",
        },
        _ => Error::Allocate { pid, size, source },
    }
}

/// The synthetic failure of an exhausted near search: every candidate was
/// taken and no single operating-system error caused it.
fn no_free_range() -> OsError {
    memdiver_sys::Error::from(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
}

/// Returns `true` when `[hint, hint + size)` overlaps any committed range.
fn covered(committed: &[(u64, u64)], hint: u64, size: usize) -> bool {
    let end = hint.saturating_add(size as u64);
    committed
        .iter()
        .any(|(start, stop)| *start < end && hint < *stop)
}

impl Process {
    /// Allocates `size` bytes of memory in the target process.
    ///
    /// The allocation is committed read/write/execute as given by
    /// `protection` and released by the returned [`Allocation`]. On Linux
    /// this returns [`Error::Unsupported`]: the platform has no way to
    /// allocate memory in another process without attaching to it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReadOnly`] for a read-only handle,
    /// [`Error::InvalidLength`] for a zero size, [`Error::AddressRange`] when
    /// the rounded size overflows, [`Error::Unsupported`] on Linux, and
    /// [`Error::Allocate`] when the operating system refuses the allocation.
    pub fn allocate(&self, size: usize, protection: Protection) -> Result<Allocation<'_>> {
        profile_scope!("Process::allocate");
        self.allocate_with_hint(None, size, protection)
    }

    /// Allocates `size` bytes within one signed 32-bit displacement of
    /// `target` ([`MAX_NEAR_DISTANCE`]), so a `rel32` jump from `target` can
    /// reach the allocation.
    ///
    /// Free regions are searched in allocation-granularity steps, closest
    /// first. On Linux this returns [`Error::Unsupported`] like
    /// [`Process::allocate`].
    ///
    /// # Errors
    ///
    /// As [`Process::allocate`]; [`Error::Allocate`] also reports an
    /// exhausted search when no free region in the window fits the request.
    pub fn allocate_near(
        &self,
        target: Address,
        size: usize,
        protection: Protection,
    ) -> Result<Allocation<'_>> {
        profile_scope!("Process::allocate_near");
        self.check_allocatable()?;
        let page =
            memdiver_sys::page_size().map_err(|source| allocation_error(self.pid, size, source))?;
        let size = rounded_size(self.pid, size, page)?;
        let granularity = memdiver_sys::allocation_granularity()
            .map_err(|source| allocation_error(self.pid, size, source))?;
        let (minimum, maximum) = memdiver_sys::application_range()
            .map_err(|source| allocation_error(self.pid, size, source))?;
        let window = NearWindow {
            pid: self.pid,
            target,
            size,
            granularity,
            max_distance: MAX_NEAR_DISTANCE,
            minimum,
            maximum,
        };
        allocate_near_with(window, |hint| {
            let base = self
                .inner
                .allocate(Some(hint), size, protection)
                .map_err(|source| allocation_error(self.pid, size, source))?;
            Ok(base.map(|base| Allocation {
                owner: Owner::Process(self),
                base: Address::new(base),
                size,
                freed: false,
            }))
        })
    }

    fn allocate_with_hint(
        &self,
        hint: Option<u64>,
        size: usize,
        protection: Protection,
    ) -> Result<Allocation<'_>> {
        self.check_allocatable()?;
        let page =
            memdiver_sys::page_size().map_err(|source| allocation_error(self.pid, size, source))?;
        let size = rounded_size(self.pid, size, page)?;
        let base = self
            .inner
            .allocate(hint, size, protection)
            .map_err(|source| allocation_error(self.pid, size, source))?;
        let base = base.ok_or_else(|| Error::Allocate {
            pid: self.pid,
            size,
            source: no_free_range(),
        })?;
        Ok(Allocation {
            owner: Owner::Process(self),
            base: Address::new(base),
            size,
            freed: false,
        })
    }

    fn check_allocatable(&self) -> Result<()> {
        if !self.is_writable() {
            return Err(Error::ReadOnly {
                pid: self.pid,
                operation: "allocation",
                address: Address::NULL,
                len: 0,
            });
        }
        Ok(())
    }

    pub(crate) fn free_allocation(
        &self,
        base: Address,
        size: usize,
    ) -> std::result::Result<(), OsError> {
        self.inner.free(base.get(), size)
    }
}

/// Allocates `size` bytes of memory in the current process.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] for a zero size, [`Error::AddressRange`]
/// when the rounded size overflows, and [`Error::Allocate`] when the
/// operating system refuses the allocation.
pub fn allocate_local(size: usize, protection: Protection) -> Result<Allocation<'static>> {
    profile_scope!("allocate_local");
    let pid = std::process::id();
    let page = memdiver_sys::page_size().map_err(|source| allocation_error(pid, size, source))?;
    let size = rounded_size(pid, size, page)?;
    let base = memdiver_sys::allocate_local_at(None, size, protection)
        .map_err(|source| allocation_error(pid, size, source))?
        .ok_or_else(|| Error::Allocate {
            pid,
            size,
            source: no_free_range(),
        })?;
    Ok(Allocation {
        owner: Owner::Local,
        base: Address::new(base),
        size,
        freed: false,
    })
}

/// Allocates `size` bytes in the current process within one signed 32-bit
/// displacement of `target` ([`MAX_NEAR_DISTANCE`]).
///
/// The search consults the current process's committed regions and claims
/// each candidate exactly, so a racing allocation is never silently moved.
///
/// # Errors
///
/// As [`allocate_local`]; [`Error::Allocate`] also reports an exhausted
/// search when no free region in the window fits the request.
pub fn allocate_local_near(
    target: Address,
    size: usize,
    protection: Protection,
) -> Result<Allocation<'static>> {
    profile_scope!("allocate_local_near");
    let pid = std::process::id();
    let page = memdiver_sys::page_size().map_err(|source| allocation_error(pid, size, source))?;
    let size = rounded_size(pid, size, page)?;
    let granularity = memdiver_sys::allocation_granularity()
        .map_err(|source| allocation_error(pid, size, source))?;
    let (minimum, maximum) =
        memdiver_sys::application_range().map_err(|source| allocation_error(pid, size, source))?;
    let regions =
        memdiver_sys::local_regions().map_err(|source| allocation_error(pid, size, source))?;
    let mut committed: Vec<(u64, u64)> = regions
        .iter()
        .map(|region| (region.base, region.base.saturating_add(region.size)))
        .collect();
    committed.sort_unstable();
    let window = NearWindow {
        pid,
        target,
        size,
        granularity,
        max_distance: MAX_NEAR_DISTANCE,
        minimum,
        maximum,
    };
    allocate_near_with(window, |hint| {
        if covered(&committed, hint, size) {
            return Ok(None);
        }
        let base = memdiver_sys::allocate_local_at(Some(hint), size, protection)
            .map_err(|source| allocation_error(pid, size, source))?;
        Ok(base.map(|base| Allocation {
            owner: Owner::Local,
            base: Address::new(base),
            size,
            freed: false,
        }))
    })
}

/// Changes the protection of a range in the current process and returns the
/// previous protection of its first page.
///
/// This is the local counterpart of [`Process::protect`]; it is available on
/// Linux too, where changing another process's protection is impossible.
/// Like `VirtualProtect`, the start is rounded down to a page boundary and
/// the length extended to cover the last page.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] for an empty range, [`Error::AddressRange`]
/// when the range overflows, [`Error::InvalidProtection`] when the platform
/// cannot represent the requested flags, and [`Error::Protect`] when the
/// operating system rejects the change.
pub fn protect_local(address: Address, len: usize, protection: Protection) -> Result<Protection> {
    let pid = std::process::id();
    if len == 0 {
        return Err(Error::InvalidLength {
            pid,
            operation: "protect_local",
            address,
            len: 0,
        });
    }
    validate_local_range(pid, address, len)?;
    memdiver_sys::protect_local(address.get(), len, protection).map_err(|source| {
        match source.kind() {
            memdiver_sys::ErrorKind::InvalidProtection => Error::InvalidProtection {
                pid,
                address,
                len,
                protection,
                source,
            },
            _ => Error::Protect {
                pid,
                address,
                len,
                source,
            },
        }
    })
}

fn validate_local_range(pid: u32, address: Address, len: usize) -> Result<()> {
    if address
        .get()
        .checked_add(len as u64)
        .is_none_or(|end| end > usize::MAX as u64)
    {
        return Err(Error::AddressRange { pid, address, len });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn near_hints_start_closest_and_alternate_sides() {
        let hints: Vec<u64> = near_hints(Address::new(0x40_1234), 0x1000, 0x3000).collect();
        assert_eq!(
            hints,
            [
                0x40_1000, // aligned target
                0x40_2000, 0x40_0000, // one granularity up and down, aligned
                0x40_3000, 0x3F_F000, 0x40_4000,
                0x3F_E000, // the last pair within max_distance
            ]
        );
    }

    #[test]
    fn near_search_returns_the_first_successful_attempt() {
        let asked = RefCell::new(Vec::new());
        let window = NearWindow {
            pid: 7,
            target: Address::new(0x40_0000),
            size: 0x1000,
            granularity: 0x1000,
            max_distance: 0x7FFF_0000,
            minimum: 0x1_0000,
            maximum: 0x8000_0000_0000,
        };
        let allocation = allocate_near_with(window, |hint| {
            asked.borrow_mut().push(hint);
            Ok((hint == 0x3F_F000).then(|| Allocation {
                owner: Owner::Local,
                base: Address::new(hint),
                size: 0x1000,
                freed: true,
            }))
        })
        .expect("near");
        assert_eq!(allocation.base(), Address::new(0x3F_F000));
        assert_eq!(*asked.borrow(), [0x40_0000, 0x40_1000, 0x3F_F000]);
    }

    #[test]
    fn near_search_refuses_when_every_hint_is_taken() {
        let window = NearWindow {
            pid: 7,
            target: Address::new(0x40_0000),
            size: 0x1000,
            granularity: 0x1000,
            max_distance: 0x2000,
            minimum: 0x1_0000,
            maximum: 0x8000_0000_0000,
        };
        let error = allocate_near_with(window, |_| Ok(None)).expect_err("all hints taken");
        match error {
            Error::Allocate { pid, size, source } => {
                assert_eq!(pid, 7);
                assert_eq!(size, 0x1000);
                assert_eq!(source.kind(), memdiver_sys::ErrorKind::Other);
            }
            other => panic!("expected an allocation error, got {other}"),
        }
    }

    #[test]
    fn near_search_skips_hints_outside_the_application_range() {
        let asked = RefCell::new(Vec::new());
        let window = NearWindow {
            pid: 7,
            target: Address::new(0x2000),
            size: 0x1000,
            granularity: 0x1000,
            max_distance: 0x3000,
            minimum: 0x1_0000,
            maximum: 0x8000_0000_0000,
        };
        let error = allocate_near_with(window, |hint| {
            asked.borrow_mut().push(hint);
            Ok(None)
        })
        .expect_err("nothing in range");
        assert!(matches!(error, Error::Allocate { .. }));
        assert!(
            asked.borrow().is_empty(),
            "out-of-range hints are not probed: {:?}",
            asked.borrow()
        );
    }

    #[test]
    fn covered_detects_overlaps_with_committed_ranges() {
        let committed = [(0x1000, 0x3000), (0x5000, 0x6000)];
        assert!(covered(&committed, 0x1000, 0x1000));
        assert!(covered(&committed, 0x2FF0, 0x20));
        assert!(covered(&committed, 0x0FF0, 0x20));
        assert!(!covered(&committed, 0x3000, 0x1000));
        assert!(!covered(&committed, 0x4000, 0x1000));
    }

    #[test]
    fn rounded_sizes_cover_whole_pages_and_reject_zero() {
        assert_eq!(rounded_size(7, 1, 0x1000).expect("round"), 0x1000);
        assert_eq!(rounded_size(7, 0x1000, 0x1000).expect("round"), 0x1000);
        assert_eq!(rounded_size(7, 0x1001, 0x1000).expect("round"), 0x2000);
        assert!(matches!(
            rounded_size(7, 0, 0x1000),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            rounded_size(7, usize::MAX, 0x1000),
            Err(Error::AddressRange { .. })
        ));
    }

    #[test]
    fn freed_allocations_do_not_release_twice() {
        let allocation = Allocation {
            owner: Owner::Local,
            base: Address::NULL,
            size: 0,
            freed: true,
        };
        // A freed allocation reports success without touching the OS.
        allocation.free().expect("already freed");
    }
}
