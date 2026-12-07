//! Operating-system mechanisms used by the in-process backends.

#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt;
use std::ptr;

use memdiver_core::{Address, Error, Region, Result};
#[cfg(target_os = "linux")]
use memdiver_core::{Protection, RegionKind};

use crate::profile::profile_scope;

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct ProcessSelf {
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl ProcessSelf {
    pub(crate) fn current() -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/proc/self/mem")
            .map_err(|source| Error::Open {
                pid: std::process::id(),
                source: memdiver_sys::Error::from(source),
            })?;
        Ok(Self { file })
    }

    pub(crate) fn reader() -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .open("/proc/self/mem")
            .map_err(|source| Error::Open {
                pid: std::process::id(),
                source: memdiver_sys::Error::from(source),
            })?;
        Ok(Self { file })
    }

    pub(crate) fn read(&self, address: Address, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        profile_scope!("ProcessSelf::read");
        let offset = file_offset(address, out.len())?;
        let mut read = 0;
        while read < out.len() {
            use std::os::unix::fs::FileExt;
            match self.file.read_at(&mut out[read..], offset + read as u64) {
                Ok(0) => {
                    return Err(Error::PartialRead {
                        pid: std::process::id(),
                        address,
                        requested: out.len(),
                        transferred: read,
                    });
                }
                Ok(count) => read += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) if read > 0 => {
                    return Err(Error::PartialRead {
                        pid: std::process::id(),
                        address,
                        requested: out.len(),
                        transferred: read,
                    });
                }
                Err(error) => {
                    let source = memdiver_sys::Error::from(error);
                    return Err(Error::Read {
                        pid: std::process::id(),
                        address,
                        len: out.len(),
                        source,
                    });
                }
            }
        }
        Ok(())
    }

    pub(crate) fn write(&self, address: Address, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        profile_scope!("ProcessSelf::write");
        let offset = file_offset(address, bytes.len())?;
        let mut written = 0;
        while written < bytes.len() {
            use std::os::unix::fs::FileExt;
            match self
                .file
                .write_at(&bytes[written..], offset + written as u64)
            {
                Ok(0) => {
                    return Err(Error::PartialWrite {
                        pid: std::process::id(),
                        address,
                        requested: bytes.len(),
                        transferred: written,
                    });
                }
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) if written > 0 => {
                    return Err(Error::PartialWrite {
                        pid: std::process::id(),
                        address,
                        requested: bytes.len(),
                        transferred: written,
                    });
                }
                Err(error) => {
                    return Err(Error::Write {
                        pid: std::process::id(),
                        address,
                        len: bytes.len(),
                        source: memdiver_sys::Error::from(error),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn file_offset(address: Address, len: usize) -> Result<u64> {
    let start = address.get();
    let end = start.checked_add(len as u64).ok_or(Error::AddressRange {
        pid: std::process::id(),
        address,
        len,
    })?;
    if end > (i64::MAX as u64).saturating_add(1) {
        return Err(Error::AddressRange {
            pid: std::process::id(),
            address,
            len,
        });
    }
    Ok(start)
}

#[cfg(windows)]
#[derive(Debug, Default)]
pub(crate) struct ProcessSelf;

#[cfg(windows)]
impl ProcessSelf {
    pub(crate) fn current() -> Result<Self> {
        memdiver_sys::initialize().map_err(|source| Error::Open {
            pid: std::process::id(),
            source,
        })?;
        Ok(Self)
    }

    pub(crate) fn reader() -> Result<Self> {
        Self::current()
    }

    pub(crate) fn read(&self, address: Address, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        local_range(address, out.len())?;
        profile_scope!("ProcessSelf::read");
        match memdiver_sys::read_local(address.get(), out) {
            Ok(copied) if copied == out.len() => Ok(()),
            Ok(copied) => Err(Error::PartialRead {
                pid: std::process::id(),
                address,
                requested: out.len(),
                transferred: copied,
            }),
            Err(source) => {
                if let Some(transferred) = source.transferred()
                    && transferred > 0
                    && transferred < out.len()
                {
                    return Err(Error::PartialRead {
                        pid: std::process::id(),
                        address,
                        requested: out.len(),
                        transferred,
                    });
                }
                Err(Error::Read {
                    pid: std::process::id(),
                    address,
                    len: out.len(),
                    source,
                })
            }
        }
    }

    pub(crate) fn write(&self, address: Address, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        profile_scope!("ProcessSelf::write");
        self.write_unprofiled(address, bytes)
    }

    /// [`ProcessSelf::write`] without a profiling scope, for the window in
    /// which `write_code_current` has pages writable: no profiler callback
    /// may run (or unwind) between the protection change and its restoration.
    pub(crate) fn write_unprofiled(&self, address: Address, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        local_range(address, bytes.len())?;
        match memdiver_sys::write_local(address.get(), bytes) {
            Ok(copied) if copied == bytes.len() => Ok(()),
            Ok(copied) => Err(Error::PartialWrite {
                pid: std::process::id(),
                address,
                requested: bytes.len(),
                transferred: copied,
            }),
            Err(source) => {
                if let Some(transferred) = source.transferred()
                    && transferred > 0
                    && transferred < bytes.len()
                {
                    return Err(Error::PartialWrite {
                        pid: std::process::id(),
                        address,
                        requested: bytes.len(),
                        transferred,
                    });
                }
                Err(Error::Write {
                    pid: std::process::id(),
                    address,
                    len: bytes.len(),
                    source,
                })
            }
        }
    }
}

#[cfg(windows)]
/// Rejects a local range that does not fit this process before any OS call.
fn local_range(address: Address, len: usize) -> Result<()> {
    let fits = address
        .get()
        .checked_add(len as u64)
        .is_some_and(|end| end <= usize::MAX as u64);
    if fits {
        Ok(())
    } else {
        Err(Error::AddressRange {
            pid: std::process::id(),
            address,
            len,
        })
    }
}

/// Returns the committed local region containing `address`.
pub(crate) fn query_region(address: Address) -> Result<Option<Region>> {
    profile_scope!("platform::query_region");
    query_region_unprofiled(address)
}

/// [`query_region`] without a profiling scope. The direct-read region cache
/// calls this on a miss so that reads through a `DirectSession` never record
/// a scope, even when they have to query the operating system.
pub(crate) fn query_region_unprofiled(address: Address) -> Result<Option<Region>> {
    #[cfg(target_os = "linux")]
    {
        Ok(query_region_linux(address))
    }
    #[cfg(windows)]
    {
        query_region_windows(address)
    }
}

/// One `/proc/self/maps` line: base, end, protection, kind and the backing
/// path. Path bytes are preserved as-is: they can be non-UTF-8.
#[cfg(target_os = "linux")]
fn parse_maps_line(
    line: &[u8],
) -> Option<(u64, u64, Protection, RegionKind, Option<std::path::PathBuf>)> {
    let mut position = 0;
    let range = next_field(line, &mut position)?;
    let permissions = next_field(line, &mut position)?;
    let _offset = next_field(line, &mut position)?;
    let _device = next_field(line, &mut position)?;
    let _inode = next_field(line, &mut position)?;
    let separator = range.iter().position(|byte| *byte == b'-')?;
    let start = u64::from_str_radix(std::str::from_utf8(&range[..separator]).ok()?, 16).ok()?;
    let end = u64::from_str_radix(std::str::from_utf8(&range[separator + 1..]).ok()?, 16).ok()?;
    let mut protection = Protection::empty();
    if permissions.first().copied() == Some(b'r') {
        protection |= Protection::READ;
    }
    if permissions.get(1).copied() == Some(b'w') {
        protection |= Protection::WRITE;
    }
    if permissions.get(2).copied() == Some(b'x') {
        protection |= Protection::EXECUTE;
    }
    // The kernel pads the pathname column with spaces after the inode.
    // Skip the whole padding run; special mappings start with '['.
    while position < line.len() && line[position].is_ascii_whitespace() {
        position += 1;
    }
    let mut path_bytes = line.get(position..).unwrap_or_default();
    // The kernel appends this marker for deleted mappings. A real file name
    // ending in the same text is indistinguishable; accept the ambiguity.
    path_bytes = path_bytes.strip_suffix(b" (deleted)").unwrap_or(path_bytes);
    let has_path = !path_bytes.is_empty() && path_bytes.first() != Some(&b'[');
    let path = has_path
        .then(|| std::path::PathBuf::from(std::ffi::OsString::from_vec(path_bytes.to_vec())));
    let kind = if has_path {
        RegionKind::Mapped
    } else {
        RegionKind::Private
    };
    Some((start, end, protection, kind, path))
}

#[cfg(target_os = "linux")]
fn next_field<'a>(line: &'a [u8], position: &mut usize) -> Option<&'a [u8]> {
    while *position < line.len() && line[*position] == b' ' {
        *position += 1;
    }
    let start = *position;
    while *position < line.len() && line[*position] != b' ' {
        *position += 1;
    }
    (start < *position).then(|| &line[start..*position])
}

#[cfg(target_os = "linux")]
fn query_region_linux(address: Address) -> Option<Region> {
    let maps = std::fs::read("/proc/self/maps").ok()?;
    for line in maps.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some((start, end, protection, kind, path)) = parse_maps_line(line) else {
            continue;
        };
        let value = address.get();
        if value < start || value >= end {
            continue;
        }
        return Some(Region::new(
            Address::new(start),
            end - start,
            protection,
            kind,
            path,
        ));
    }
    None
}

#[cfg(windows)]
fn query_region_windows(address: Address) -> Result<Option<Region>> {
    let region = memdiver_sys::local_region(address.get()).map_err(|source| Error::Query {
        pid: std::process::id(),
        what: "local memory region",
        source,
    })?;
    Ok(region.map(|region| {
        Region::new(
            Address::new(region.base),
            region.size,
            region.protection,
            region.kind,
            region.path,
        )
    }))
}

/// Enumerates committed local regions in ascending address order.
pub(crate) fn enumerate_regions() -> Result<Vec<Region>> {
    profile_scope!("platform::enumerate_regions");
    #[cfg(target_os = "linux")]
    {
        enumerate_regions_linux()
    }
    #[cfg(windows)]
    {
        enumerate_regions_windows()
    }
}

#[cfg(target_os = "linux")]
fn enumerate_regions_linux() -> Result<Vec<Region>> {
    let maps = std::fs::read("/proc/self/maps").map_err(|source| Error::Enumerate {
        pid: std::process::id(),
        what: "local memory regions",
        source: memdiver_sys::Error::from(source),
    })?;
    let mut regions = Vec::new();
    for line in maps.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some((start, end, protection, kind, path)) = parse_maps_line(line) else {
            continue;
        };
        regions.push(Region::new(
            Address::new(start),
            end.saturating_sub(start),
            protection,
            kind,
            path,
        ));
    }
    Ok(regions)
}

#[cfg(windows)]
fn enumerate_regions_windows() -> Result<Vec<Region>> {
    let regions = memdiver_sys::local_regions().map_err(|source| Error::Enumerate {
        pid: std::process::id(),
        what: "local memory regions",
        source,
    })?;
    Ok(regions
        .into_iter()
        .map(|region| {
            Region::new(
                Address::new(region.base),
                region.size,
                region.protection,
                region.kind,
                region.path,
            )
        })
        .collect())
}

/// Copies through volatile reads after the caller established readability.
///
/// Four bytes are copied at a time while the source stays 4-aligned (every
/// object field is), bytewise otherwise. Other threads may write the source
/// concurrently; a volatile read takes whatever is there without assuming it
/// stays.
///
/// # Safety
///
/// Every byte of `[source, source + out.len())` must be mapped and readable
/// for the duration of the call.
pub(crate) unsafe fn copy_volatile(source: usize, out: &mut [u8]) {
    let mut offset = 0;
    if source.is_multiple_of(std::mem::align_of::<u32>()) {
        let (chunks, remainder) = out.as_chunks_mut::<4>();
        for chunk in chunks {
            // SAFETY: the caller guarantees four readable bytes at
            // `source + offset`, which is 4-aligned because `source` is and
            // `offset` advances in steps of four.
            let value =
                unsafe { ptr::read_volatile(ptr::with_exposed_provenance::<u32>(source + offset)) };
            *chunk = value.to_ne_bytes();
            offset += 4;
        }
        for byte in remainder {
            // SAFETY: the caller guarantees a readable byte at `source + offset`.
            *byte =
                unsafe { ptr::read_volatile(ptr::with_exposed_provenance::<u8>(source + offset)) };
            offset += 1;
        }
    } else {
        for byte in out.iter_mut() {
            // SAFETY: the caller guarantees a readable byte at `source + offset`.
            *byte =
                unsafe { ptr::read_volatile(ptr::with_exposed_provenance::<u8>(source + offset)) };
            offset += 1;
        }
    }
}

/// Why one or more pages could not be restored to their previous protection.
#[derive(Debug)]
pub struct RestoreFailure {
    /// The first page whose protection could not be restored.
    pub first: Box<Error>,
    /// Number of further pages that also failed to restore.
    pub additional_failures: usize,
}

/// Combines the outcome of a scoped code write (or a protection change) with
/// the outcome of restoring the changed pages' protections, keeping both
/// failures and the number of additional restoration failures.
fn combine_write_and_restore(
    pid: u32,
    address: Address,
    len: usize,
    write_result: Result<()>,
    restore_result: std::result::Result<(), RestoreFailure>,
) -> Result<()> {
    match (write_result, restore_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(failure), Ok(())) => Err(failure),
        (Ok(()), Err(restore)) => Err(Error::CodeWriteRestore {
            pid,
            address,
            len,
            transferred: len,
            restore: restore.first,
            additional_restore_failures: restore.additional_failures,
        }),
        (Err(failure), Err(restore)) => Err(Error::CodeWrite {
            pid,
            address,
            len,
            failure: Box::new(failure),
            restore: restore.first,
            additional_restore_failures: restore.additional_failures,
        }),
    }
}

/// Runs a scoped local code write, restoring every page's exact raw
/// protection on every path. A zero-length write is a no-op and does not
/// touch the target.
pub(crate) fn write_code_current(address: Address, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    profile_scope!("platform::write_code_current");
    let pid = std::process::id();
    #[cfg(target_os = "linux")]
    {
        let write_result = ProcessSelf::current()?.write(address, bytes);
        combine_write_and_restore(pid, address, bytes.len(), write_result, Ok(()))
    }
    #[cfg(windows)]
    {
        let guard = WritableGuard::new(address, bytes.len())?;
        let write_result = ProcessSelf::current()?.write_unprofiled(address, bytes);
        let restore_result = guard.restore();
        combine_write_and_restore(pid, address, bytes.len(), write_result, restore_result)
    }
}

/// A scoped Windows protection change restoring exact raw per-page values.
#[cfg(windows)]
#[derive(Debug)]
pub struct WritableGuard {
    pages: Vec<(
        usize,
        windows_sys::Win32::System::Memory::PAGE_PROTECTION_FLAGS,
    )>,
    page_size: usize,
    active: bool,
}

#[cfg(windows)]
impl WritableGuard {
    /// Makes one committed local range writable while retaining each page's
    /// exact previous raw protection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for an empty range,
    /// [`Error::AddressRange`] for overflow and [`Error::MemoryRange`] or
    /// [`Error::Protect`] when the range is not one committed region or a page
    /// cannot be changed. When a page cannot be changed after earlier pages
    /// were already made writable, those pages are restored first: a plain
    /// [`Error::Protect`] reports that the restoration succeeded, and
    /// [`Error::CodeWrite`] keeps both the change failure and the first
    /// restoration failure plus the number of additional restoration
    /// failures.
    pub fn new(address: Address, len: usize) -> Result<Self> {
        use windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE;
        if len == 0 {
            return Err(Error::InvalidLength {
                pid: std::process::id(),
                operation: "WritableGuard::new",
                address,
                len: 0,
            });
        }
        // Truncating `u64` to `usize` would change protection on an
        // unrelated page on i686; refuse ranges that leave this process's
        // address space first.
        let start = usize::try_from(address.get()).map_err(|_| Error::AddressRange {
            pid: std::process::id(),
            address,
            len,
        })?;
        let end = start.checked_add(len).ok_or(Error::AddressRange {
            pid: std::process::id(),
            address,
            len,
        })?;
        let region = memdiver_sys::local_region(address.get())
            .map_err(|source| Error::Query {
                pid: std::process::id(),
                what: "local code region",
                source,
            })?
            .ok_or_else(|| Error::MemoryRange {
                pid: std::process::id(),
                address,
                len,
                reason: "the code range has no committed local region".to_owned(),
            })?;
        let region_start = region.base;
        let region_end = region.base.saturating_add(region.size);
        if (start as u64) < region_start || (end as u64) > region_end {
            return Err(Error::MemoryRange {
                pid: std::process::id(),
                address,
                len,
                reason: "the code range must lie in one committed local region".to_owned(),
            });
        }
        let page_size = local_page_size()?;
        let first = start & !(page_size - 1);
        let last = (end - 1) & !(page_size - 1);
        let mut pages = Vec::new();
        let mut page = first;
        loop {
            let page_region = memdiver_sys::local_region(page as u64)
                .map_err(|source| Error::Query {
                    pid: std::process::id(),
                    what: "local code page",
                    source,
                })?
                .ok_or_else(|| Error::MemoryRange {
                    pid: std::process::id(),
                    address,
                    len,
                    reason: "one code page could not be queried".to_owned(),
                })?;
            if page_region.base > page as u64
                || page_region.base.saturating_add(page_region.size) <= page as u64
            {
                return Err(Error::MemoryRange {
                    pid: std::process::id(),
                    address,
                    len,
                    reason: "one code page is not in its reported committed region".to_owned(),
                });
            }
            pages.push((page, 0));
            if page == last {
                break;
            }
            page = page.checked_add(page_size).ok_or(Error::AddressRange {
                pid: std::process::id(),
                address,
                len,
            })?;
        }
        for index in 0..pages.len() {
            let page = pages[index].0;
            match memdiver_sys::protect_local_raw(page as u64, page_size, PAGE_EXECUTE_READWRITE) {
                Ok(previous) => pages[index].1 = previous,
                Err(source) => {
                    let failure = Error::Protect {
                        pid: std::process::id(),
                        address: Address::new(page as u64),
                        len: page_size,
                        source,
                    };
                    // Undo exactly the pages already changed; a restoration
                    // failure is kept next to the original failure.
                    let restore_result = restore_pages(page_size, &pages[..index]);
                    let combined = combine_write_and_restore(
                        std::process::id(),
                        address,
                        len,
                        Err(failure),
                        restore_result,
                    );
                    return Err(combined.expect_err("the protection step failed"));
                }
            }
        }
        Ok(Self {
            pages,
            page_size,
            active: true,
        })
    }

    /// Restores every page's exact previous protection immediately.
    ///
    /// # Errors
    ///
    /// Returns [`RestoreFailure`] with the first restoration failure and the
    /// number of further pages that also failed. Drop retries every remaining
    /// page but does not report a second failure.
    pub fn restore(mut self) -> std::result::Result<(), RestoreFailure> {
        self.restore_inner()
    }

    fn restore_inner(&mut self) -> std::result::Result<(), RestoreFailure> {
        if !self.active {
            return Ok(());
        }
        let result = restore_pages(self.page_size, &self.pages);
        if result.is_ok() {
            self.active = false;
        }
        result
    }
}

/// Restores the exact raw protection of every recorded page, returning the
/// first failure and how many further pages also failed.
#[cfg(windows)]
fn restore_pages(
    page_size: usize,
    pages: &[(
        usize,
        windows_sys::Win32::System::Memory::PAGE_PROTECTION_FLAGS,
    )],
) -> std::result::Result<(), RestoreFailure> {
    let mut first = None;
    let mut additional_failures = 0;
    for (page, protection) in pages {
        if let Err(source) = memdiver_sys::protect_local_raw(*page as u64, page_size, *protection) {
            let error = Error::Protect {
                pid: std::process::id(),
                address: Address::new(*page as u64),
                len: page_size,
                source,
            };
            match first {
                None => first = Some(error),
                Some(_) => additional_failures += 1,
            }
        }
    }
    match first {
        None => Ok(()),
        Some(first) => Err(RestoreFailure {
            first: Box::new(first),
            additional_failures,
        }),
    }
}

#[cfg(windows)]
impl Drop for WritableGuard {
    fn drop(&mut self) {
        let _ = self.restore_inner();
    }
}

#[cfg(windows)]
fn local_page_size() -> Result<usize> {
    let page = memdiver_sys::page_size().map_err(|source| Error::Query {
        pid: std::process::id(),
        what: "system page size",
        source,
    })?;
    usize::try_from(page).map_err(|_| Error::MemoryRange {
        pid: std::process::id(),
        address: Address::NULL,
        len: 0,
        reason: "the system page size does not fit this process".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volatile_copy_handles_aligned_and_unaligned_sources() {
        let source = [1_u8, 2, 3, 4, 5, 6, 7, 8, 9];
        let mut out = [0_u8; 9];
        // SAFETY: `source` is a live array of nine readable bytes.
        unsafe { copy_volatile(source.as_ptr() as usize, &mut out) };
        assert_eq!(out, source);

        let mut tail = [0_u8; 8];
        // SAFETY: bytes [1..9) of `source` are readable for the call.
        unsafe { copy_volatile(source.as_ptr() as usize + 1, &mut tail) };
        assert_eq!(tail, source[1..]);
    }

    fn protect_failure() -> Error {
        Error::Protect {
            pid: 7,
            address: Address::new(0x2000),
            len: 0x1000,
            source: memdiver_sys::Error::from(std::io::Error::from(std::io::ErrorKind::Other)),
        }
    }

    // The OS cannot deterministically force a restoration failure after a
    // failed protection change, so the composite error construction and its
    // formatting are pinned by unit tests instead of an end-to-end test.
    #[test]
    fn composite_errors_keep_both_failures_and_the_count() {
        let address = Address::new(0x1234);
        let write_failure = Error::PartialWrite {
            pid: 7,
            address,
            requested: 16,
            transferred: 4,
        };
        let restore = RestoreFailure {
            first: Box::new(protect_failure()),
            additional_failures: 2,
        };
        let combined = combine_write_and_restore(7, address, 16, Err(write_failure), Err(restore))
            .expect_err("both steps failed");
        let text = combined.to_string();
        assert!(text.contains("short write"), "text: {text}");
        assert!(text.contains("failed to change protection"), "text: {text}");
        assert!(
            text.contains("2 additional page restoration failure(s)"),
            "text: {text}"
        );
        let Error::CodeWrite {
            failure,
            restore,
            additional_restore_failures,
            ..
        } = combined
        else {
            panic!("expected a composite code-write error");
        };
        assert!(matches!(*failure, Error::PartialWrite { .. }));
        assert!(matches!(*restore, Error::Protect { .. }));
        assert_eq!(additional_restore_failures, 2);
    }

    #[test]
    fn restore_only_failure_reports_the_written_length() {
        let address = Address::new(0x1234);
        let restore = RestoreFailure {
            first: Box::new(protect_failure()),
            additional_failures: 0,
        };
        let combined = combine_write_and_restore(7, address, 16, Ok(()), Err(restore))
            .expect_err("restore failed");
        let text = combined.to_string();
        assert!(text.contains("wrote 16 of 16 bytes"), "text: {text}");
        assert!(
            text.contains("restoring the original protection failed"),
            "text: {text}"
        );
        let Error::CodeWriteRestore {
            transferred,
            restore,
            additional_restore_failures,
            ..
        } = combined
        else {
            panic!("expected a restore-only code-write error");
        };
        assert_eq!(transferred, 16);
        assert!(matches!(*restore, Error::Protect { .. }));
        assert_eq!(additional_restore_failures, 0);
    }

    #[test]
    fn write_failure_without_restore_problem_is_unchanged() {
        let address = Address::new(0x1234);
        let write_failure = Error::PartialWrite {
            pid: 7,
            address,
            requested: 16,
            transferred: 4,
        };
        let combined = combine_write_and_restore(7, address, 16, Err(write_failure), Ok(()))
            .expect_err("write failed");
        assert!(matches!(combined, Error::PartialWrite { .. }));
        assert!(combine_write_and_restore(7, address, 16, Ok(()), Ok(())).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn maps_lines_parse_paths_kinds_and_padding() {
        // File-backed mapping with a padded inode column.
        let line = b"00400000-00401000 r-xp 00000000 08:01  12345678   /usr/bin/demo";
        let (start, end, protection, kind, path) = parse_maps_line(line).expect("parse");
        assert_eq!((start, end), (0x40_0000, 0x40_1000));
        assert!(protection.is_readable());
        assert!(protection.is_executable());
        assert_eq!(kind, RegionKind::Mapped);
        assert_eq!(path.as_deref(), Some(std::path::Path::new("/usr/bin/demo")));

        // Special mapping: no path, private.
        let line = b"7ffd0000-7ffd1000 rw-p 00000000 00:00 0    [heap]";
        let (_, _, protection, kind, path) = parse_maps_line(line).expect("parse");
        assert!(protection.is_writable());
        assert_eq!(kind, RegionKind::Private);
        assert!(path.is_none());

        // The kernel's deleted marker is stripped.
        let line = b"7f000000-7f001000 r--p 00000000 08:01 42    /lib/libc.so.6 (deleted)";
        let (_, _, _, kind, path) = parse_maps_line(line).expect("parse");
        assert_eq!(kind, RegionKind::Mapped);
        assert_eq!(
            path.as_deref(),
            Some(std::path::Path::new("/lib/libc.so.6"))
        );

        // A line with no path column at all: anonymous and private.
        let line = b"7fff0000-7fff1000 rw-p 00000000 00:00 0";
        let (_, _, _, kind, path) = parse_maps_line(line).expect("parse");
        assert_eq!(kind, RegionKind::Private);
        assert!(path.is_none());

        // Non-UTF-8 path bytes are preserved.
        let mut line = b"7f000000-7f001000 r--p 00000000 08:01 42    /tmp/".to_vec();
        line.push(0xFF);
        let (_, _, _, kind, path) = parse_maps_line(&line).expect("parse");
        let expected =
            std::path::PathBuf::from(std::ffi::OsString::from_vec(b"/tmp/\xFF".to_vec()));
        assert_eq!(kind, RegionKind::Mapped);
        assert_eq!(path.as_deref(), Some(expected.as_path()));

        // Malformed lines are refused.
        assert!(parse_maps_line(b"nonsense").is_none());
    }

    #[test]
    fn zero_length_code_write_is_a_no_op() {
        let result = write_code_current(Address::NULL, &[]);
        assert!(result.is_ok());
    }
}
