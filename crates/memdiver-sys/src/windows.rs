//! Windows process and memory backend.
//!
//! The default backend uses Win32. The `windows-direct-syscalls` feature selects
//! raw x64 system calls after validated SSN resolution and a startup canary.
//! i686 Wine reaches the x64 ABI through a static compatibility transition.
//! The kernel `HANDLE` stored in [`ProcessHandle`] pins the process instance in
//! either mode. Every operation, including module enumeration, goes through that
//! handle, so PID reuse cannot redirect a query to a different process.

#[cfg(all(
    feature = "windows-direct-syscalls",
    any(target_arch = "x86", target_arch = "x86_64")
))]
mod direct;
#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64"))
))]
mod standard;

#[cfg(all(
    feature = "windows-direct-syscalls",
    any(target_arch = "x86", target_arch = "x86_64")
))]
use direct as backend;
#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64"))
))]
use standard as backend;

use crate::profile::profile_scope;
use std::ffi::{OsString, c_void};
use std::fmt;
use std::fs::File;
use std::mem::zeroed;
use std::os::windows::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_ADDRESS, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NOACCESS,
    ERROR_NOT_FOUND, ERROR_PARTIAL_COPY, ERROR_PATH_NOT_FOUND, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION,
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
    PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
};
#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64")),
    test
))]
use windows_sys::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARMNT,
    IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_ACCESS_RIGHTS, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE,
};

use crate::{
    CodeWriteError, CodeWriteFailure, Error, ErrorKind, PointerWidth, Protection, RawModule,
    RawProcessInfo, RawRegion, RegionKind, RestoreFailure, io_message,
};

const READ_WRITE_ACCESS: PROCESS_ACCESS_RIGHTS = PROCESS_QUERY_INFORMATION
    | PROCESS_VM_OPERATION
    | PROCESS_VM_READ
    | PROCESS_VM_WRITE
    | PROCESS_SYNCHRONIZE;

const READ_ONLY_ACCESS: PROCESS_ACCESS_RIGHTS =
    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_SYNCHRONIZE;

const MAX_MODULE_ATTEMPTS: u32 = 8;
const MAX_PROCESS_ATTEMPTS: u32 = 8;

#[derive(Clone, Copy, Debug)]
pub(crate) struct SystemInfo {
    page_size: u32,
    allocation_granularity: u32,
    minimum_address: u64,
    maximum_address: u64,
}

/// Initializes the selected Windows backend before any process handle is opened.
///
/// With `windows-direct-syscalls`, this resolves and validates every SSN and
/// runs the raw-syscall canary. Failure is [`ErrorKind::Unsupported`]; there is
/// no fallback to Win32.
pub fn initialize() -> Result<(), Error> {
    ensure_backend_supported()
}

fn ensure_backend_supported() -> Result<(), Error> {
    #[cfg(all(
        feature = "windows-direct-syscalls",
        not(any(target_arch = "x86", target_arch = "x86_64"))
    ))]
    {
        return Err(Error::new(
            ErrorKind::Unsupported,
            None,
            "windows-direct-syscalls supports x86_64 Windows and i686 Wine callers",
        ));
    }
    #[cfg(any(
        not(feature = "windows-direct-syscalls"),
        target_arch = "x86",
        target_arch = "x86_64"
    ))]
    {
        backend::ensure_supported()
    }
}

/// A pinned handle to a Windows process.
///
/// Created with [`ProcessHandle::open`]. Dropping the handle closes the kernel
/// handle but never terminates the target process.
pub struct ProcessHandle {
    pid: u32,
    handle: OwnedHandle,
    /// Creation time in 100-nanosecond intervals since 1601, captured at open.
    creation_time: u64,
}

impl fmt::Debug for ProcessHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessHandle")
            .field("pid", &self.pid)
            .field("creation_time", &self.creation_time)
            .finish_non_exhaustive()
    }
}

impl ProcessHandle {
    /// Opens a handle to the process with the given PID.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] for an invalid PID,
    /// [`ErrorKind::ProcessExited`] when the process has already terminated (its
    /// object can linger while another handle keeps it alive),
    /// [`ErrorKind::PermissionDenied`] when `OpenProcess` is denied, and
    /// [`ErrorKind::Other`] for any other Win32 failure.
    pub fn open(pid: u32) -> Result<Self, Error> {
        Self::open_with(pid, true)
    }

    /// Opens a handle to the process with the given PID.
    ///
    /// A read-only handle is opened with query, VM-read, and synchronize rights
    /// only. Write and protection operations then fail.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] for an invalid PID,
    /// [`ErrorKind::ProcessExited`] when the process has already terminated (its
    /// object can linger while another handle keeps it alive),
    /// [`ErrorKind::PermissionDenied`] when `OpenProcess` is denied, and
    /// [`ErrorKind::Other`] for any other Win32 failure.
    pub fn open_with(pid: u32, writable: bool) -> Result<Self, Error> {
        profile_scope!("ProcessHandle::open_with");
        if pid == 0 {
            return Err(Error::new(
                ErrorKind::NotFound,
                None,
                "PID 0 does not name a user process".to_owned(),
            ));
        }

        ensure_backend_supported()?;
        let access = if writable {
            READ_WRITE_ACCESS
        } else {
            READ_ONLY_ACCESS
        };
        let handle = OwnedHandle::new(backend::open_process(access, pid)?);
        // A terminated process object can remain openable while another handle
        // keeps it alive. Reject it here instead of returning a handle whose
        // first operation fails.
        match backend::wait_for_single_object(handle.as_handle(), 0)? {
            WAIT_OBJECT_0 => return Err(process_exited(pid)),
            WAIT_TIMEOUT => {}
            _ => {
                return Err(Error::new(
                    ErrorKind::Other,
                    None,
                    "the process wait returned an unexpected status",
                ));
            }
        }
        let creation_time = backend::process_creation_time(handle.as_handle())?;
        Ok(Self {
            pid,
            handle,
            creation_time,
        })
    }

    /// Returns the PID this handle was opened for.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns the opaque process-instance identity captured at open time.
    ///
    /// This is the process creation time in 100-nanosecond intervals since
    /// 1601. It is stable for the lifetime of the process instance and changes
    /// when the PID is reused.
    #[must_use]
    pub fn start_time(&self) -> u64 {
        self.creation_time
    }

    /// Returns the pointer width of the target process.
    ///
    /// A 32-bit process (including x86-on-x64 and ARM32-on-ARM64) is reported
    /// as [`PointerWidth::Bits32`]; 64-bit targets are [`PointerWidth::Bits64`].
    /// The standard backend uses `IsWow64Process2`, with `IsWow64Process` as a
    /// fallback when the call fails. `IsWow64Process2` is a static kernel32
    /// import, so the standard binary requires a Windows version that exports
    /// it (Windows 10 1709 or newer). The direct backend uses
    /// `NtQueryInformationProcess(ProcessWow64Information)` instead.
    ///
    /// # Errors
    ///
    /// Returns an error when the Win32 query fails.
    pub fn pointer_width(&self) -> Result<PointerWidth, Error> {
        backend::pointer_width(self.handle.as_handle())
    }

    /// Returns the executable path recorded by the operating system, when
    /// available.
    ///
    /// An empty path is reported as `None`; a failed query on the live pinned
    /// handle is an error so callers can distinguish "unavailable" from a
    /// verification failure.
    ///
    /// # Errors
    ///
    /// Returns the Win32 error when `QueryFullProcessImageNameW` fails.
    pub fn exe_path(&self) -> Result<Option<PathBuf>, Error> {
        query_image_path(self.handle.as_handle())
    }

    /// Reads up to `buffer.len()` bytes starting at `address`.
    ///
    /// Returns the number of bytes transferred. A short transfer is not an
    /// error at this layer.
    ///
    /// # Errors
    ///
    /// Returns an error when the address cannot be represented on this host or
    /// when the process-memory read fails. A failure that copied a prefix of
    /// the range exposes the count through [`Error::transferred`].
    pub fn read(&self, address: u64, buffer: &mut [u8]) -> Result<usize, Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        profile_scope!("ProcessHandle::read");
        let address = checked_address(address, buffer.len())?;
        let result = read_memory(self.handle.as_handle(), address, buffer);
        if result.is_err() {
            // A failed transfer against an exited process usually reports
            // ERROR_PARTIAL_COPY rather than ERROR_INVALID_HANDLE. Check the
            // pinned handle before classifying so a scan racing process exit
            // sees ProcessExited and aborts instead of skipping the chunk.
            self.ensure_alive()?;
        }
        result
    }

    /// Writes up to `buffer.len()` bytes starting at `address`.
    ///
    /// Returns the number of bytes transferred. A short transfer is not an
    /// error at this layer. Page protection is not changed; use
    /// [`ProcessHandle::write_code`] when the target page is not writable.
    ///
    /// # Errors
    ///
    /// Returns an error when the address cannot be represented on this host or
    /// when the process-memory write fails. A failure that copied a prefix of
    /// the range exposes the count through [`Error::transferred`].
    pub fn write(&self, address: u64, buffer: &[u8]) -> Result<usize, Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        profile_scope!("ProcessHandle::write");
        self.write_unprofiled(address, buffer)
    }

    /// [`ProcessHandle::write`] without a profiling scope. `write_code` calls
    /// this while pages are writable, so a profiler callback can never run
    /// (or unwind) between the protection change and its restoration.
    fn write_unprofiled(&self, address: u64, buffer: &[u8]) -> Result<usize, Error> {
        let address = checked_address(address, buffer.len())?;
        let result = backend::write_process_memory(self.handle.as_handle(), address, buffer);
        if result.is_err() {
            // See `read`: a short failed write after process exit reports
            // ERROR_PARTIAL_COPY, which must not be mistaken for an ordinary
            // unmapped range.
            self.ensure_alive()?;
        }
        result
    }

    /// Writes `buffer` at `address`, temporarily making every page covering the
    /// range writable and executable, then restoring each page's original
    /// protection.
    ///
    /// Each page is protected individually with `PAGE_EXECUTE_READWRITE`, and
    /// the exact previous raw protection returned by the selected backend is
    /// retained for that page. This avoids relying on the single first-page value that a
    /// multi-page protection change returns, which would be wrong when pages
    /// have different protections. Restoration is attempted for every page that
    /// was changed, even when one restore fails.
    ///
    /// The write does not call `FlushInstructionCache`. On x86 and x86_64 the
    /// instruction and data caches are coherent; on other architectures,
    /// including ARM64, the target may execute stale instructions. No
    /// cache-flush operation is provided yet.
    ///
    /// # Errors
    ///
    /// Returns [`CodeWriteError::Failed`] when the write or a protection change
    /// fails and every protection that was already changed was restored.
    /// Returns [`CodeWriteError::RestoreFailedAfterWrite`] or
    /// [`CodeWriteError::RestoreFailedAfterFailure`] when at least one page
    /// could not be restored. The whole range is checked for committed memory
    /// before any protection is changed.
    pub fn write_code(&self, address: u64, buffer: &[u8]) -> Result<usize, CodeWriteError> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let len = buffer.len();
        let address_usize = checked_address(address, len).map_err(write_failure)?;
        let end = address_usize
            .checked_add(len)
            .ok_or_else(|| write_failure(invalid_address(address, len)))?;
        self.ensure_range_committed(address_usize, end)?;

        let page_size = system_page_size()?;
        let first_page = address_usize & !(page_size - 1);
        let last_page = (end - 1) & !(page_size - 1);
        let page_count = ((last_page - first_page) / page_size)
            .checked_add(1)
            .ok_or_else(|| {
                protect_failure(
                    first_page as u64,
                    end - address_usize,
                    Error::malformed("page count overflowed"),
                )
            })?;

        let mut changed: Vec<(usize, PAGE_PROTECTION_FLAGS)> = Vec::new();
        changed.try_reserve_exact(page_count).map_err(|_| {
            protect_failure(
                first_page as u64,
                page_count.saturating_mul(page_size),
                Error::new(
                    ErrorKind::Other,
                    None,
                    "could not allocate the page protection table",
                ),
            )
        })?;

        for index in 0..page_count {
            // `page_count` is derived from `first_page..=last_page`, so this
            // cannot leave the checked range; computing it here cannot fail and
            // therefore cannot bypass the restore path.
            let page = first_page + index * page_size;
            let mut previous: PAGE_PROTECTION_FLAGS = 0;
            if let Err(source) = backend::virtual_protect_ex(
                self.handle.as_handle(),
                page,
                page_size,
                PAGE_EXECUTE_READWRITE,
                &mut previous,
            ) {
                let failure = protect_failure_value(page as u64, page_size, source);
                let (restore, additional_restore_failures) =
                    self.restore_pages(&changed, page_size);
                return Err(match restore {
                    Some(restore) => CodeWriteError::RestoreFailedAfterFailure {
                        failure,
                        restore,
                        additional_restore_failures,
                    },
                    None => CodeWriteError::Failed(failure),
                });
            }
            changed.push((page, previous));
        }

        let write_result = self.write_unprofiled(address, buffer);
        let (restore, additional_restore_failures) = self.restore_pages(&changed, page_size);
        match (write_result, restore) {
            (Ok(transferred), None) => Ok(transferred),
            (Ok(transferred), Some(restore)) => Err(CodeWriteError::RestoreFailedAfterWrite {
                transferred,
                restore,
                additional_restore_failures,
            }),
            (Err(source), None) => Err(write_failure(source)),
            (Err(source), Some(restore)) => Err(CodeWriteError::RestoreFailedAfterFailure {
                failure: write_failure_value(source),
                restore,
                additional_restore_failures,
            }),
        }
    }

    /// Restores every page in `pages` in reverse order.
    ///
    /// Returns the first restore failure and the number of additional failures.
    /// Every page is attempted even after a failure so that as little
    /// protection as possible is left modified.
    fn restore_pages(
        &self,
        pages: &[(usize, PAGE_PROTECTION_FLAGS)],
        page_size: usize,
    ) -> (Option<RestoreFailure>, usize) {
        let mut first = None;
        let mut additional = 0;
        for &(page, previous) in pages.iter().rev() {
            let mut ignored: PAGE_PROTECTION_FLAGS = 0;
            if let Err(source) = backend::virtual_protect_ex(
                self.handle.as_handle(),
                page,
                page_size,
                previous,
                &mut ignored,
            ) {
                let failure = RestoreFailure {
                    address: page as u64,
                    len: page_size,
                    source: Box::new(source),
                };
                if first.is_none() {
                    first = Some(failure);
                } else {
                    additional += 1;
                }
            }
        }
        (first, additional)
    }

    /// Verifies that every byte in `address..end` belongs to committed memory
    /// before `write_code` changes any protection.
    fn ensure_range_committed(&self, address: usize, end: usize) -> Result<(), CodeWriteError> {
        let mut current = address;
        while current < end {
            // SAFETY: MEMORY_BASIC_INFORMATION is a plain-old-data Win32
            // struct; all-zero is a valid initial value.
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
            if let Err(source) =
                backend::virtual_query_ex(self.handle.as_handle(), current, &mut info)
            {
                return Err(protect_failure(current as u64, end - current, source));
            }
            if info.State != MEM_COMMIT {
                return Err(protect_failure(
                    current as u64,
                    end - current,
                    Error::new(
                        ErrorKind::InvalidAddress,
                        None,
                        format!("address {current:#x} is not committed memory"),
                    ),
                ));
            }
            let base = info.BaseAddress as usize;
            let region_end = base.checked_add(info.RegionSize).ok_or_else(|| {
                protect_failure(
                    current as u64,
                    end - current,
                    Error::malformed("VirtualQueryEx returned a wrapping region"),
                )
            })?;
            if base > current || region_end <= current {
                return Err(protect_failure(
                    current as u64,
                    end - current,
                    Error::malformed(
                        "VirtualQueryEx returned a region that does not cover the queried address",
                    ),
                ));
            }
            current = region_end.min(end);
        }
        Ok(())
    }

    /// Returns whether the process is still running.
    ///
    /// This waits on the process handle with a zero timeout. A signaled handle
    /// means the process has exited; it does not inspect the exit code.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        backend::wait_for_single_object(self.handle.as_handle(), 0)
            .is_ok_and(|result| result == WAIT_TIMEOUT)
    }

    /// Waits for the process to exit.
    ///
    /// Returns `true` when the process exited and `false` when the timeout
    /// expired first. `None` waits indefinitely. Every finite timeout is capped
    /// at `u32::MAX - 1` milliseconds so it never becomes Win32's `INFINITE`.
    ///
    /// # Errors
    ///
    /// Returns an error when `WaitForSingleObject` fails.
    pub fn wait_for_exit(&self, timeout: Option<Duration>) -> Result<bool, Error> {
        let millis = timeout_millis(timeout);
        match backend::wait_for_single_object(self.handle.as_handle(), millis)? {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(Error::new(
                ErrorKind::Other,
                None,
                "the process wait returned an unexpected status",
            )),
        }
    }

    /// Enumerates the committed memory regions of the process.
    ///
    /// Region paths are populated from the module list when the region belongs
    /// to a loaded module. If the module list cannot be read, regions are still
    /// returned and their paths are `None`; the optional path metadata is best
    /// effort.
    ///
    /// # Errors
    ///
    /// Returns an error when the process is no longer alive, when the query
    /// fails immediately, or when `VirtualQueryEx` fails before the address
    /// space is exhausted.
    pub fn regions(&self) -> Result<Vec<RawRegion>, Error> {
        profile_scope!("ProcessHandle::regions");
        self.regions_with_paths(true)
    }

    /// Enumerates committed regions without resolving module paths.
    ///
    /// Range scans only need protection and range information; skipping the
    /// module list avoids a full module enumeration (and the per-module path
    /// queries) on every scan.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`ProcessHandle::regions`].
    pub fn regions_without_paths(&self) -> Result<Vec<RawRegion>, Error> {
        profile_scope!("ProcessHandle::regions_without_paths");
        self.regions_with_paths(false)
    }

    fn regions_with_paths(&self, fill_paths: bool) -> Result<Vec<RawRegion>, Error> {
        self.ensure_alive()?;
        let modules = if fill_paths {
            match self.modules() {
                Ok(modules) => modules,
                // Region paths are best effort, but a dead target must not be
                // reported as a successful region list.
                Err(error) if error.kind() == ErrorKind::ProcessExited => return Err(error),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let mut regions = Vec::new();
        let mut address = 0usize;

        loop {
            // SAFETY: MEMORY_BASIC_INFORMATION is a plain-old-data Win32 struct;
            // all-zero is a valid initial value.
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
            if let Err(error) =
                backend::virtual_query_ex(self.handle.as_handle(), address, &mut info)
            {
                if error.raw_code() == Some(ERROR_INVALID_PARAMETER as i32) {
                    // At the end of the address space Windows reports
                    // ERROR_INVALID_PARAMETER. An immediate failure is a real
                    // error, not an empty region list.
                    if address == 0 {
                        return Err(error);
                    }
                    break;
                }
                return Err(error);
            }

            let base = info.BaseAddress as usize;
            let size = info.RegionSize;
            if size == 0 {
                return Err(Error::malformed(
                    "VirtualQueryEx returned a zero-sized region".to_owned(),
                ));
            }
            // The direct i686 backend reports the top region from the 64-bit
            // view, so its end can overflow a 32-bit `usize`. Only a range
            // that holds no committed memory may end the walk that way; a
            // wrapping committed region would be silently truncated.
            let next = match base.checked_add(size) {
                Some(next) => next,
                None if info.State != MEM_COMMIT => break,
                None => {
                    return Err(Error::malformed(
                        "VirtualQueryEx returned a wrapping committed region",
                    ));
                }
            };

            if info.State == MEM_COMMIT {
                let base64 = base as u64;
                let protection = page_to_protection(info.Protect);
                let kind = match info.Type {
                    MEM_IMAGE => RegionKind::Image,
                    MEM_MAPPED => RegionKind::Mapped,
                    _ => RegionKind::Private,
                };
                let path = if fill_paths {
                    let index = modules.partition_point(|module| module.base <= base64);
                    index
                        .checked_sub(1)
                        .and_then(|index| modules.get(index))
                        .filter(|module| module_contains(module, base64))
                        .map(|module| module.path.clone())
                } else {
                    None
                };
                regions.push(RawRegion {
                    base: base64,
                    size: size as u64,
                    protection,
                    kind,
                    path,
                });
            }

            if next <= address {
                return Err(Error::malformed(
                    "VirtualQueryEx returned a region without forward progress",
                ));
            }
            address = next;
        }

        self.ensure_alive()?;
        regions.sort_by_key(|region| region.base);
        Ok(regions)
    }

    /// Enumerates the modules loaded by the process.
    ///
    /// The module list is read through the pinned process handle. The standard
    /// backend uses `EnumProcessModulesEx`; the direct backend scans image
    /// regions with `NtQueryVirtualMemory`. PID reuse cannot redirect either
    /// query. A snapshot that changes while it is being copied is retried a
    /// bounded number of times.
    ///
    /// # Errors
    ///
    /// Returns an error when the process is no longer alive or the module list
    /// cannot be read.
    pub fn modules(&self) -> Result<Vec<RawModule>, Error> {
        profile_scope!("ProcessHandle::modules");
        self.ensure_alive()?;
        let mut attempt = 0;
        loop {
            match self.modules_once() {
                Ok(modules) => {
                    self.ensure_alive()?;
                    return Ok(modules);
                }
                Err(error) => {
                    // A retryable per-module error can also mean the process
                    // exited; check the pinned handle before treating it as a
                    // module-unload race. This turns a dead target into
                    // ProcessExited instead of a misleading NotFound/Other.
                    self.ensure_alive()?;
                    if is_retryable_module_error(&error) && attempt + 1 < MAX_MODULE_ATTEMPTS {
                        attempt += 1;
                    } else {
                        return Err(error);
                    }
                }
            }
        }
    }

    /// Reads a mapped module file and returns its bytes.
    ///
    /// The module must still be present in the pinned process's module list at
    /// `base` with the same path. The path must be an absolute local drive path;
    /// UNC/network paths and device-namespace paths are rejected before opening.
    /// The file must be a regular file no larger than
    /// [`MAX_MODULE_FILE_SIZE`](crate::MAX_MODULE_FILE_SIZE); this rejects
    /// devices, FIFOs and enormous files before parsing.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::MalformedData`] when the module is no longer
    /// present, the path is not a local drive path, or the file is not a
    /// bounded regular file, and the underlying operating-system error when the
    /// file cannot be opened or read.
    pub fn read_module_file(&self, base: u64, path: &Path) -> Result<Vec<u8>, Error> {
        profile_scope!("ProcessHandle::read_module_file");
        let modules = self.modules()?;
        let present = modules
            .iter()
            .any(|module| module.base == base && module.path == path);
        if !present {
            return Err(Error::malformed(format!(
                "module mapping for {} is no longer present",
                path.display()
            )));
        }
        validate_module_file_path(path)?;
        let file = File::open(path).map_err(io_error)?;
        crate::read_bounded_file(file, crate::MAX_MODULE_FILE_SIZE, io_error)
    }

    /// Changes the protection of a memory range.
    ///
    /// Returns the previous protection of the **first page** in the range.
    /// Windows reports only one protection value even when the range spans
    /// pages with different protections, so the returned value is not enough to
    /// restore a multi-page range. Use [`ProcessHandle::write_code`] for a
    /// reversible code patch; it records the exact previous protection of every
    /// page separately.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidProtection`] when the requested combination
    /// cannot be represented by Windows: write-only ranges, and executable
    /// ranges that are writable but not readable. Execute-only and guard pages
    /// are representable. Returns [`ErrorKind::Other`] when `VirtualProtectEx`
    /// fails.
    pub fn protect(
        &self,
        address: u64,
        len: usize,
        protection: Protection,
    ) -> Result<Protection, Error> {
        if len == 0 {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                None,
                "cannot change the protection of an empty range".to_owned(),
            ));
        }
        let address = checked_address(address, len)?;
        let Some(new_protection) = protection_to_page(protection) else {
            return Err(Error::new(
                ErrorKind::InvalidProtection,
                None,
                format!("Windows cannot represent the protection {protection}"),
            ));
        };
        let mut old_protection: PAGE_PROTECTION_FLAGS = 0;
        backend::virtual_protect_ex(
            self.handle.as_handle(),
            address,
            len,
            new_protection,
            &mut old_protection,
        )?;
        Ok(page_to_protection(old_protection))
    }

    fn modules_once(&self) -> Result<Vec<RawModule>, Error> {
        backend::modules_once(self.handle.as_handle())
    }

    fn ensure_alive(&self) -> Result<(), Error> {
        if self.is_alive() {
            Ok(())
        } else {
            Err(process_exited(self.pid))
        }
    }
}

/// Enumerates visible processes.
///
/// The list is sorted by PID. Processes that exit or whose image path cannot be
/// queried are still listed when the snapshot provides their name; inaccessible
/// paths are reported as `None`.
///
/// # Errors
///
/// Returns an error when the process snapshot cannot be created or read after a
/// bounded number of retries.
pub fn processes() -> Result<Vec<RawProcessInfo>, Error> {
    profile_scope!("processes");
    ensure_backend_supported()?;
    let mut attempt = 0;
    loop {
        match backend::process_snapshot() {
            Ok(processes) => return Ok(processes),
            Err(error)
                if is_retryable_process_error(&error) && attempt + 1 < MAX_PROCESS_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Metadata queried with a short-lived limited-rights handle during process
/// enumeration. A failed query leaves the field `None`; it does not fail the
/// enumeration.
#[derive(Default)]
struct ProcessMetadata {
    exe_path: Option<PathBuf>,
    start_time: Option<u64>,
}

fn query_image_path(handle: HANDLE) -> Result<Option<PathBuf>, Error> {
    // Start with room for a normal path and grow only when the OS reports the
    // buffer too small; process enumeration already reuses a large buffer.
    let mut capacity = 260usize;
    loop {
        let mut buffer = vec![0u16; capacity];
        match query_image_path_with_buffer(handle, &mut buffer) {
            Ok(path) => return Ok(path),
            Err(error)
                if error.raw_code() == Some(ERROR_INSUFFICIENT_BUFFER as i32)
                    && capacity < 32_768 =>
            {
                capacity = capacity.saturating_mul(2).min(32_768);
            }
            Err(error) => return Err(error),
        }
    }
}

fn query_image_path_with_buffer(
    handle: HANDLE,
    buffer: &mut [u16],
) -> Result<Option<PathBuf>, Error> {
    backend::query_image_path_with_buffer(handle, buffer)
}

/// Enables the current process's `SeDebugPrivilege`.
///
/// This only succeeds when the caller is an administrator and the privilege is
/// available to the token. It does not by itself guarantee access to a
/// protected process. The function changes the current process token and is
/// intentionally opt-in.
///
/// # Errors
///
/// Returns [`ErrorKind::PermissionDenied`] when the privilege is not assigned,
/// and other Win32 errors for token failures.
pub fn enable_debug_privilege() -> Result<(), Error> {
    ensure_backend_supported()?;
    backend::enable_debug_privilege()
}

fn is_retryable_process_error(error: &Error) -> bool {
    error.raw_code() == Some(ERROR_BAD_LENGTH as i32)
}

fn is_retryable_module_error(error: &Error) -> bool {
    matches!(
        error.raw_code(),
        Some(code)
            if code == ERROR_PARTIAL_COPY as i32
                || code == ERROR_INSUFFICIENT_BUFFER as i32
                // A module unloaded between the snapshot and the per-module
                // query; the process handle itself is still valid.
                || code == ERROR_INVALID_HANDLE as i32
    )
}

/// Maps a per-module query failure.
///
/// `ERROR_INVALID_HANDLE` from `GetModuleInformation`/`GetModuleFileNameExW`
/// means the module disappeared, not that the process exited.
#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64")),
    test
))]
fn module_error(code: u32) -> Error {
    if code == ERROR_INVALID_HANDLE {
        win_error_with_kind(code, ErrorKind::NotFound)
    } else {
        win_error(code)
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn module_contains(module: &RawModule, address: u64) -> bool {
    address >= module.base && address - module.base < module.size
}

/// Converts a UTF-16 buffer to an `OsString` without lossy replacement.
///
/// Windows paths can contain unpaired surrogates; keeping them as WTF-16 lets
/// `PathBuf` name the actual file instead of a replacement-character path.
#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64")),
    test
))]
fn wide_end(wide: &[u16]) -> usize {
    wide.iter()
        .position(|unit| *unit == 0)
        .unwrap_or(wide.len())
}

#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64")),
    test
))]
fn wide_to_os_string(wide: &[u16]) -> OsString {
    OsString::from_wide(&wide[..wide_end(wide)])
}

#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64")),
    test
))]
fn wide_to_string(wide: &[u16]) -> String {
    String::from_utf16_lossy(&wide[..wide_end(wide)])
}

#[cfg(all(
    feature = "windows-direct-syscalls",
    any(target_arch = "x86", target_arch = "x86_64")
))]
fn ascii_lowercase(unit: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&unit) {
        unit + 32
    } else {
        unit
    }
}

#[cfg(all(
    feature = "windows-direct-syscalls",
    any(target_arch = "x86", target_arch = "x86_64")
))]
fn nt_path_from_wide(path: &[u16], drives: &[(Vec<u16>, Vec<u16>)]) -> Result<PathBuf, Error> {
    const NT_DOS_PREFIX: [u16; 4] = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
    const VERBATIM_PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    if let Some(path) = path.strip_prefix(&NT_DOS_PREFIX) {
        return Ok(PathBuf::from(OsString::from_wide(path)));
    }
    if let Some(path) = path.strip_prefix(&VERBATIM_PREFIX) {
        return Ok(PathBuf::from(OsString::from_wide(path)));
    }
    if path.len() >= 2
        && ((b'A' as u16..=b'Z' as u16).contains(&path[0])
            || (b'a' as u16..=b'z' as u16).contains(&path[0]))
        && path[1] == b':' as u16
    {
        return Ok(PathBuf::from(OsString::from_wide(path)));
    }
    for (device, drive) in drives {
        // The device name must end at a path separator: `\Device\HarddiskVolume1`
        // is a text prefix of `\Device\HarddiskVolume10` but names another volume.
        if path.len() >= device.len()
            && (path.len() == device.len() || path[device.len()] == b'\\' as u16)
            && path[..device.len()]
                .iter()
                .zip(device)
                .all(|(left, right)| ascii_lowercase(*left) == ascii_lowercase(*right))
        {
            let mut converted = drive.clone();
            converted.extend_from_slice(&path[device.len()..]);
            return Ok(PathBuf::from(OsString::from_wide(&converted)));
        }
    }
    Err(Error::new(
        ErrorKind::Unsupported,
        None,
        format!(
            "module path {} has no local Win32 drive mapping",
            String::from_utf16_lossy(path)
        ),
    ))
}

fn checked_address(address: u64, len: usize) -> Result<usize, Error> {
    let address_usize = usize::try_from(address).map_err(|_| invalid_address(address, len))?;
    address_usize
        .checked_add(len)
        .ok_or_else(|| invalid_address(address, len))?;
    Ok(address_usize)
}

fn invalid_address(address: u64, len: usize) -> Error {
    Error::new(
        ErrorKind::InvalidAddress,
        None,
        format!("address range {address:#x}..+{len} is not representable on this host"),
    )
}

fn system_page_size() -> Result<usize, CodeWriteError> {
    let info = backend::system_info().map_err(|source| {
        CodeWriteError::Failed(CodeWriteFailure::Protect {
            address: 0,
            len: 0,
            source: Box::new(source),
        })
    })?;
    let page_size = info.page_size as usize;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(CodeWriteError::Failed(CodeWriteFailure::Protect {
            address: 0,
            len: 0,
            source: Box::new(Error::malformed(
                "GetSystemInfo returned an invalid page size",
            )),
        }));
    }
    Ok(page_size)
}

/// Maps the machine types reported by `IsWow64Process2` to a pointer width.
///
/// `IsWow64Process` cannot recognize 32-bit ARM processes on ARM64 Windows, so
/// the machine pair is authoritative here. A 64-bit process may report
/// `IMAGE_FILE_MACHINE_UNKNOWN`; its width then follows the native machine.
#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64")),
    test
))]
fn pointer_width_from_machines(process_machine: u16, native_machine: u16) -> PointerWidth {
    match process_machine {
        IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_ARMNT => PointerWidth::Bits32,
        IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64 => PointerWidth::Bits64,
        IMAGE_FILE_MACHINE_UNKNOWN => match native_machine {
            IMAGE_FILE_MACHINE_I386 => PointerWidth::Bits32,
            _ => PointerWidth::Bits64,
        },
        _ => {
            if cfg!(target_pointer_width = "32") {
                PointerWidth::Bits32
            } else {
                PointerWidth::Bits64
            }
        }
    }
}

/// Converts a timeout to the millisecond value expected by
/// `WaitForSingleObject`.
///
/// `None` is `INFINITE`. Every finite timeout is capped at `u32::MAX - 1`; the
/// value `u32::MAX` is `INFINITE`, so it must never be used for a finite wait
/// (a caller asking for exactly 4_294_967_295 ms must still time out).
fn timeout_millis(timeout: Option<Duration>) -> u32 {
    match timeout {
        None => u32::MAX,
        Some(timeout) => {
            let millis = timeout.as_millis().min(u128::from(u32::MAX - 1));
            u32::try_from(millis).unwrap_or(u32::MAX - 1)
        }
    }
}

fn page_to_protection(page: PAGE_PROTECTION_FLAGS) -> Protection {
    const READABLE: PAGE_PROTECTION_FLAGS = PAGE_READONLY
        | PAGE_READWRITE
        | PAGE_WRITECOPY
        | PAGE_EXECUTE_READ
        | PAGE_EXECUTE_READWRITE
        | PAGE_EXECUTE_WRITECOPY;
    const WRITABLE: PAGE_PROTECTION_FLAGS =
        PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    const EXECUTABLE: PAGE_PROTECTION_FLAGS =
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

    let mut protection = Protection::empty();
    if page & READABLE != 0 {
        protection |= Protection::READ;
    }
    if page & WRITABLE != 0 {
        protection |= Protection::WRITE;
    }
    if page & EXECUTABLE != 0 {
        protection |= Protection::EXECUTE;
    }
    if page & PAGE_GUARD != 0 {
        protection |= Protection::GUARD;
    }
    protection
}

fn protection_to_page(protection: Protection) -> Option<PAGE_PROTECTION_FLAGS> {
    if !Protection::all().contains(protection) {
        return None;
    }
    let read = protection.is_readable();
    let write = protection.is_writable();
    let execute = protection.is_executable();

    let mut page = match (read, write, execute) {
        (false, false, false) => PAGE_NOACCESS,
        (true, false, false) => PAGE_READONLY,
        (true, true, false) => PAGE_READWRITE,
        (false, false, true) => PAGE_EXECUTE,
        (true, false, true) => PAGE_EXECUTE_READ,
        (true, true, true) => PAGE_EXECUTE_READWRITE,
        (false, true, false) | (false, true, true) => return None,
    };
    if protection.is_guarded() {
        // Windows rejects PAGE_NOACCESS | PAGE_GUARD; a guard page needs an
        // access right to guard.
        if page == PAGE_NOACCESS {
            return None;
        }
        page |= PAGE_GUARD;
    }
    Some(page)
}

impl ProcessHandle {
    /// Allocates memory in the target process, optionally at one exact hinted
    /// address.
    ///
    /// With `hint` the allocation is placed at the hinted
    /// allocation-granularity-aligned address or not at all: a range that is
    /// already taken returns `Ok(None)` instead of silently moving the
    /// allocation. Without a hint the kernel picks an address.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidProtection`] when the protection cannot be
    /// expressed and the classified operating-system error otherwise.
    pub fn allocate(
        &self,
        hint: Option<u64>,
        size: usize,
        protection: Protection,
    ) -> Result<Option<u64>, Error> {
        let page = protection_to_page(protection).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidProtection,
                None,
                "the protection cannot be applied to an allocation",
            )
        })?;
        let address = local_hint_pointer(hint)?;
        let base = match backend::virtual_alloc_ex(
            self.handle.as_handle(),
            address,
            size,
            MEM_COMMIT | MEM_RESERVE,
            page,
        ) {
            Ok(base) => base,
            Err(error) => {
                if hint.is_some() && error.raw_code() == Some(ERROR_INVALID_ADDRESS as i32) {
                    return Ok(None);
                }
                return Err(error);
            }
        };
        let base = base as usize as u64;
        if let Some(hint) = hint
            && base != hint
        {
            // `VirtualAllocEx` rounds unaligned hints down to the
            // allocation granularity; that is not the exact claim the
            // caller asked for. Release it and report the hint as
            // unavailable.
            let _ = backend::virtual_free_ex(
                self.handle.as_handle(),
                base as *mut c_void,
                0,
                MEM_RELEASE,
            );
            return Ok(None);
        }
        Ok(Some(base))
    }

    /// Releases an allocation made by [`ProcessHandle::allocate`].
    ///
    /// `size` is the allocation size; `MEM_RELEASE` releases the whole
    /// reservation regardless, and the parameter keeps the signature uniform
    /// with Linux.
    ///
    /// # Errors
    ///
    /// Returns the classified operating-system error when the allocation
    /// cannot be released.
    pub fn free(&self, base: u64, _size: usize) -> Result<(), Error> {
        let address = usize::try_from(base).map_err(|_| {
            Error::new(
                ErrorKind::InvalidAddress,
                None,
                "the allocation address does not fit this process",
            )
        })? as *mut c_void;
        backend::virtual_free_ex(self.handle.as_handle(), address, 0, MEM_RELEASE)?;
        Ok(())
    }
}

/// Converts an allocation hint to the pointer form the Win32 calls take.
fn local_hint_pointer(hint: Option<u64>) -> Result<*const c_void, Error> {
    match hint {
        Some(hint) => Ok(usize::try_from(hint).map_err(|_| {
            Error::new(
                ErrorKind::InvalidAddress,
                None,
                "the hinted address does not fit this process",
            )
        })? as *const c_void),
        None => Ok(std::ptr::null()),
    }
}

/// The size of one memory page in bytes.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] when the selected direct backend cannot
/// initialize, or the operating-system query error.
pub fn page_size() -> Result<u64, Error> {
    ensure_backend_supported()?;
    Ok(u64::from(backend::system_info()?.page_size.max(0x1000)))
}

/// The granularity that allocation hints are aligned to.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] when the selected direct backend cannot
/// initialize, or the operating-system query error.
pub fn allocation_granularity() -> Result<u64, Error> {
    ensure_backend_supported()?;
    Ok(u64::from(
        backend::system_info()?.allocation_granularity.max(0x1000),
    ))
}

/// The lowest and first-invalid user-space addresses of this process.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] when the selected direct backend cannot
/// initialize, or the operating-system query error.
pub fn application_range() -> Result<(u64, u64), Error> {
    ensure_backend_supported()?;
    let info = backend::system_info()?;
    Ok((info.minimum_address, info.maximum_address))
}

/// Allocates memory in the current process, optionally at one exact hinted
/// address. A range that is already taken returns `Ok(None)`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidProtection`] when the protection cannot be
/// expressed and the classified operating-system error otherwise.
pub fn allocate_local_at(
    hint: Option<u64>,
    size: usize,
    protection: Protection,
) -> Result<Option<u64>, Error> {
    ensure_backend_supported()?;
    let page = protection_to_page(protection).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidProtection,
            None,
            "the protection cannot be applied to an allocation",
        )
    })?;
    let address = local_hint_pointer(hint)?;
    let base = match backend::virtual_alloc(address, size, MEM_COMMIT | MEM_RESERVE, page) {
        Ok(base) => base,
        Err(error) => {
            if hint.is_some() && error.raw_code() == Some(ERROR_INVALID_ADDRESS as i32) {
                return Ok(None);
            }
            return Err(error);
        }
    };
    let base = base as usize as u64;
    if let Some(hint) = hint
        && base != hint
    {
        // `VirtualAlloc` rounds unaligned hints down to the allocation
        // granularity; that is not the exact claim the caller asked for.
        // Release it and report the hint as unavailable.
        let _ = backend::virtual_free(base as *mut c_void, 0, MEM_RELEASE);
        return Ok(None);
    }
    Ok(Some(base))
}

/// Releases memory allocated by [`allocate_local_at`].
///
/// Only release a range that came from [`allocate_local_at`]: releasing any
/// other range unmaps memory the process is still using.
///
/// # Errors
///
/// Returns the classified operating-system error when the range cannot be
/// released.
pub fn free_local(base: u64, _size: usize) -> Result<(), Error> {
    ensure_backend_supported()?;
    let address = usize::try_from(base).map_err(|_| {
        Error::new(
            ErrorKind::InvalidAddress,
            None,
            "the allocation address does not fit this process",
        )
    })? as *mut c_void;
    backend::virtual_free(address, 0, MEM_RELEASE)?;
    Ok(())
}

/// Changes the protection of a range in the current process and returns the
/// previous protection of its first page.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidProtection`] when the protection cannot be
/// expressed and the classified operating-system error otherwise.
pub fn protect_local(base: u64, size: usize, protection: Protection) -> Result<Protection, Error> {
    let page = protection_to_page(protection).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidProtection,
            None,
            "the protection cannot be applied",
        )
    })?;
    protect_local_raw(base, size, page).map(page_to_protection)
}

/// Changes local protection to raw Windows flags and returns the exact previous
/// raw flags for the first page.
///
/// This is the scoped-write mechanism used by `memdiver-local`; most callers
/// should use [`protect_local`] instead. The caller must supply a valid raw
/// Windows protection value.
pub fn protect_local_raw(
    base: u64,
    size: usize,
    protection: PAGE_PROTECTION_FLAGS,
) -> Result<PAGE_PROTECTION_FLAGS, Error> {
    ensure_backend_supported()?;
    let address = usize::try_from(base).map_err(|_| {
        Error::new(
            ErrorKind::InvalidAddress,
            None,
            "the address does not fit this process",
        )
    })?;
    let mut previous = 0;
    backend::virtual_protect(address, size, protection, &mut previous)?;
    Ok(previous)
}

/// Reads bytes from the current process through the selected backend.
pub fn read_local(address: u64, buffer: &mut [u8]) -> Result<usize, Error> {
    if buffer.is_empty() {
        return Ok(0);
    }
    ensure_backend_supported()?;
    let address = checked_address(address, buffer.len())?;
    read_memory(backend::current_process(), address, buffer)
}

/// Writes bytes to the current process through the selected backend.
pub fn write_local(address: u64, buffer: &[u8]) -> Result<usize, Error> {
    if buffer.is_empty() {
        return Ok(0);
    }
    ensure_backend_supported()?;
    let address = checked_address(address, buffer.len())?;
    backend::write_process_memory(backend::current_process(), address, buffer)
}

fn read_memory(handle: HANDLE, address: usize, buffer: &mut [u8]) -> Result<usize, Error> {
    match backend::read_process_memory(handle, address, buffer) {
        Ok(transferred) => Ok(transferred),
        Err(error) => {
            let transferred = error.transferred().unwrap_or(0);
            // Wine can report ERROR_PARTIAL_COPY without setting the byte
            // count. A region query can still prove the readable prefix when
            // the request crosses the end of that region.
            if error.raw_code() == Some(ERROR_PARTIAL_COPY as i32)
                && transferred == 0
                && let Some(prefix) = readable_region_prefix(handle, address, buffer.len())
                && prefix > 0
                && let Ok(recovered) =
                    backend::read_process_memory(handle, address, &mut buffer[..prefix])
                && recovered == prefix
            {
                return Err(partial_transfer_error(
                    ERROR_PARTIAL_COPY,
                    recovered,
                    buffer.len(),
                ));
            }
            Err(error)
        }
    }
}

fn readable_region_prefix(handle: HANDLE, address: usize, requested: usize) -> Option<usize> {
    // SAFETY: all-zero is a valid initial MEMORY_BASIC_INFORMATION value.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    backend::virtual_query_ex(handle, address, &mut info).ok()?;
    if info.State != MEM_COMMIT {
        return None;
    }
    let base = info.BaseAddress as usize;
    let offset = address.checked_sub(base)?;
    let available = info.RegionSize.checked_sub(offset)?;
    if available < requested && page_to_protection(info.Protect).is_readable() {
        Some(available)
    } else {
        None
    }
}

/// Returns the committed current-process region containing `address`.
pub fn local_region(address: u64) -> Result<Option<RawRegion>, Error> {
    Ok(local_query(address)?.as_ref().map(raw_region))
}

/// Returns the exact raw Windows protection of the committed current-process
/// region containing `address`.
///
/// `memdiver-local`'s guarded copy needs the raw flags, which the semantic
/// [`Protection`] type cannot round-trip. The result is `None` when `address`
/// is not in committed memory or does not fit this process.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] when the direct backend cannot
/// initialize, and the classified operating-system error when the query fails.
pub fn local_raw_protection(address: u64) -> Result<Option<PAGE_PROTECTION_FLAGS>, Error> {
    Ok(local_query(address)?.map(|info| info.Protect))
}

fn local_query(address: u64) -> Result<Option<MEMORY_BASIC_INFORMATION>, Error> {
    ensure_backend_supported()?;
    let Ok(address) = usize::try_from(address) else {
        return Ok(None);
    };
    // SAFETY: an all-zero MEMORY_BASIC_INFORMATION is a valid out parameter.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    match backend::virtual_query(address, &mut info) {
        Ok(()) => {}
        Err(error) if error.raw_code() == Some(ERROR_INVALID_PARAMETER as i32) => return Ok(None),
        Err(error) => return Err(error),
    }
    Ok((info.State == MEM_COMMIT).then_some(info))
}

fn raw_region(info: &MEMORY_BASIC_INFORMATION) -> RawRegion {
    RawRegion {
        base: info.BaseAddress as usize as u64,
        size: info.RegionSize as u64,
        protection: page_to_protection(info.Protect),
        kind: match info.Type {
            MEM_IMAGE => RegionKind::Image,
            MEM_MAPPED => RegionKind::Mapped,
            _ => RegionKind::Private,
        },
        path: None,
    }
}

/// The committed regions of the current process.
///
/// # Errors
///
/// Returns the classified operating-system error when the address space
/// cannot be walked.
pub fn local_regions() -> Result<Vec<RawRegion>, Error> {
    ensure_backend_supported()?;
    profile_scope!("local_regions");
    let mut regions = Vec::new();
    let mut cursor = 0usize;
    loop {
        // SAFETY: an all-zero `MEMORY_BASIC_INFORMATION` is a valid out
        // parameter for the query below.
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        match backend::virtual_query(cursor, &mut info) {
            Ok(()) => {}
            Err(error)
                if error.raw_code() == Some(ERROR_INVALID_PARAMETER as i32) && cursor != 0 =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
        let base = info.BaseAddress as usize;
        let size = info.RegionSize;
        if size == 0 {
            return Err(Error::malformed(
                "VirtualQuery returned a zero-sized region",
            ));
        }
        if info.State == MEM_COMMIT {
            regions.push(raw_region(&info));
        }
        let next = match base.checked_add(size) {
            Some(next) if next > cursor => next,
            None => break,
            _ => {
                return Err(Error::malformed(format!(
                    "VirtualQuery made no forward progress at cursor {cursor:#x}: base {base:#x}, size {size:#x}"
                )));
            }
        };
        cursor = next;
    }
    Ok(regions)
}

#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64"))
))]
fn last_error_code() -> u32 {
    // SAFETY: GetLastError has no preconditions and reads thread-local state.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// Rejects module paths that would leave the local filesystem.
///
/// A target controls the path reported for its modules. Opening a UNC path
/// makes the inspecting process contact a remote SMB server (and may send NTLM
/// authentication); a device-namespace path opens a device before the
/// regular-file check can reject it. Only absolute local drive paths are opened.
fn validate_module_file_path(path: &Path) -> Result<(), Error> {
    if !path.is_absolute() {
        return Err(Error::malformed(format!(
            "module path {} is not an absolute local path",
            path.display()
        )));
    }
    let prefix = match path.components().next() {
        Some(Component::Prefix(prefix)) => prefix.kind(),
        _ => {
            return Err(Error::malformed(format!(
                "module path {} is not an absolute local path",
                path.display()
            )));
        }
    };
    match prefix {
        Prefix::Disk(_) | Prefix::VerbatimDisk(_) => Ok(()),
        _ => Err(Error::malformed(format!(
            "module path {} is not a local drive path; network and device paths are not opened",
            path.display()
        ))),
    }
}

fn process_exited(pid: u32) -> Error {
    Error::new(
        ErrorKind::ProcessExited,
        None,
        format!("process {pid} has exited"),
    )
}

#[cfg(any(
    not(feature = "windows-direct-syscalls"),
    not(any(target_arch = "x86", target_arch = "x86_64"))
))]
fn last_error() -> Error {
    win_error(last_error_code())
}

/// Builds a failed-transfer error and records any prefix the OS copied.
///
/// The failure remains an error; the count only lets the safe layer report
/// `PartialRead`/`PartialWrite` with both counts.
fn partial_transfer_error(code: u32, transferred: usize, requested: usize) -> Error {
    let error = win_error(code);
    if transferred > 0 && transferred < requested {
        error.with_transferred(transferred)
    } else {
        error
    }
}

fn write_failure_value(source: Error) -> CodeWriteFailure {
    CodeWriteFailure::Write(Box::new(source))
}

fn write_failure(source: Error) -> CodeWriteError {
    CodeWriteError::Failed(write_failure_value(source))
}

fn protect_failure_value(address: u64, len: usize, source: Error) -> CodeWriteFailure {
    CodeWriteFailure::Protect {
        address,
        len,
        source: Box::new(source),
    }
}

fn protect_failure(address: u64, len: usize, source: Error) -> CodeWriteError {
    CodeWriteError::Failed(protect_failure_value(address, len, source))
}

fn io_error(error: std::io::Error) -> Error {
    match error.raw_os_error() {
        Some(code) => win_error(code as u32),
        None => Error::new(ErrorKind::Other, None, error.to_string()),
    }
}

pub(crate) fn classify_io_error(error: std::io::Error) -> Error {
    io_error(error)
}

fn win_error(code: u32) -> Error {
    let kind = match code {
        ERROR_ACCESS_DENIED => ErrorKind::PermissionDenied,
        ERROR_INVALID_HANDLE => ErrorKind::ProcessExited,
        ERROR_INVALID_ADDRESS | ERROR_NOACCESS | ERROR_PARTIAL_COPY => ErrorKind::InvalidAddress,
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => ErrorKind::NotFound,
        _ => ErrorKind::Other,
    };
    win_error_with_kind(code, kind)
}

fn win_error_with_kind(code: u32, kind: ErrorKind) -> Error {
    Error::new(kind, Some(code as i32), io_message(code as i32))
}

struct OwnedHandle(usize);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Self {
        Self(handle as usize)
    }

    fn as_handle(&self) -> HANDLE {
        self.0 as HANDLE
    }
}

impl fmt::Debug for OwnedHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedHandle").field(&self.0).finish()
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        backend::close_handle(self.as_handle());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(
        feature = "windows-direct-syscalls",
        not(any(target_arch = "x86", target_arch = "x86_64"))
    ))]
    #[test]
    fn direct_syscalls_fail_closed_on_unsupported_architectures() {
        let error = initialize().expect_err("this architecture has no direct backend");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        let error = ProcessHandle::open(std::process::id())
            .expect_err("process opening must not fall back to Win32");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        let error = page_size().expect_err("system queries must not fall back to Win32");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn preserves_unpaired_surrogates_in_paths() {
        use std::os::windows::ffi::OsStrExt;

        let os = wide_to_os_string(&[0xD800, 0]);
        assert_eq!(os.encode_wide().collect::<Vec<_>>(), vec![0xD800]);
    }

    #[test]
    fn converts_wide_strings() {
        assert_eq!(
            wide_to_string(&[b'a' as u16, b'b' as u16, 0, b'x' as u16]),
            "ab"
        );
        assert_eq!(wide_to_string(&[]), "");
        assert_eq!(wide_to_string(&[b'a' as u16, b'b' as u16]), "ab");

        let emoji = "🦀";
        let mut utf16: Vec<u16> = emoji.encode_utf16().collect();
        utf16.push(0);
        assert_eq!(wide_to_string(&utf16), emoji);
    }

    #[test]
    fn finite_timeouts_never_become_infinite() {
        assert_eq!(timeout_millis(None), u32::MAX);
        assert_eq!(timeout_millis(Some(Duration::ZERO)), 0);
        assert_eq!(timeout_millis(Some(Duration::from_millis(1))), 1);
        assert_eq!(
            timeout_millis(Some(Duration::from_millis(u64::from(u32::MAX - 1)))),
            u32::MAX - 1
        );
        assert_eq!(
            timeout_millis(Some(Duration::from_millis(u64::from(u32::MAX)))),
            u32::MAX - 1
        );
        assert_eq!(timeout_millis(Some(Duration::MAX)), u32::MAX - 1);
    }

    #[test]
    fn classifies_missing_files_as_not_found() {
        for code in [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND] {
            assert_eq!(win_error(code).kind(), ErrorKind::NotFound);
            assert_eq!(win_error(code).raw_code(), Some(code as i32));
        }
    }

    #[test]
    fn classifies_partial_copy_as_invalid_address() {
        let error = win_error(ERROR_PARTIAL_COPY);
        assert_eq!(error.kind(), ErrorKind::InvalidAddress);
        assert_eq!(error.raw_code(), Some(ERROR_PARTIAL_COPY as i32));
    }

    #[test]
    fn classifies_no_access_as_invalid_address() {
        let error = win_error(ERROR_NOACCESS);
        assert_eq!(error.kind(), ErrorKind::InvalidAddress);
        assert_eq!(error.raw_code(), Some(ERROR_NOACCESS as i32));
        assert_eq!(
            Error::from(std::io::Error::from_raw_os_error(ERROR_NOACCESS as i32)).kind(),
            ErrorKind::InvalidAddress
        );
    }

    #[test]
    fn a_second_hinted_local_claim_is_refused_not_moved() {
        const RW: Protection = Protection::READ.union(Protection::WRITE);
        // Another thread of this process (the harness runs tests in parallel
        // threads) can take a just-freed range at any moment, so only the
        // checks that do not depend on a range staying free are strict.
        let base = allocate_local_at(None, 0x1000, RW)
            .expect("first allocation")
            .expect("an address");
        // The same hinted address is now taken: the claim must fail softly.
        assert!(matches!(
            allocate_local_at(Some(base), 0x1000, RW),
            Ok(None)
        ));
        // An unaligned hint over the taken range is refused too.
        assert!(matches!(
            allocate_local_at(Some(base + 1), 0x1000, RW),
            Ok(None)
        ));
        free_local(base, 0x1000).expect("free");

        // A free range: an unaligned hint rounds down and would allocate at
        // the range's base; that is not the exact claim asked for, so the
        // mapping must be released again and the hint refused. Another
        // thread (a new test thread's stack, the heap) can take the range
        // between the free and the re-claim, so a failed exact re-claim is
        // only a failure when the mapping left at `base` is the one the
        // refused hint made: a committed read/write region of one or two
        // pages starting there (the unaligned range `base + 1 .. base + 0x1001`
        // covers two pages). Anything else, such as a new test thread's
        // 2 MiB stack, belongs to someone else and the step retries with a
        // fresh range. A leak keeps that mapping in place, so it is caught
        // on the attempt that leaked it, not masked by a later attempt.
        let mut reclaimed = false;
        for _ in 0..64 {
            let base = allocate_local_at(None, 0x1000, RW)
                .expect("allocation")
                .expect("an address");
            free_local(base, 0x1000).expect("free");
            assert!(matches!(
                allocate_local_at(Some(base + 1), 0x1000, RW),
                Ok(None)
            ));
            // Nothing is left behind: the exact claim succeeds again.
            if let Some(again) = allocate_local_at(Some(base), 0x1000, RW).expect("re-claim") {
                assert_eq!(again, base);
                free_local(again, 0x1000).expect("free");
                reclaimed = true;
                break;
            }
            let left_behind = local_regions().expect("regions").into_iter().any(|region| {
                region.base == base && region.size <= 0x2000 && region.protection == RW
            });
            assert!(
                !left_behind,
                "the refused unaligned hint left its mapping at {base:#x} behind"
            );
        }
        assert!(
            reclaimed,
            "no range could be re-claimed after an unaligned hint was refused"
        );
    }

    #[test]
    fn module_unload_is_retryable_and_not_process_exit() {
        let error = module_error(ERROR_INVALID_HANDLE);
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert_eq!(error.raw_code(), Some(ERROR_INVALID_HANDLE as i32));
        assert!(is_retryable_module_error(&error));
        assert!(!is_retryable_process_error(&error));
    }

    #[test]
    fn maps_machine_types_to_pointer_width() {
        assert_eq!(
            pointer_width_from_machines(IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_AMD64),
            PointerWidth::Bits32
        );
        assert_eq!(
            pointer_width_from_machines(IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_ARM64),
            PointerWidth::Bits32
        );
        assert_eq!(
            pointer_width_from_machines(IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_AMD64),
            PointerWidth::Bits64
        );
        assert_eq!(
            pointer_width_from_machines(IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARM64),
            PointerWidth::Bits64
        );
        assert_eq!(
            pointer_width_from_machines(IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_ARM64),
            PointerWidth::Bits64
        );
        assert_eq!(
            pointer_width_from_machines(IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_I386),
            PointerWidth::Bits32
        );
    }

    #[test]
    fn maps_page_protections() {
        assert_eq!(page_to_protection(PAGE_NOACCESS), Protection::empty());
        assert_eq!(page_to_protection(PAGE_READONLY), Protection::READ);
        assert_eq!(
            page_to_protection(PAGE_READWRITE),
            Protection::READ | Protection::WRITE
        );
        assert_eq!(page_to_protection(PAGE_EXECUTE), Protection::EXECUTE);
        assert_eq!(
            page_to_protection(PAGE_EXECUTE_READ),
            Protection::READ | Protection::EXECUTE
        );
        assert_eq!(
            page_to_protection(PAGE_EXECUTE_READWRITE),
            Protection::READ | Protection::WRITE | Protection::EXECUTE
        );
        assert_eq!(
            page_to_protection(PAGE_READONLY | PAGE_GUARD),
            Protection::READ | Protection::GUARD
        );
        assert_eq!(
            page_to_protection(PAGE_EXECUTE_WRITECOPY),
            Protection::READ | Protection::WRITE | Protection::EXECUTE
        );
        assert_eq!(
            page_to_protection(PAGE_WRITECOPY),
            Protection::READ | Protection::WRITE
        );
        assert_eq!(
            page_to_protection(PAGE_NOACCESS | PAGE_GUARD),
            Protection::GUARD
        );
        assert_eq!(
            page_to_protection(PAGE_WRITECOPY | PAGE_GUARD),
            Protection::READ | Protection::WRITE | Protection::GUARD
        );
    }

    #[test]
    fn rejects_unrepresentable_protections() {
        assert_eq!(protection_to_page(Protection::empty()), Some(PAGE_NOACCESS));
        assert_eq!(
            protection_to_page(Protection::READ | Protection::WRITE),
            Some(PAGE_READWRITE)
        );
        assert_eq!(
            protection_to_page(Protection::READ | Protection::EXECUTE | Protection::GUARD),
            Some(PAGE_EXECUTE_READ | PAGE_GUARD)
        );
        assert_eq!(protection_to_page(Protection::EXECUTE), Some(PAGE_EXECUTE));
        assert_eq!(
            protection_to_page(Protection::EXECUTE | Protection::GUARD),
            Some(PAGE_EXECUTE | PAGE_GUARD)
        );
        assert_eq!(protection_to_page(Protection::WRITE), None);
        assert_eq!(
            protection_to_page(Protection::WRITE | Protection::EXECUTE),
            None
        );
        assert_eq!(protection_to_page(Protection::GUARD), None);
        assert_eq!(
            protection_to_page(Protection::GUARD | Protection::READ),
            Some(PAGE_READONLY | PAGE_GUARD)
        );
        assert_eq!(protection_to_page(Protection::from_bits_retain(0x80)), None);
    }

    #[test]
    fn rejects_network_and_device_module_paths() {
        for path in [
            Path::new(r"C:\Windows\System32\ntdll.dll"),
            Path::new(r"\\?\C:\very\long\module.dll"),
        ] {
            assert!(
                validate_module_file_path(path).is_ok(),
                "local drive path {path:?} must be accepted"
            );
        }
        for path in [
            Path::new(r"\\server\share\module.dll"),
            Path::new(r"\\.\PhysicalDrive0"),
            Path::new(r"relative\module.dll"),
            Path::new(r"C:relative\module.dll"),
        ] {
            assert!(
                validate_module_file_path(path).is_err(),
                "non-local path {path:?} must be rejected"
            );
        }
    }

    #[test]
    fn checks_module_containment() {
        let module = RawModule {
            name: "example.dll".to_owned(),
            path: PathBuf::from("C:\\example.dll"),
            base: 0x1000,
            size: 0x2000,
            mappings: vec![(0x1000, 0x3000)],
        };
        assert!(module_contains(&module, 0x1000));
        assert!(module_contains(&module, 0x2fff));
        assert!(!module_contains(&module, 0x2fff + 1));
        assert!(!module_contains(&module, 0x0fff));
    }

    #[test]
    fn checks_address_bounds() {
        assert!(checked_address(0x10, 0x10).is_ok());
        assert_eq!(
            checked_address(u64::MAX, 2).expect_err("must fail").kind(),
            ErrorKind::InvalidAddress
        );
    }
}
