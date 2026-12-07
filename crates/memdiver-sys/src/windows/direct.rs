//! x86_64 and i686-Wine Windows system-call backend.
//!
//! Service numbers are read from validated ntdll stubs once, then every process
//! and memory operation enters the kernel through a static x64 assembly stub.
//! i686 Wine transitions into the x64 ABI and returns through segment 0x23.
//! No runtime-generated executable memory is used.

use std::collections::BTreeMap;
use std::ffi::{OsString, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_ADDRESS, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NOT_ALL_ASSIGNED,
    ERROR_NOT_FOUND, ERROR_PARTIAL_COPY, ERROR_PATH_NOT_FOUND, HANDLE, HMODULE, LUID,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_RELEASE, MEMORY_BASIC_INFORMATION, PAGE_PROTECTION_FLAGS,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_ACCESS_RIGHTS, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::{Error, ErrorKind, PointerWidth, RawModule, RawProcessInfo};

use super::{
    OwnedHandle, ProcessMetadata, SystemInfo, file_name, nt_path_from_wide, win_error,
    win_error_with_kind,
};

const STATUS_SUCCESS: i32 = 0;
const STATUS_TIMEOUT: i32 = 0x0000_0102;
const STATUS_NOT_ALL_ASSIGNED: i32 = 0x0000_0106;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
const STATUS_INVALID_CID: i32 = 0xC000_000Bu32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const STATUS_PARTIAL_COPY: i32 = 0x8000_000Du32 as i32;
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
const STATUS_PROCESS_IS_TERMINATING: i32 = 0xC000_010Au32 as i32;

const PROCESS_TIMES: u32 = 4;
const PROCESS_WOW64_INFORMATION: u32 = 26;
const PROCESS_IMAGE_FILE_NAME_WIN32: u32 = 43;
const SYSTEM_BASIC_INFORMATION: u32 = 0;
const SYSTEM_PROCESS_INFORMATION: u32 = 5;
const MEMORY_BASIC_INFORMATION_CLASS: u32 = 0;
const MEMORY_MAPPED_FILENAME_INFORMATION: u32 = 2;
const SYMBOLIC_LINK_QUERY: u32 = 1;
const MAX_QUERY_BUFFER: usize = 64 * 1024 * 1024;

#[cfg(target_arch = "x86")]
mod x86;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86")]
use x86 as raw;
#[cfg(target_arch = "x86_64")]
use x86_64 as raw;

use raw::{invoke, time_canary};

#[derive(Debug)]
struct Ssns {
    close: u32,
    open_process: u32,
    read_virtual_memory: u32,
    write_virtual_memory: u32,
    query_virtual_memory: u32,
    protect_virtual_memory: u32,
    allocate_virtual_memory: u32,
    free_virtual_memory: u32,
    wait_for_single_object: u32,
    query_information_process: u32,
    query_system_information: u32,
    open_process_token: u32,
    adjust_privileges_token: u32,
    open_symbolic_link_object: u32,
    query_symbolic_link_object: u32,
}

static SSNS: OnceLock<Result<Ssns, String>> = OnceLock::new();
static DRIVE_MAP: OnceLock<Vec<(Vec<u16>, Vec<u16>)>> = OnceLock::new();

pub(crate) fn ensure_supported() -> Result<(), Error> {
    ssns().map(|_| ())
}

fn ssns() -> Result<&'static Ssns, Error> {
    SSNS.get_or_init(|| resolve_ssns().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|reason| Error::new(ErrorKind::Unsupported, None, reason.clone()))
}

fn resolve_ssns() -> Result<Ssns, Error> {
    let module = ntdll()?;
    let (query_system_time, query_system_time_address) =
        resolve_export(module, b"NtQuerySystemTime\0")?;
    let table = Ssns {
        close: resolve_ssn(module, b"NtClose\0")?,
        open_process: resolve_ssn(module, b"NtOpenProcess\0")?,
        read_virtual_memory: resolve_ssn(module, b"NtReadVirtualMemory\0")?,
        write_virtual_memory: resolve_ssn(module, b"NtWriteVirtualMemory\0")?,
        query_virtual_memory: resolve_ssn(module, b"NtQueryVirtualMemory\0")?,
        protect_virtual_memory: resolve_ssn(module, b"NtProtectVirtualMemory\0")?,
        allocate_virtual_memory: resolve_ssn(module, b"NtAllocateVirtualMemory\0")?,
        free_virtual_memory: resolve_ssn(module, b"NtFreeVirtualMemory\0")?,
        wait_for_single_object: resolve_ssn(module, b"NtWaitForSingleObject\0")?,
        query_information_process: resolve_ssn(module, b"NtQueryInformationProcess\0")?,
        query_system_information: resolve_ssn(module, b"NtQuerySystemInformation\0")?,
        open_process_token: resolve_ssn(module, b"NtOpenProcessToken\0")?,
        adjust_privileges_token: resolve_ssn(module, b"NtAdjustPrivilegesToken\0")?,
        open_symbolic_link_object: resolve_ssn(module, b"NtOpenSymbolicLinkObject\0")?,
        query_symbolic_link_object: resolve_ssn(module, b"NtQuerySymbolicLinkObject\0")?,
    };
    run_canary(module, query_system_time, query_system_time_address)?;
    Ok(table)
}

fn ntdll() -> Result<HMODULE, Error> {
    let name: Vec<u16> = "ntdll.dll".encode_utf16().chain(Some(0)).collect();
    // SAFETY: `name` is a terminated UTF-16 string. The borrowed module handle
    // remains valid because ntdll is loaded for the process lifetime.
    let module = unsafe { GetModuleHandleW(name.as_ptr()) };
    if module.is_null() {
        Err(Error::new(
            ErrorKind::Unsupported,
            None,
            "direct syscalls are unavailable: ntdll is not loaded",
        ))
    } else {
        Ok(module)
    }
}

fn resolve_export(module: HMODULE, name: &'static [u8]) -> Result<(u32, *const u8), Error> {
    debug_assert_eq!(name.last(), Some(&0));
    // SAFETY: `module` is the borrowed ntdll handle and `name` is a static,
    // NUL-terminated ASCII export name.
    let function = unsafe { GetProcAddress(module, name.as_ptr()) }.ok_or_else(|| {
        Error::new(
            ErrorKind::Unsupported,
            None,
            format!(
                "direct syscalls are unavailable: ntdll export {} is missing",
                String::from_utf8_lossy(&name[..name.len() - 1])
            ),
        )
    })?;
    let address = function as *const () as *const u8;
    // SAFETY: an ntdll `Nt*` export addresses readable stub code. Reading the
    // fixed instruction prefix cannot cross a Rust object boundary; a hooked
    // or malformed shape is rejected by the parser.
    let stub = unsafe { std::slice::from_raw_parts(address, 11) };
    #[cfg(target_arch = "x86_64")]
    let parsed = crate::syscall::parse_x64_ssn(stub);
    #[cfg(target_arch = "x86")]
    let parsed = crate::syscall::parse_x86_ssn(stub);
    let ssn = parsed.ok_or_else(|| {
        Error::new(
            ErrorKind::Unsupported,
            None,
            format!(
                "direct syscalls are unavailable: ntdll export {} has a hooked or unknown stub",
                String::from_utf8_lossy(&name[..name.len() - 1])
            ),
        )
    })?;
    Ok((ssn, address))
}

fn resolve_ssn(module: HMODULE, name: &'static [u8]) -> Result<u32, Error> {
    resolve_export(module, name).map(|(ssn, _)| ssn)
}

fn run_canary(module: HMODULE, ssn: u32, address: *const u8) -> Result<(), Error> {
    // SAFETY: the module handle and export name are valid. This only detects
    // Wine; it does not assume that a Wine version proves SUD is active.
    let wine = unsafe { GetProcAddress(module, c"wine_get_version".as_ptr().cast()) }.is_some();
    #[cfg(target_arch = "x86")]
    if !wine {
        return Err(Error::new(
            ErrorKind::Unsupported,
            None,
            "the i686 direct-syscall backend requires Wine with working Syscall User Dispatch",
        ));
    }
    if wine && ssn != 0x5a {
        return Err(Error::new(
            ErrorKind::Unsupported,
            None,
            "refusing the Wine syscall canary: NtQuerySystemTime does not have the safe, known SSN 0x5a",
        ));
    }

    type QuerySystemTime = unsafe extern "system" fn(*mut i64) -> i32;
    // SAFETY: `address` was returned for NtQuerySystemTime, whose signature
    // matches this function pointer type.
    let normal: QuerySystemTime = unsafe { std::mem::transmute(address) };
    let mut before = 0i64;
    let mut raw = 0i64;
    let mut after = 0i64;
    // SAFETY: all three output pointers are valid for one i64.
    let before_status = unsafe { normal(&mut before) };
    if before_status != STATUS_SUCCESS {
        return Err(nt_error(before_status));
    }
    // SAFETY: `raw` is valid output for NtQuerySystemTime. On Wine the SSN was
    // required to be 0x5a (Linux chmod); RDI is -1 and RSI is zero, so an
    // unintercepted Linux syscall fails with EFAULT rather than changing a file.
    let raw_status = unsafe { time_canary(ssn, &mut raw) };
    // SAFETY: `after` is valid output for the ordinary ntdll wrapper.
    let after_status = unsafe { normal(&mut after) };
    if raw_status != STATUS_SUCCESS || after_status != STATUS_SUCCESS || before <= 0 || raw <= 0 {
        return Err(Error::new(
            ErrorKind::Unsupported,
            None,
            format!(
                "the direct-syscall canary failed (raw status {raw_status:#x}); raw syscalls will not be used"
            ),
        ));
    }
    const TOLERANCE: u64 = 10_000_000;
    if raw.abs_diff(before) > TOLERANCE || raw.abs_diff(after) > TOLERANCE {
        return Err(Error::new(
            ErrorKind::Unsupported,
            None,
            "the direct-syscall canary returned a timestamp that disagrees with ntdll",
        ));
    }
    Ok(())
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: u64,
    object_name: u64,
    attributes: u32,
    security_descriptor: u64,
    security_quality_of_service: u64,
}

impl ObjectAttributes {
    fn new(object_name: Option<&mut UnicodeString>) -> Self {
        Self {
            length: size_of::<Self>() as u32,
            root_directory: 0,
            object_name: object_name.map_or(0, |name| name as *mut UnicodeString as u64),
            attributes: 0,
            security_descriptor: 0,
            security_quality_of_service: 0,
        }
    }
}

#[repr(C)]
struct ClientId {
    unique_process: u64,
    unique_thread: u64,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: u64,
}

fn nt_handle(handle: HANDLE) -> u64 {
    #[cfg(target_arch = "x86")]
    if handle as isize == -1 {
        return u64::MAX;
    }
    handle as usize as u64
}

fn handle_from_nt(handle: u64) -> Result<HANDLE, Error> {
    let handle = usize::try_from(handle)
        .map_err(|_| Error::malformed("an NT handle does not fit the caller's pointer width"))?;
    if handle == 0 {
        return Err(Error::malformed("an NT operation returned a null handle"));
    }
    Ok(handle as HANDLE)
}

const _: () = {
    assert!(size_of::<ObjectAttributes>() == 48);
    assert!(size_of::<ClientId>() == 16);
    assert!(size_of::<UnicodeString>() == 16);
};

pub(crate) fn current_process() -> HANDLE {
    -1isize as HANDLE
}

pub(crate) fn open_process(access: PROCESS_ACCESS_RIGHTS, pid: u32) -> Result<HANDLE, Error> {
    let ssns = ssns()?;
    let mut handle = 0u64;
    let mut attributes = ObjectAttributes::new(None);
    let mut client = ClientId {
        unique_process: u64::from(pid),
        unique_thread: 0,
    };
    // SAFETY: all output structures are valid for their declared sizes and the
    // client ID contains only the numeric PID.
    let status = unsafe {
        invoke(
            ssns.open_process,
            [
                &raw mut handle as usize,
                access as usize,
                &raw mut attributes as usize,
                &raw mut client as usize,
                0,
                0,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        let kind = match status {
            STATUS_INVALID_PARAMETER | STATUS_INVALID_CID => ErrorKind::NotFound,
            STATUS_ACCESS_DENIED => ErrorKind::PermissionDenied,
            STATUS_PROCESS_IS_TERMINATING => ErrorKind::ProcessExited,
            _ => ErrorKind::Other,
        };
        return Err(nt_error_with_kind(status, kind));
    }
    handle_from_nt(handle)
}

pub(crate) fn close_handle(handle: HANDLE) {
    if let Ok(ssns) = ssns() {
        // SAFETY: the caller transfers one owned, non-null kernel handle here.
        let _ = unsafe { invoke(ssns.close, [nt_handle(handle) as usize, 0, 0, 0, 0, 0]) };
    }
}

pub(crate) fn wait_for_single_object(handle: HANDLE, millis: u32) -> Result<u32, Error> {
    let ssns = ssns()?;
    let timeout = if millis == u32::MAX {
        None
    } else {
        Some(-i64::from(millis).saturating_mul(10_000))
    };
    let timeout_pointer = timeout
        .as_ref()
        .map_or(ptr::null(), |value| value as *const i64);
    // SAFETY: the process handle is valid and an optional relative timeout is
    // either null (infinite) or points to one readable LARGE_INTEGER.
    let status = unsafe {
        invoke(
            ssns.wait_for_single_object,
            [
                nt_handle(handle) as usize,
                0,
                timeout_pointer as usize,
                0,
                0,
                0,
            ],
        )
    };
    match status {
        STATUS_SUCCESS => Ok(WAIT_OBJECT_0),
        STATUS_TIMEOUT => Ok(WAIT_TIMEOUT),
        _ => Err(nt_error(status)),
    }
}

#[repr(C)]
struct KernelUserTimes {
    create_time: i64,
    exit_time: i64,
    kernel_time: i64,
    user_time: i64,
}

pub(crate) fn process_creation_time(handle: HANDLE) -> Result<u64, Error> {
    // SAFETY: KernelUserTimes is plain-old-data and zero is a valid initial value.
    let mut times: KernelUserTimes = unsafe { zeroed() };
    query_information_process(handle, PROCESS_TIMES, &mut times)?;
    u64::try_from(times.create_time).map_err(|_| {
        Error::malformed("NtQueryInformationProcess returned a negative creation time")
    })
}

pub(crate) fn pointer_width(handle: HANDLE) -> Result<PointerWidth, Error> {
    let mut wow64 = 0u64;
    query_information_process(handle, PROCESS_WOW64_INFORMATION, &mut wow64)?;
    Ok(if wow64 == 0 {
        PointerWidth::Bits64
    } else {
        PointerWidth::Bits32
    })
}

fn query_information_process<T>(handle: HANDLE, class: u32, output: &mut T) -> Result<(), Error> {
    let ssns = ssns()?;
    let mut returned = 0u32;
    // SAFETY: `output` is writable for exactly the byte length passed and the
    // information classes used here write a single plain-old-data structure.
    let status = unsafe {
        invoke(
            ssns.query_information_process,
            [
                nt_handle(handle) as usize,
                class as usize,
                output as *mut T as usize,
                size_of::<T>(),
                &raw mut returned as usize,
                0,
            ],
        )
    };
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(nt_error(status))
    }
}

pub(crate) fn query_image_path_with_buffer(
    handle: HANDLE,
    buffer: &mut [u16],
) -> Result<Option<PathBuf>, Error> {
    let ssns = ssns()?;
    let byte_capacity = buffer
        .len()
        .checked_mul(2)
        .ok_or_else(|| Error::malformed("process image path buffer size overflowed"))?;
    if byte_capacity <= size_of::<UnicodeString>() {
        return Err(win_error(ERROR_INSUFFICIENT_BUFFER));
    }
    let words = byte_capacity.div_ceil(size_of::<u64>());
    let mut storage = vec![0u64; words];
    // SAFETY: `storage` contains at least byte_capacity bytes, so advancing by
    // the UnicodeString header leaves the pointer inside the same allocation.
    let trailing = unsafe {
        storage
            .as_mut_ptr()
            .cast::<u8>()
            .add(size_of::<UnicodeString>())
    };
    let maximum = (byte_capacity - size_of::<UnicodeString>()).min((u16::MAX as usize) & !1);
    let name = UnicodeString {
        length: 0,
        maximum_length: maximum as u16,
        buffer: trailing.cast::<u16>() as u64,
    };
    // SAFETY: the storage is u64-aligned and large enough for the header. The
    // kernel receives the whole contiguous allocation, not a separate header.
    unsafe { storage.as_mut_ptr().cast::<UnicodeString>().write(name) };
    let mut returned = 0u32;
    // SAFETY: `storage` is writable for byte_capacity bytes rounded up to a
    // u64 and starts with the initialized UnicodeString.
    let status = unsafe {
        invoke(
            ssns.query_information_process,
            [
                nt_handle(handle) as usize,
                PROCESS_IMAGE_FILE_NAME_WIN32 as usize,
                storage.as_mut_ptr() as usize,
                byte_capacity,
                &raw mut returned as usize,
                0,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    // SAFETY: a successful query initialized the header at the start of storage.
    let name = unsafe { &*storage.as_ptr().cast::<UnicodeString>() };
    if name.length == 0 {
        return Ok(None);
    }
    let units = copy_unicode_from_storage(name, &storage, byte_capacity, buffer)?;
    Ok(Some(PathBuf::from(OsString::from_wide(&buffer[..units]))))
}

fn copy_unicode_from_storage(
    name: &UnicodeString,
    storage: &[u64],
    byte_capacity: usize,
    output: &mut [u16],
) -> Result<usize, Error> {
    if !name.length.is_multiple_of(2) {
        return Err(Error::malformed("an NT path has an odd UTF-16 byte length"));
    }
    let units = usize::from(name.length / 2);
    if units > output.len() {
        return Err(win_error(ERROR_INSUFFICIENT_BUFFER));
    }
    let start = storage.as_ptr() as usize;
    let address = name.buffer as usize;
    let offset = address
        .checked_sub(start)
        .ok_or_else(|| Error::malformed("an NT path points before its query buffer"))?;
    let end = offset
        .checked_add(usize::from(name.length))
        .ok_or_else(|| Error::malformed("an NT path range overflowed"))?;
    if end > byte_capacity || end > std::mem::size_of_val(storage) {
        return Err(Error::malformed(
            "an NT path points outside its query buffer",
        ));
    }
    if units > 0 {
        // SAFETY: the checked range lies in `storage`, output has `units`
        // writable elements, and the two allocations do not overlap.
        unsafe {
            ptr::copy_nonoverlapping(
                name.buffer as usize as *const u16,
                output.as_mut_ptr(),
                units,
            )
        };
    }
    Ok(units)
}

pub(crate) fn read_process_memory(
    handle: HANDLE,
    address: usize,
    buffer: &mut [u8],
) -> Result<usize, Error> {
    let ssns = ssns()?;
    let mut transferred = 0u64;
    // SAFETY: the process handle is valid and `buffer` is writable for its
    // entire length. The kernel validates the source address range.
    let status = unsafe {
        invoke(
            ssns.read_virtual_memory,
            [
                nt_handle(handle) as usize,
                address,
                buffer.as_mut_ptr() as usize,
                buffer.len(),
                &raw mut transferred as usize,
                0,
            ],
        )
    };
    let transferred = usize::try_from(transferred)
        .map_err(|_| Error::malformed("NtReadVirtualMemory reported an oversized transfer"))?;
    if transferred > buffer.len() {
        return Err(Error::malformed(
            "NtReadVirtualMemory reported more bytes than requested",
        ));
    }
    if status != STATUS_SUCCESS {
        return Err(partial_nt_error(status, transferred, buffer.len()));
    }
    Ok(transferred)
}

pub(crate) fn write_process_memory(
    handle: HANDLE,
    address: usize,
    buffer: &[u8],
) -> Result<usize, Error> {
    let ssns = ssns()?;
    let mut transferred = 0u64;
    // SAFETY: the process handle is valid and `buffer` is readable for its
    // entire length. The kernel validates the destination address range.
    let status = unsafe {
        invoke(
            ssns.write_virtual_memory,
            [
                nt_handle(handle) as usize,
                address,
                buffer.as_ptr() as usize,
                buffer.len(),
                &raw mut transferred as usize,
                0,
            ],
        )
    };
    let transferred = usize::try_from(transferred)
        .map_err(|_| Error::malformed("NtWriteVirtualMemory reported an oversized transfer"))?;
    if transferred > buffer.len() {
        return Err(Error::malformed(
            "NtWriteVirtualMemory reported more bytes than requested",
        ));
    }
    if status != STATUS_SUCCESS {
        return Err(partial_nt_error(status, transferred, buffer.len()));
    }
    Ok(transferred)
}

#[repr(C)]
struct NtMemoryBasicInformation {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    partition_id: u16,
    region_size: u64,
    state: u32,
    protect: u32,
    kind: u32,
}

const _: () = assert!(size_of::<NtMemoryBasicInformation>() == 48);

pub(crate) fn virtual_query_ex(
    handle: HANDLE,
    address: usize,
    info: &mut MEMORY_BASIC_INFORMATION,
) -> Result<(), Error> {
    // SAFETY: the native structure is plain-old-data and zero is valid.
    let mut native: NtMemoryBasicInformation = unsafe { zeroed() };
    query_virtual_memory(handle, address, MEMORY_BASIC_INFORMATION_CLASS, &mut native)?;
    let base = usize::try_from(native.base_address)
        .map_err(|_| Error::malformed("an NT region base exceeds the caller's address width"))?;
    let allocation_base = usize::try_from(native.allocation_base).map_err(|_| {
        Error::malformed("an NT region allocation base exceeds the caller's address width")
    })?;
    let region_size = usize::try_from(native.region_size)
        .map_err(|_| Error::malformed("an NT region size exceeds the caller's address width"))?;
    // SAFETY: MEMORY_BASIC_INFORMATION is plain-old-data and zero is valid;
    // assigning the common fields preserves the caller's architecture layout.
    let mut converted: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    converted.BaseAddress = base as *mut c_void;
    converted.AllocationBase = allocation_base as *mut c_void;
    converted.AllocationProtect = native.allocation_protect;
    converted.RegionSize = region_size;
    converted.State = native.state;
    converted.Protect = native.protect;
    converted.Type = native.kind;
    *info = converted;
    Ok(())
}

pub(crate) fn virtual_query(
    address: usize,
    info: &mut MEMORY_BASIC_INFORMATION,
) -> Result<(), Error> {
    virtual_query_ex(current_process(), address, info)
}

fn query_virtual_memory<T>(
    handle: HANDLE,
    address: usize,
    class: u32,
    output: &mut T,
) -> Result<(), Error> {
    let ssns = ssns()?;
    let mut returned = 0u64;
    // SAFETY: `output` is writable for exactly the byte length passed and the
    // address is only a query key, never dereferenced by Rust.
    let status = unsafe {
        invoke(
            ssns.query_virtual_memory,
            [
                nt_handle(handle) as usize,
                address,
                class as usize,
                output as *mut T as usize,
                size_of::<T>(),
                &raw mut returned as usize,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    if returned < size_of::<T>() as u64 {
        return Err(Error::malformed(
            "NtQueryVirtualMemory returned a truncated structure",
        ));
    }
    Ok(())
}

pub(crate) fn virtual_protect_ex(
    handle: HANDLE,
    address: usize,
    len: usize,
    protection: PAGE_PROTECTION_FLAGS,
    previous: &mut PAGE_PROTECTION_FLAGS,
) -> Result<(), Error> {
    let ssns = ssns()?;
    let mut base = address as u64;
    let mut size = len as u64;
    // SAFETY: base/size are valid in/out values and `previous` is writable for
    // one raw protection value. The kernel validates the target range.
    let status = unsafe {
        invoke(
            ssns.protect_virtual_memory,
            [
                nt_handle(handle) as usize,
                &raw mut base as usize,
                &raw mut size as usize,
                protection as usize,
                previous as *mut PAGE_PROTECTION_FLAGS as usize,
                0,
            ],
        )
    };
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(nt_error(status))
    }
}

pub(crate) fn virtual_protect(
    address: usize,
    len: usize,
    protection: PAGE_PROTECTION_FLAGS,
    previous: &mut PAGE_PROTECTION_FLAGS,
) -> Result<(), Error> {
    virtual_protect_ex(current_process(), address, len, protection, previous)
}

pub(crate) fn virtual_alloc_ex(
    handle: HANDLE,
    address: *const c_void,
    size: usize,
    allocation_type: u32,
    protection: PAGE_PROTECTION_FLAGS,
) -> Result<*mut c_void, Error> {
    let ssns = ssns()?;
    let mut base = address as usize as u64;
    let mut size = size as u64;
    // SAFETY: base and size are valid in/out values. The kernel validates the
    // request and ownership of a returned mapping passes to the caller.
    let status = unsafe {
        invoke(
            ssns.allocate_virtual_memory,
            [
                nt_handle(handle) as usize,
                &raw mut base as usize,
                0,
                &raw mut size as usize,
                allocation_type as usize,
                protection as usize,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    if base == 0 {
        return Err(Error::malformed(
            "NtAllocateVirtualMemory returned a null base address",
        ));
    }
    if let Ok(base) = usize::try_from(base) {
        return Ok(base as *mut c_void);
    }

    let mut released_base = base;
    let mut released_size = 0u64;
    // SAFETY: the allocation just succeeded above; release it because its
    // address cannot be represented by this caller.
    let release_status = unsafe {
        invoke(
            ssns.free_virtual_memory,
            [
                nt_handle(handle) as usize,
                &raw mut released_base as usize,
                &raw mut released_size as usize,
                MEM_RELEASE as usize,
                0,
                0,
            ],
        )
    };
    Err(Error::new(
        ErrorKind::InvalidAddress,
        None,
        format!(
            "the allocated address {base:#x} exceeds this caller's pointer width (release status {release_status:#x})"
        ),
    ))
}

pub(crate) fn virtual_alloc(
    address: *const c_void,
    size: usize,
    allocation_type: u32,
    protection: PAGE_PROTECTION_FLAGS,
) -> Result<*mut c_void, Error> {
    virtual_alloc_ex(
        current_process(),
        address,
        size,
        allocation_type,
        protection,
    )
}

pub(crate) fn virtual_free_ex(
    handle: HANDLE,
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> Result<(), Error> {
    let ssns = ssns()?;
    let mut base = address as usize as u64;
    let mut size = size as u64;
    // SAFETY: the caller owns the allocation and supplies the required base,
    // size and free-type combination to the kernel.
    let status = unsafe {
        invoke(
            ssns.free_virtual_memory,
            [
                nt_handle(handle) as usize,
                &raw mut base as usize,
                &raw mut size as usize,
                free_type as usize,
                0,
                0,
            ],
        )
    };
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(nt_error(status))
    }
}

pub(crate) fn virtual_free(address: *mut c_void, size: usize, free_type: u32) -> Result<(), Error> {
    virtual_free_ex(current_process(), address, size, free_type)
}

#[repr(C)]
struct SystemBasicInformation {
    reserved: u32,
    timer_resolution: u32,
    page_size: u32,
    number_of_physical_pages: u32,
    lowest_physical_page_number: u32,
    highest_physical_page_number: u32,
    allocation_granularity: u32,
    minimum_user_mode_address: u64,
    maximum_user_mode_address: u64,
    active_processors_affinity_mask: u64,
    number_of_processors: u8,
}

pub(crate) fn system_info() -> Result<SystemInfo, Error> {
    const _: () = assert!(size_of::<SystemBasicInformation>() == 64);

    let ssns = ssns()?;
    // SAFETY: SystemBasicInformation is plain-old-data and zero is valid.
    let mut info: SystemBasicInformation = unsafe { zeroed() };
    let mut returned = 0u32;
    // SAFETY: `info` is writable for the exact byte length passed.
    let status = unsafe {
        invoke(
            ssns.query_system_information,
            [
                SYSTEM_BASIC_INFORMATION as usize,
                &raw mut info as usize,
                size_of::<SystemBasicInformation>(),
                &raw mut returned as usize,
                0,
                0,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    Ok(SystemInfo {
        page_size: info.page_size,
        allocation_granularity: info.allocation_granularity,
        minimum_address: info.minimum_user_mode_address as u64,
        maximum_address: info.maximum_user_mode_address as u64,
    })
}

pub(crate) fn process_snapshot() -> Result<Vec<RawProcessInfo>, Error> {
    let ssns = ssns()?;
    let mut capacity = 1024 * 1024usize;
    let (buffer, length) = loop {
        let mut buffer = vec![0u8; capacity];
        let mut returned = 0u32;
        // SAFETY: `buffer` is writable for capacity bytes and `returned` is
        // writable for one u32.
        let status = unsafe {
            invoke(
                ssns.query_system_information,
                [
                    SYSTEM_PROCESS_INFORMATION as usize,
                    buffer.as_mut_ptr() as usize,
                    buffer.len(),
                    &raw mut returned as usize,
                    0,
                    0,
                ],
            )
        };
        if status == STATUS_SUCCESS {
            let length = if returned == 0 {
                buffer.len()
            } else {
                returned as usize
            };
            if length > buffer.len() {
                return Err(Error::malformed(
                    "SystemProcessInformation returned a length beyond its buffer",
                ));
            }
            break (buffer, length);
        }
        if status != STATUS_INFO_LENGTH_MISMATCH && status != STATUS_BUFFER_TOO_SMALL {
            return Err(nt_error(status));
        }
        let required = (returned as usize).max(capacity.saturating_mul(2));
        if required > MAX_QUERY_BUFFER {
            return Err(Error::malformed(
                "SystemProcessInformation exceeded the bounded query buffer",
            ));
        }
        capacity = required;
    };

    let mut processes = Vec::new();
    let mut path_buffer = vec![0u16; 32_768];
    let mut offset = 0usize;
    loop {
        let record = buffer
            .get(offset..length)
            .filter(|record| record.len() >= 88)
            .ok_or_else(|| Error::malformed("SystemProcessInformation has a truncated record"))?;
        let next = read_u32(record, 0)? as usize;
        let create_time = read_u64(record, 32)?;
        let image_length = read_u16(record, 56)? as usize;
        let image_pointer = read_u64(record, 64)? as usize;
        let pid_value = read_u64(record, 80)?;
        let pid = u32::try_from(pid_value)
            .map_err(|_| Error::malformed("SystemProcessInformation returned a PID above u32"))?;
        let fallback_name = unicode_at(&buffer, length, image_pointer, image_length)?;
        if pid != 0 {
            let metadata = limited_process_metadata(pid, &mut path_buffer);
            let name = metadata
                .exe_path
                .as_deref()
                .map(file_name)
                .filter(|name| !name.is_empty())
                .unwrap_or(fallback_name);
            if !name.is_empty() || metadata.exe_path.is_some() {
                processes.push(RawProcessInfo {
                    pid,
                    name,
                    exe_path: metadata.exe_path,
                    start_time: metadata.start_time.or(Some(create_time)),
                });
            }
        }
        if next == 0 {
            break;
        }
        let following = offset
            .checked_add(next)
            .filter(|following| *following > offset && *following <= length)
            .ok_or_else(|| {
                Error::malformed("SystemProcessInformation has an invalid next offset")
            })?;
        offset = following;
    }
    processes.sort_by_key(|process| process.pid);
    Ok(processes)
}

fn limited_process_metadata(pid: u32, buffer: &mut [u16]) -> ProcessMetadata {
    let Ok(handle) = open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid) else {
        return ProcessMetadata::default();
    };
    let handle = OwnedHandle::new(handle);
    ProcessMetadata {
        exe_path: query_image_path_with_buffer(handle.as_handle(), buffer)
            .ok()
            .flatten(),
        start_time: process_creation_time(handle.as_handle()).ok(),
    }
}

fn read_u16(buffer: &[u8], offset: usize) -> Result<u16, Error> {
    let bytes = buffer
        .get(
            offset
                ..offset
                    .checked_add(2)
                    .ok_or_else(|| Error::malformed("offset overflow"))?,
        )
        .ok_or_else(|| Error::malformed("truncated NT data"))?;
    Ok(u16::from_ne_bytes(
        bytes
            .try_into()
            .map_err(|_| Error::malformed("truncated u16"))?,
    ))
}

fn read_u32(buffer: &[u8], offset: usize) -> Result<u32, Error> {
    let bytes = buffer
        .get(
            offset
                ..offset
                    .checked_add(4)
                    .ok_or_else(|| Error::malformed("offset overflow"))?,
        )
        .ok_or_else(|| Error::malformed("truncated NT data"))?;
    Ok(u32::from_ne_bytes(
        bytes
            .try_into()
            .map_err(|_| Error::malformed("truncated u32"))?,
    ))
}

fn read_u64(buffer: &[u8], offset: usize) -> Result<u64, Error> {
    let bytes = buffer
        .get(
            offset
                ..offset
                    .checked_add(8)
                    .ok_or_else(|| Error::malformed("offset overflow"))?,
        )
        .ok_or_else(|| Error::malformed("truncated NT data"))?;
    Ok(u64::from_ne_bytes(
        bytes
            .try_into()
            .map_err(|_| Error::malformed("truncated u64"))?,
    ))
}

fn unicode_at(
    buffer: &[u8],
    length: usize,
    pointer: usize,
    byte_length: usize,
) -> Result<String, Error> {
    if byte_length == 0 {
        return Ok(String::new());
    }
    if !byte_length.is_multiple_of(2) {
        return Err(Error::malformed("a process name has an odd UTF-16 length"));
    }
    let base = buffer.as_ptr() as usize;
    let offset = pointer
        .checked_sub(base)
        .ok_or_else(|| Error::malformed("a process name points before the query buffer"))?;
    let end = offset
        .checked_add(byte_length)
        .filter(|end| *end <= length)
        .ok_or_else(|| Error::malformed("a process name points outside the query buffer"))?;
    let bytes = &buffer[offset..end];
    let (units, _) = bytes.as_chunks::<2>();
    let wide: Vec<u16> = units.iter().map(|unit| u16::from_ne_bytes(*unit)).collect();
    Ok(String::from_utf16_lossy(&wide))
}

#[derive(Debug)]
struct ModuleBuilder {
    end: u64,
    path: PathBuf,
    mappings: Vec<(u64, u64)>,
}

pub(crate) fn modules_once(handle: HANDLE) -> Result<Vec<RawModule>, Error> {
    let maximum = system_info()?.maximum_address;
    let mut modules = BTreeMap::<usize, ModuleBuilder>::new();
    let mut address = 0usize;
    loop {
        // SAFETY: MEMORY_BASIC_INFORMATION is plain-old-data and zero is valid.
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        match virtual_query_ex(handle, address, &mut info) {
            Ok(()) => {}
            Err(error)
                if error.raw_code() == Some(ERROR_INVALID_PARAMETER as i32) && address != 0 =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
        let base = info.BaseAddress as usize;
        let next = match base.checked_add(info.RegionSize) {
            Some(next) if next > address => next,
            None => break,
            _ => {
                return Err(Error::malformed(
                    "NtQueryVirtualMemory made no forward progress",
                ));
            }
        };
        if info.State == MEM_COMMIT && info.Type == MEM_IMAGE {
            let allocation_base = info.AllocationBase as usize;
            if allocation_base == 0 {
                return Err(Error::malformed(
                    "an image region has a null allocation base",
                ));
            }
            if let std::collections::btree_map::Entry::Vacant(entry) =
                modules.entry(allocation_base)
            {
                let path = module_path(handle, base)?;
                entry.insert(ModuleBuilder {
                    end: 0,
                    path,
                    mappings: Vec::new(),
                });
            }
            let module = modules
                .get_mut(&allocation_base)
                .ok_or_else(|| Error::malformed("module grouping lost an allocation base"))?;
            let base64 = base as u64;
            let end64 = next as u64;
            if let Some(last) = module.mappings.last_mut()
                && base64 <= last.1
            {
                last.1 = last.1.max(end64);
            } else {
                module.mappings.push((base64, end64));
            }
            module.end = module.end.max(end64);
        }
        if next as u64 > maximum {
            break;
        }
        address = next;
    }

    modules
        .into_iter()
        .map(|(base, module)| {
            let base64 = base as u64;
            let size = module
                .end
                .checked_sub(base64)
                .filter(|size| *size > 0)
                .ok_or_else(|| Error::malformed("an image module has an empty mapping span"))?;
            Ok(RawModule {
                name: file_name(&module.path),
                path: module.path,
                base: base64,
                size,
                mappings: module.mappings,
            })
        })
        .collect()
}

fn module_path(handle: HANDLE, base: usize) -> Result<PathBuf, Error> {
    let ssns = ssns()?;
    let mut capacity = 1024usize;
    loop {
        let mut storage = vec![0u64; capacity.div_ceil(size_of::<u64>())];
        let mut returned = 0u64;
        // SAFETY: the storage is writable for capacity bytes rounded up to a
        // u64. NtQueryVirtualMemory writes a UnicodeString into its first bytes.
        let status = unsafe {
            invoke(
                ssns.query_virtual_memory,
                [
                    nt_handle(handle) as usize,
                    base,
                    MEMORY_MAPPED_FILENAME_INFORMATION as usize,
                    storage.as_mut_ptr() as usize,
                    capacity,
                    &raw mut returned as usize,
                ],
            )
        };
        if status == STATUS_SUCCESS {
            // SAFETY: the successful syscall initialized the structure at the
            // start of the u64-aligned storage.
            let name = unsafe { &*storage.as_ptr().cast::<UnicodeString>() };
            let mut wide = vec![0u16; usize::from(name.length / 2)];
            let units = copy_unicode_from_storage(name, &storage, capacity, &mut wide)?;
            wide.truncate(units);
            return nt_path_from_wide(&wide, drive_map());
        }
        if status != STATUS_INFO_LENGTH_MISMATCH && status != STATUS_BUFFER_TOO_SMALL {
            return Err(nt_error(status));
        }
        capacity = capacity.saturating_mul(2);
        if capacity > 1024 * 1024 {
            return Err(Error::malformed("a module path exceeded the query limit"));
        }
    }
}

fn drive_map() -> &'static [(Vec<u16>, Vec<u16>)] {
    DRIVE_MAP.get_or_init(|| {
        (b'A'..=b'Z')
            .filter_map(|letter| {
                let link = format!(r"\??\{}:", letter as char);
                let target = query_symbolic_link(&link).ok()?;
                Some((target, vec![u16::from(letter), u16::from(b':')]))
            })
            .collect()
    })
}

fn query_symbolic_link(link: &str) -> Result<Vec<u16>, Error> {
    let ssns = ssns()?;
    let mut link_wide: Vec<u16> = link.encode_utf16().collect();
    let mut link_name = UnicodeString {
        length: (link_wide.len() * 2) as u16,
        maximum_length: (link_wide.len() * 2) as u16,
        buffer: link_wide.as_mut_ptr() as u64,
    };
    let mut attributes = ObjectAttributes::new(Some(&mut link_name));
    let mut handle = 0u64;
    // SAFETY: the object attributes and UnicodeString are valid for the call;
    // the returned handle is owned and closed below.
    let status = unsafe {
        invoke(
            ssns.open_symbolic_link_object,
            [
                &raw mut handle as usize,
                SYMBOLIC_LINK_QUERY as usize,
                &raw mut attributes as usize,
                0,
                0,
                0,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    let handle = OwnedHandle::new(handle_from_nt(handle)?);
    let mut target = vec![0u16; 32_768];
    let mut target_name = UnicodeString {
        length: 0,
        maximum_length: u16::MAX - 1,
        buffer: target.as_mut_ptr() as u64,
    };
    let mut returned = 0u32;
    // SAFETY: the link handle is valid and target is writable for the maximum
    // UTF-16 byte length recorded in target_name.
    let status = unsafe {
        invoke(
            ssns.query_symbolic_link_object,
            [
                nt_handle(handle.as_handle()) as usize,
                &raw mut target_name as usize,
                &raw mut returned as usize,
                0,
                0,
                0,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    let units = usize::from(target_name.length / 2);
    if !target_name.length.is_multiple_of(2) || units > target.len() {
        return Err(Error::malformed(
            "a symbolic-link target has an invalid length",
        ));
    }
    target.truncate(units);
    Ok(target)
}

pub(crate) fn enable_debug_privilege() -> Result<(), Error> {
    let ssns = ssns()?;
    let mut token = 0u64;
    // SAFETY: the current-process pseudo-handle is valid and token is writable.
    let status = unsafe {
        invoke(
            ssns.open_process_token,
            [
                nt_handle(current_process()) as usize,
                (TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY) as usize,
                &raw mut token as usize,
                0,
                0,
                0,
            ],
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    let token = OwnedHandle::new(handle_from_nt(token)?);

    // SAFETY: TOKEN_PRIVILEGES is plain-old-data and zero is valid.
    let mut privileges: TOKEN_PRIVILEGES = unsafe { zeroed() };
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = LUID {
        LowPart: 20,
        HighPart: 0,
    };
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    // SAFETY: the token is valid and privileges contains one initialized entry;
    // null previous-state outputs are allowed with a zero buffer length.
    let status = unsafe {
        invoke(
            ssns.adjust_privileges_token,
            [
                nt_handle(token.as_handle()) as usize,
                0,
                &raw mut privileges as usize,
                0,
                0,
                0,
            ],
        )
    };
    if status == STATUS_NOT_ALL_ASSIGNED {
        return Err(nt_error_with_kind(status, ErrorKind::PermissionDenied));
    }
    if status != STATUS_SUCCESS {
        return Err(nt_error(status));
    }
    Ok(())
}

fn partial_nt_error(status: i32, transferred: usize, requested: usize) -> Error {
    let error = nt_error(status);
    if transferred > 0 && transferred < requested {
        error.with_transferred(transferred)
    } else {
        error
    }
}

fn nt_error(status: i32) -> Error {
    let code = status_to_win32(status);
    let mut error = win_error(code);
    if status == STATUS_PROCESS_IS_TERMINATING {
        error = win_error_with_kind(code, ErrorKind::ProcessExited);
    }
    if matches!(
        status,
        STATUS_NOT_IMPLEMENTED | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED
    ) {
        error = win_error_with_kind(code, ErrorKind::Unsupported);
    }
    if matches!(status_to_win32(status), ERROR_GEN_FAILURE) {
        error = Error::new(
            ErrorKind::Other,
            Some(code as i32),
            format!("NTSTATUS {status:#010x} has no specific Win32 mapping"),
        );
    }
    error
}

fn nt_error_with_kind(status: i32, kind: ErrorKind) -> Error {
    win_error_with_kind(status_to_win32(status), kind)
}

fn status_to_win32(status: i32) -> u32 {
    const STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005u32 as i32;
    const STATUS_NO_SUCH_FILE: i32 = 0xC000_000Fu32 as i32;
    const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
    const STATUS_CONFLICTING_ADDRESSES: i32 = 0xC000_0018u32 as i32;
    const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
    const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
    const STATUS_PRIVILEGE_NOT_HELD: i32 = 0xC000_0061u32 as i32;
    const STATUS_COMMITMENT_LIMIT: i32 = 0xC000_012Du32 as i32;
    const STATUS_INVALID_ADDRESS: i32 = 0xC000_0141u32 as i32;
    const STATUS_NOT_FOUND: i32 = 0xC000_0225u32 as i32;

    match status {
        STATUS_ACCESS_DENIED => ERROR_ACCESS_DENIED,
        STATUS_INVALID_HANDLE => ERROR_INVALID_HANDLE,
        STATUS_INVALID_PARAMETER | STATUS_INVALID_CID => ERROR_INVALID_PARAMETER,
        STATUS_INVALID_ADDRESS | STATUS_ACCESS_VIOLATION => ERROR_INVALID_ADDRESS,
        STATUS_PARTIAL_COPY => ERROR_PARTIAL_COPY,
        STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL => ERROR_INSUFFICIENT_BUFFER,
        STATUS_NOT_FOUND => ERROR_NOT_FOUND,
        STATUS_NO_SUCH_FILE => ERROR_FILE_NOT_FOUND,
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => ERROR_PATH_NOT_FOUND,
        STATUS_NOT_ALL_ASSIGNED => ERROR_NOT_ALL_ASSIGNED,
        STATUS_CONFLICTING_ADDRESSES => ERROR_INVALID_ADDRESS,
        STATUS_PRIVILEGE_NOT_HELD => 1314,
        STATUS_NO_MEMORY => 8,
        STATUS_COMMITMENT_LIMIT => 1455,
        STATUS_PROCESS_IS_TERMINATING => 1067,
        STATUS_TIMEOUT => 258,
        STATUS_NOT_IMPLEMENTED | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED => 1,
        _ => ERROR_GEN_FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_and_ssn_resolution_succeed_before_process_access() {
        ensure_supported().expect("the strict direct-syscall backend must initialize");
    }

    #[test]
    fn converts_wine_and_native_nt_module_paths() {
        fn wide(value: &str) -> Vec<u16> {
            value.encode_utf16().collect()
        }

        let drives = vec![
            (wide(r"\Device\HarddiskVolume1"), wide("D:")),
            (wide(r"\Device\HarddiskVolume10"), wide("E:")),
            (wide(r"\Device\HarddiskVolume3"), wide("C:")),
        ];
        assert_eq!(
            nt_path_from_wide(&wide(r"\??\C:\Windows\ntdll.dll"), &drives).expect("Wine DOS path"),
            PathBuf::from(r"C:\Windows\ntdll.dll")
        );
        assert_eq!(
            nt_path_from_wide(&wide(r"\device\harddiskvolume3\example.dll"), &drives)
                .expect("native device path"),
            PathBuf::from(r"C:\example.dll")
        );
        // A device name that is a text prefix of a longer one must not match.
        assert_eq!(
            nt_path_from_wide(&wide(r"\Device\HarddiskVolume10\game\game.dll"), &drives)
                .expect("longer volume name"),
            PathBuf::from(r"E:\game\game.dll")
        );
        assert_eq!(
            nt_path_from_wide(&wide(r"\Device\HarddiskVolume1\game\game.dll"), &drives)
                .expect("shorter volume name"),
            PathBuf::from(r"D:\game\game.dll")
        );
        assert_eq!(
            nt_path_from_wide(&wide(r"\Device\Unknown\example.dll"), &drives)
                .expect_err("unknown device")
                .kind(),
            ErrorKind::Unsupported
        );
    }

    #[test]
    fn translates_required_ntstatus_values() {
        assert_eq!(status_to_win32(STATUS_ACCESS_DENIED), ERROR_ACCESS_DENIED);
        assert_eq!(status_to_win32(STATUS_INVALID_HANDLE), ERROR_INVALID_HANDLE);
        assert_eq!(
            status_to_win32(STATUS_INVALID_PARAMETER),
            ERROR_INVALID_PARAMETER
        );
        assert_eq!(status_to_win32(STATUS_PARTIAL_COPY), ERROR_PARTIAL_COPY);
        assert_eq!(
            status_to_win32(STATUS_INFO_LENGTH_MISMATCH),
            ERROR_INSUFFICIENT_BUFFER
        );
        assert_eq!(
            status_to_win32(STATUS_NOT_ALL_ASSIGNED),
            ERROR_NOT_ALL_ASSIGNED
        );
        assert_eq!(status_to_win32(STATUS_INVALID_CID), ERROR_INVALID_PARAMETER);
        assert_eq!(
            nt_error(STATUS_NOT_IMPLEMENTED).kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            nt_error(STATUS_PROCESS_IS_TERMINATING).kind(),
            ErrorKind::ProcessExited
        );
    }
}
