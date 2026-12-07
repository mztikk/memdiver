//! Win32 implementations of the operations shared with the direct backend.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
    ERROR_NOT_ALL_ASSIGNED, ERROR_NOT_FOUND, FILETIME, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    MEMORY_BASIC_INFORMATION, PAGE_PROTECTION_FLAGS, VirtualAlloc, VirtualAllocEx, VirtualFree,
    VirtualFreeEx, VirtualProtect, VirtualProtectEx, VirtualQuery, VirtualQueryEx,
};
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleFileNameExW, GetModuleInformation, LIST_MODULES_ALL, MODULEINFO,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemInfo, IMAGE_FILE_MACHINE_UNKNOWN, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, IsWow64Process, IsWow64Process2, OpenProcess,
    OpenProcessToken, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW, WaitForSingleObject,
};

use crate::{Error, ErrorKind, PointerWidth, RawModule, RawProcessInfo};

use super::{
    MAX_MODULE_ATTEMPTS, OwnedHandle, ProcessMetadata, SystemInfo, file_name, last_error,
    last_error_code, module_error, partial_transfer_error, pointer_width_from_machines,
    wide_to_os_string, wide_to_string, win_error, win_error_with_kind,
};

#[cfg(any(not(feature = "windows-direct-syscalls"), target_arch = "x86_64"))]
pub(crate) fn ensure_supported() -> Result<(), Error> {
    Ok(())
}

pub(crate) fn current_process() -> HANDLE {
    // SAFETY: GetCurrentProcess has no preconditions and returns a pseudo-handle.
    unsafe { GetCurrentProcess() }
}

pub(crate) fn open_process(access: PROCESS_ACCESS_RIGHTS, pid: u32) -> Result<HANDLE, Error> {
    // SAFETY: OpenProcess has no pointer preconditions. The caller owns the
    // returned handle after checking it for null.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        let code = last_error_code();
        let kind = match code {
            ERROR_INVALID_PARAMETER | ERROR_NOT_FOUND => ErrorKind::NotFound,
            ERROR_ACCESS_DENIED => ErrorKind::PermissionDenied,
            _ => ErrorKind::Other,
        };
        return Err(win_error_with_kind(code, kind));
    }
    Ok(handle)
}

pub(crate) fn close_handle(handle: HANDLE) {
    // SAFETY: the caller transfers one owned, non-null kernel handle here.
    let _ = unsafe { CloseHandle(handle) };
}

pub(crate) fn wait_for_single_object(handle: HANDLE, millis: u32) -> Result<u32, Error> {
    // SAFETY: the handle is owned by the caller and valid for waiting.
    let result = unsafe { WaitForSingleObject(handle, millis) };
    if result == u32::MAX {
        Err(last_error())
    } else {
        Ok(result)
    }
}

pub(crate) fn process_creation_time(handle: HANDLE) -> Result<u64, Error> {
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut user = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: the process handle is valid and all four output pointers are
    // writable for one FILETIME value.
    let succeeded =
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if succeeded == 0 {
        return Err(last_error());
    }
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

pub(crate) fn pointer_width(handle: HANDLE) -> Result<PointerWidth, Error> {
    let mut process_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    // SAFETY: the handle is owned by the caller and both outputs are writable.
    let succeeded = unsafe { IsWow64Process2(handle, &mut process_machine, &mut native_machine) };
    if succeeded != 0 {
        return Ok(pointer_width_from_machines(process_machine, native_machine));
    }

    let mut wow64 = 0i32;
    // SAFETY: the handle is valid and `wow64` is writable.
    let succeeded = unsafe { IsWow64Process(handle, &mut wow64) };
    if succeeded == 0 {
        return Err(last_error());
    }
    Ok(if wow64 != 0 || cfg!(target_pointer_width = "32") {
        PointerWidth::Bits32
    } else {
        PointerWidth::Bits64
    })
}

pub(crate) fn query_image_path_with_buffer(
    handle: HANDLE,
    buffer: &mut [u16],
) -> Result<Option<PathBuf>, Error> {
    let mut length = buffer.len() as u32;
    // SAFETY: the handle has query access, the buffer is writable for `length`
    // UTF-16 units, and `length` is a valid in/out size.
    let succeeded = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut length)
    };
    if succeeded == 0 {
        return Err(last_error());
    }
    if length == 0 {
        return Ok(None);
    }
    if length as usize >= buffer.len() {
        return Err(Error::malformed(
            "QueryFullProcessImageNameW returned an unterminated path",
        ));
    }
    Ok(Some(PathBuf::from(wide_to_os_string(
        &buffer[..length as usize],
    ))))
}

pub(crate) fn read_process_memory(
    handle: HANDLE,
    address: usize,
    buffer: &mut [u8],
) -> Result<usize, Error> {
    let mut transferred = 0;
    // SAFETY: the process handle is valid and `buffer` is writable for its
    // entire length. The kernel validates the source range.
    let succeeded = unsafe {
        ReadProcessMemory(
            handle,
            address as *const c_void,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut transferred,
        )
    };
    if succeeded == 0 {
        let code = last_error_code();
        return Err(partial_transfer_error(code, transferred, buffer.len()));
    }
    Ok(transferred)
}

pub(crate) fn write_process_memory(
    handle: HANDLE,
    address: usize,
    buffer: &[u8],
) -> Result<usize, Error> {
    let mut transferred = 0;
    // SAFETY: the process handle is valid and `buffer` is readable for its
    // entire length. The kernel validates the destination range.
    let succeeded = unsafe {
        WriteProcessMemory(
            handle,
            address as *const c_void,
            buffer.as_ptr().cast(),
            buffer.len(),
            &mut transferred,
        )
    };
    if succeeded == 0 {
        let code = last_error_code();
        return Err(partial_transfer_error(code, transferred, buffer.len()));
    }
    Ok(transferred)
}

pub(crate) fn virtual_query_ex(
    handle: HANDLE,
    address: usize,
    info: &mut MEMORY_BASIC_INFORMATION,
) -> Result<(), Error> {
    // SAFETY: the handle is valid and `info` is writable for its declared size.
    let written = unsafe {
        VirtualQueryEx(
            handle,
            address as *const c_void,
            info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if written == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

pub(crate) fn virtual_query(
    address: usize,
    info: &mut MEMORY_BASIC_INFORMATION,
) -> Result<(), Error> {
    // SAFETY: `info` is writable for its declared size; address is a lookup key.
    let written = unsafe {
        VirtualQuery(
            address as *const c_void,
            info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if written == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

pub(crate) fn virtual_protect_ex(
    handle: HANDLE,
    address: usize,
    len: usize,
    protection: PAGE_PROTECTION_FLAGS,
    previous: &mut PAGE_PROTECTION_FLAGS,
) -> Result<(), Error> {
    // SAFETY: the handle and range are validated by the caller; `previous` is
    // writable for one protection value.
    let succeeded =
        unsafe { VirtualProtectEx(handle, address as *const c_void, len, protection, previous) };
    if succeeded == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

pub(crate) fn virtual_protect(
    address: usize,
    len: usize,
    protection: PAGE_PROTECTION_FLAGS,
    previous: &mut PAGE_PROTECTION_FLAGS,
) -> Result<(), Error> {
    // SAFETY: the local range is validated by the caller and `previous` is
    // writable for one protection value.
    let succeeded = unsafe { VirtualProtect(address as *const c_void, len, protection, previous) };
    if succeeded == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

pub(crate) fn virtual_alloc_ex(
    handle: HANDLE,
    address: *const c_void,
    size: usize,
    allocation_type: u32,
    protection: PAGE_PROTECTION_FLAGS,
) -> Result<*mut c_void, Error> {
    // SAFETY: the pinned handle names the target and the kernel validates the
    // allocation request. The caller owns a successful mapping.
    let base = unsafe { VirtualAllocEx(handle, address, size, allocation_type, protection) };
    if base.is_null() {
        Err(last_error())
    } else {
        Ok(base)
    }
}

pub(crate) fn virtual_alloc(
    address: *const c_void,
    size: usize,
    allocation_type: u32,
    protection: PAGE_PROTECTION_FLAGS,
) -> Result<*mut c_void, Error> {
    // SAFETY: the kernel validates the local allocation request. The caller
    // owns a successful mapping.
    let base = unsafe { VirtualAlloc(address, size, allocation_type, protection) };
    if base.is_null() {
        Err(last_error())
    } else {
        Ok(base)
    }
}

pub(crate) fn virtual_free_ex(
    handle: HANDLE,
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> Result<(), Error> {
    // SAFETY: the caller owns the target allocation and passes the exact free
    // type/size pair required by Windows.
    let ok = unsafe { VirtualFreeEx(handle, address, size, free_type) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

pub(crate) fn virtual_free(address: *mut c_void, size: usize, free_type: u32) -> Result<(), Error> {
    // SAFETY: the caller owns the local allocation and passes the exact free
    // type/size pair required by Windows.
    let ok = unsafe { VirtualFree(address, size, free_type) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

pub(crate) fn system_info() -> Result<SystemInfo, Error> {
    // SAFETY: SYSTEM_INFO is plain-old-data and all-zero is a valid initial value.
    let mut info: SYSTEM_INFO = unsafe { zeroed() };
    // SAFETY: GetSystemInfo writes one SYSTEM_INFO to the provided pointer.
    unsafe { GetSystemInfo(&mut info) };
    Ok(SystemInfo {
        page_size: info.dwPageSize,
        allocation_granularity: info.dwAllocationGranularity,
        minimum_address: info.lpMinimumApplicationAddress as usize as u64,
        maximum_address: info.lpMaximumApplicationAddress as usize as u64,
    })
}

pub(crate) fn process_snapshot() -> Result<Vec<RawProcessInfo>, Error> {
    // SAFETY: CreateToolhelp32Snapshot has no pointer preconditions. The
    // returned handle is checked and owned on success.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    let snapshot = OwnedHandle::new(snapshot);

    // SAFETY: PROCESSENTRY32W is plain-old-data and zero is valid.
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: the snapshot handle is valid and `entry` is writable.
    if unsafe { Process32FirstW(snapshot.as_handle(), &mut entry) } == 0 {
        let error = last_error();
        return if error.raw_code() == Some(ERROR_NO_MORE_FILES as i32) {
            Ok(Vec::new())
        } else {
            Err(error)
        };
    }

    let mut processes = Vec::new();
    let mut path_buffer = vec![0u16; 32_768];
    loop {
        let pid = entry.th32ProcessID;
        if pid != 0 {
            let metadata = limited_process_metadata(pid, &mut path_buffer);
            let name = metadata
                .exe_path
                .as_deref()
                .map(file_name)
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| wide_to_string(&entry.szExeFile));
            if !name.is_empty() || metadata.exe_path.is_some() {
                processes.push(RawProcessInfo {
                    pid,
                    name,
                    exe_path: metadata.exe_path,
                    start_time: metadata.start_time,
                });
            }
        }

        // SAFETY: PROCESSENTRY32W is plain-old-data and zero is valid.
        entry = unsafe { zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: the snapshot handle is valid and `entry` is writable.
        if unsafe { Process32NextW(snapshot.as_handle(), &mut entry) } == 0 {
            let code = last_error_code();
            if code == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(win_error(code));
        }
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

pub(crate) fn modules_once(handle: HANDLE) -> Result<Vec<RawModule>, Error> {
    let mut required = 0u32;
    // SAFETY: the process handle is valid. A null, zero-sized buffer requests
    // the required module-buffer size.
    let succeeded = unsafe {
        EnumProcessModulesEx(handle, ptr::null_mut(), 0, &mut required, LIST_MODULES_ALL)
    };
    if succeeded == 0 {
        return Err(last_error());
    }
    if required == 0 {
        return Ok(Vec::new());
    }

    let mut capacity = required;
    let mut path_buffer = vec![0u16; 32_768];
    for _ in 0..MAX_MODULE_ATTEMPTS {
        let slots = (capacity as usize / size_of::<HMODULE>()).max(1);
        let mut buffer = vec![ptr::null_mut(); slots];
        let mut returned = 0u32;
        let buffer_bytes = slots * size_of::<HMODULE>();
        // SAFETY: the process handle is valid, `buffer` holds `slots` module
        // handles, and its byte length is `buffer_bytes`.
        let succeeded = unsafe {
            EnumProcessModulesEx(
                handle,
                buffer.as_mut_ptr(),
                buffer_bytes as u32,
                &mut returned,
                LIST_MODULES_ALL,
            )
        };
        if succeeded == 0 {
            return Err(last_error());
        }
        if returned as usize > buffer_bytes {
            capacity = returned;
            continue;
        }
        buffer.truncate(returned as usize / size_of::<HMODULE>());

        let mut modules = Vec::with_capacity(buffer.len());
        for module in buffer {
            modules.push(module_from_handle(handle, module, &mut path_buffer)?);
        }
        modules.sort_by(|left, right| {
            left.base
                .cmp(&right.base)
                .then_with(|| left.name.cmp(&right.name))
        });
        return Ok(modules);
    }

    Err(Error::new(
        ErrorKind::Other,
        None,
        "the module list kept changing while it was enumerated",
    ))
}

fn module_from_handle(
    handle: HANDLE,
    module: HMODULE,
    path_buffer: &mut [u16],
) -> Result<RawModule, Error> {
    // SAFETY: MODULEINFO is plain-old-data and zero is a valid initial value.
    let mut info: MODULEINFO = unsafe { zeroed() };
    // SAFETY: the process handle and module handle come from the same process.
    let succeeded =
        unsafe { GetModuleInformation(handle, module, &mut info, size_of::<MODULEINFO>() as u32) };
    if succeeded == 0 {
        return Err(module_error(last_error_code()));
    }

    // SAFETY: the process and module handles are valid; the buffer is writable
    // for `path_buffer.len()` UTF-16 code units.
    let length = unsafe {
        GetModuleFileNameExW(
            handle,
            module,
            path_buffer.as_mut_ptr(),
            path_buffer.len() as u32,
        )
    };
    if length == 0 {
        let code = last_error_code();
        return Err(if code == 0 {
            Error::malformed("GetModuleFileNameExW returned an empty module path")
        } else {
            module_error(code)
        });
    }
    if length as usize >= path_buffer.len() {
        return Err(Error::malformed(
            "GetModuleFileNameExW truncated a module path longer than 32767 UTF-16 code units",
        ));
    }
    let path = PathBuf::from(wide_to_os_string(&path_buffer[..length as usize]));

    let base = info.lpBaseOfDll as usize as u64;
    let size = u64::from(info.SizeOfImage);
    let mappings = if size == 0 {
        Vec::new()
    } else {
        vec![(base, base.saturating_add(size))]
    };
    Ok(RawModule {
        name: file_name(&path),
        path,
        base,
        size,
        mappings,
    })
}

pub(crate) fn enable_debug_privilege() -> Result<(), Error> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle and `token` is writable;
    // ownership of a returned token handle transfers to OwnedHandle.
    let opened = unsafe {
        OpenProcessToken(
            current_process(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened == 0 {
        return Err(last_error());
    }
    let token = OwnedHandle::new(token);

    // SAFETY: LUID is plain-old-data and zero is a valid initial value.
    let mut luid = unsafe { zeroed() };
    // SAFETY: SE_DEBUG_NAME is a static UTF-16 string and `luid` is writable.
    let found = unsafe { LookupPrivilegeValueW(ptr::null(), SE_DEBUG_NAME, &mut luid) };
    if found == 0 {
        return Err(last_error());
    }

    // SAFETY: TOKEN_PRIVILEGES is plain-old-data and zero is valid.
    let mut privileges: TOKEN_PRIVILEGES = unsafe { zeroed() };
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = luid;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    // SAFETY: the token handle is valid, `privileges` describes one entry, and
    // null previous-state pointers are allowed with a zero buffer length.
    let changed = unsafe {
        AdjustTokenPrivileges(
            token.as_handle(),
            0,
            &privileges,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if changed == 0 {
        return Err(last_error());
    }
    let code = last_error_code();
    if code == ERROR_NOT_ALL_ASSIGNED {
        return Err(win_error_with_kind(code, ErrorKind::PermissionDenied));
    }
    Ok(())
}
