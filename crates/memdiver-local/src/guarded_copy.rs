//! An i686 Windows copy of local memory that survives a fault.
//!
//! The direct reader's page check (`VirtualQuery`) is a system call; under
//! Wine the first one after a game frame costs tens of microseconds, and a
//! check that reads a few words pays it every time. This copy needs no page
//! check: it is one `rep movsb`, and a vectored exception handler, registered
//! first, turns an exception raised *at that one instruction* into a failed
//! copy (it moves the instruction pointer to the routine's failure exit,
//! where the routine returns 1). The instruction can only fault on memory, so
//! every code counts (an access violation, a guard page, an in-page error, a
//! misaligned-data report of a bus error, a stack overflow on the thread's
//! own last guard page), except a debugger's single step and breakpoint.
//! Every exception at any other address is passed on untouched.
//!
//! A read of a guard page clears the page's guard (the system does that when
//! it raises the exception); the handler sets it again, so a thread's stack
//! guard keeps working. Residual risk, not closable atomically: when another
//! thread frees that page and maps a new allocation there between the fault
//! and the handler's restore, the guard lands on the new allocation, whose
//! owner then takes a guard-page exception of its own.
//!
//! [`enable`] installs the handler once and proves it against memory whose
//! state is known (a no-access page, a guard page, a released range). The
//! handler is never removed: the caller enables it only in a module pinned
//! for the life of the process.

#![cfg(all(windows, target_arch = "x86"))]

use std::mem::MaybeUninit;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    STATUS_BREAKPOINT, STATUS_GUARD_PAGE_VIOLATION, STATUS_SINGLE_STEP,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
    EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery,
};

// The copy: `memdiver_local_guarded_copy(dest, source, len) -> u32` (cdecl),
// 0 when every byte was copied, 1 when the copy faulted. Only the `rep movsb`
// at `memdiver_local_guarded_copy_body` reads the source; the handler resumes
// a fault there at `memdiver_local_guarded_copy_fault` with the stack as the
// body left it (the two saved registers are still pushed).
std::arch::global_asm!(
    ".text",
    ".globl _memdiver_local_guarded_copy",
    ".globl _memdiver_local_guarded_copy_body",
    ".globl _memdiver_local_guarded_copy_fault",
    "_memdiver_local_guarded_copy:",
    "push esi",
    "push edi",
    "mov edi, [esp + 12]",
    "mov esi, [esp + 16]",
    "mov ecx, [esp + 20]",
    "cld",
    "_memdiver_local_guarded_copy_body:",
    "rep movsb",
    "xor eax, eax",
    "pop edi",
    "pop esi",
    "ret",
    "_memdiver_local_guarded_copy_fault:",
    "mov eax, 1",
    "pop edi",
    "pop esi",
    "ret",
);

unsafe extern "C" {
    fn memdiver_local_guarded_copy(dest: *mut u8, source: *const u8, len: usize) -> u32;
    /// The `rep movsb` (a label, never called).
    fn memdiver_local_guarded_copy_body();
    /// The failure exit (a label, never called).
    fn memdiver_local_guarded_copy_fault();
}

static ENABLED: OnceLock<Result<(), &'static str>> = OnceLock::new();
const PAGE: usize = 0x1000;

/// Installs and proves the handler once per process; later calls return the
/// first outcome.
///
/// # Errors
///
/// Why the handler could not be installed or proved. [`copy`] must not be
/// used after a failure.
pub(crate) fn enable() -> Result<(), &'static str> {
    *ENABLED.get_or_init(|| {
        // SAFETY: `on_fault` matches PVECTORED_EXCEPTION_HANDLER and
        // lives in this module, which the caller keeps loaded for the
        // life of the process (it is never unregistered).
        let handle = unsafe { AddVectoredExceptionHandler(1, Some(on_fault)) };
        if handle.is_null() {
            return Err("AddVectoredExceptionHandler failed");
        }
        probe()
    })
}

/// Copies `out.len()` bytes from `source` into `out`; `false` when the copy
/// faulted (then `out` holds a partial copy).
///
/// # Safety
///
/// [`enable`] must have succeeded. `source` may be any address; `out` must be
/// writable for `out.len()` bytes.
pub(crate) unsafe fn copy(source: usize, out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    // SAFETY: `out` is valid for `out.len()` writes. The routine reads only
    // `[source, source + len)`; a fault there returns 1 through the enabled
    // handler. The cdecl routine restores `esi`/`edi` on both exits and
    // leaves the direction flag clear.
    let result = unsafe {
        memdiver_local_guarded_copy(
            out.as_mut_ptr(),
            ptr::with_exposed_provenance::<u8>(source),
            out.len(),
        )
    };
    result == 0
}

unsafe extern "system" fn on_fault(pointers: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: the system passes valid exception pointers for the duration of
    // the call; null is checked.
    let Some(pointers) = (unsafe { pointers.as_ref() }) else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    // SAFETY: both records stay valid during the call, and only this thread
    // uses the context while its exception is dispatched.
    let (Some(record), Some(context)) = (unsafe {
        (
            pointers.ExceptionRecord.as_ref(),
            pointers.ContextRecord.as_mut(),
        )
    }) else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    let body = memdiver_local_guarded_copy_body as *const () as usize;
    if context.Eip as usize != body {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let code = record.ExceptionCode;
    if code == STATUS_SINGLE_STEP || code == STATUS_BREAKPOINT {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if code == STATUS_GUARD_PAGE_VIOLATION && record.NumberParameters >= 2 {
        if let Some(address) = record.ExceptionInformation.get(1) {
            restore_guard(*address);
        }
    }
    context.Eip = memdiver_local_guarded_copy_fault as *const () as usize as u32;
    EXCEPTION_CONTINUE_EXECUTION
}

fn restore_guard(address: usize) {
    let page = address & !(PAGE - 1);
    let Some(protection) = protection_of(page) else {
        return;
    };
    if protection & PAGE_GUARD != 0 {
        return;
    }
    let mut previous: PAGE_PROTECTION_FLAGS = 0;
    // SAFETY: changes only the protection of one committed page, adding the
    // guard the fault just cleared. The address is not dereferenced. See the
    // module docs for the unavoidable reallocation race.
    unsafe {
        VirtualProtect(
            ptr::with_exposed_provenance_mut::<c_void>(page),
            1,
            protection | PAGE_GUARD,
            &raw mut previous,
        );
    }
}

fn protection_of(address: usize) -> Option<PAGE_PROTECTION_FLAGS> {
    let mut info = MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
    // SAFETY: `info` is a writable exact-size out parameter; the address is
    // only a lookup key.
    let written = unsafe {
        VirtualQuery(
            ptr::with_exposed_provenance::<c_void>(address),
            info.as_mut_ptr(),
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if written < size_of::<MEMORY_BASIC_INFORMATION>() {
        return None;
    }
    // SAFETY: `VirtualQuery` reported a filled structure.
    let info = unsafe { info.assume_init() };
    (info.State == MEM_COMMIT).then_some(info.Protect)
}

fn probe() -> Result<(), &'static str> {
    // SAFETY: a fresh private allocation; nothing else knows the address.
    let base = unsafe {
        VirtualAlloc(
            ptr::null(),
            2 * PAGE,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    if base.is_null() {
        return Err("VirtualAlloc of the probe pages failed");
    }
    let start = base as usize;
    let outcome = probe_pages(start);
    // SAFETY: releases the allocation made above and used by nobody else.
    let released = unsafe { VirtualFree(base, 0, MEM_RELEASE) } != 0;
    outcome?;
    if !released {
        return Err("VirtualFree of the probe pages failed");
    }
    let mut word = [0_u8; 4];
    // SAFETY: the handler is registered and the released range faults. If
    // another thread remaps the range first, the copy succeeds and the probe
    // fails closed.
    if unsafe { copy(start, &mut word) } {
        return Err("a copy from released memory did not fault");
    }
    Ok(())
}

fn probe_pages(start: usize) -> Result<(), &'static str> {
    let second = start + PAGE;
    let pattern: [u8; 16] = *b"memdiver-local!!";
    // SAFETY: the first page is private to this probe and 16 bytes fit in it.
    unsafe {
        ptr::copy_nonoverlapping(
            pattern.as_ptr(),
            ptr::with_exposed_provenance_mut::<u8>(start),
            16,
        );
    }
    let mut copied = [0_u8; 16];
    // SAFETY: the handler is registered and this range is readable.
    if !unsafe { copy(start, &mut copied) } || copied != pattern {
        return Err("a copy from a readable page failed or differed");
    }
    protect(second, PAGE_NOACCESS)?;
    let mut word = [0_u8; 4];
    // SAFETY: the handler is registered and the second page faults.
    if unsafe { copy(second, &mut word) } {
        return Err("a copy from a no-access page did not fault");
    }
    let mut spanning = [0_u8; 8];
    // SAFETY: as above; the copy crosses into the no-access page.
    if unsafe { copy(second - 4, &mut spanning) } {
        return Err("a copy into a no-access page did not fault");
    }
    protect(second, PAGE_READWRITE | PAGE_GUARD)?;
    // SAFETY: as above; the guard page faults once.
    if unsafe { copy(second, &mut word) } {
        return Err("a copy from a guard page did not fault");
    }
    match protection_of(second) {
        Some(protection) if protection & PAGE_GUARD != 0 => Ok(()),
        Some(_) => Err("the guard page lost its guard after the fault"),
        None => Err("the guard page lost its guard after the fault"),
    }
}

fn protect(page: usize, protection: PAGE_PROTECTION_FLAGS) -> Result<(), &'static str> {
    let mut previous: PAGE_PROTECTION_FLAGS = 0;
    // SAFETY: changes protection only inside this probe's private allocation.
    let changed = unsafe {
        VirtualProtect(
            ptr::with_exposed_provenance_mut::<c_void>(page),
            1,
            protection,
            &raw mut previous,
        )
    };
    if changed == 0 {
        return Err("VirtualProtect of a probe page failed");
    }
    Ok(())
}

use std::ffi::c_void;
