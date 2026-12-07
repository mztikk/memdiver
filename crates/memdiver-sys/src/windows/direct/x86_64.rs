//! Native x86_64 Windows syscall entry.

use std::arch::global_asm;

// The extra seventh Rust argument is the SSN. The stub shifts the six native
// arguments into the Windows x64 syscall registers and stack slots.
global_asm!(
    ".text",
    ".globl memdiver_raw_syscall6",
    ".p2align 4",
    "memdiver_raw_syscall6:",
    "mov r10, rdx",
    "mov rdx, r8",
    "mov r8, r9",
    "mov r9, qword ptr [rsp + 0x28]",
    "mov rax, qword ptr [rsp + 0x30]",
    "mov qword ptr [rsp + 0x28], rax",
    "mov rax, qword ptr [rsp + 0x38]",
    "mov qword ptr [rsp + 0x30], rax",
    "mov eax, ecx",
    "syscall",
    "ret",
    ".globl memdiver_raw_time_canary",
    ".p2align 4",
    "memdiver_raw_time_canary:",
    "mov r10, rdx",
    "mov eax, ecx",
    "mov rdi, -1",
    "xor esi, esi",
    "xor edx, edx",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "syscall",
    "ret",
);

unsafe extern "system" {
    fn memdiver_raw_syscall6(
        ssn: u32,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
        a6: usize,
    ) -> i32;
    fn memdiver_raw_time_canary(ssn: u32, output: *mut i64) -> i32;
}

/// Invokes the static stub. Every pointer in `args` must satisfy the called Nt
/// operation's input or output contract.
pub(super) unsafe fn invoke(ssn: u32, args: [usize; 6]) -> i32 {
    // SAFETY: the caller upholds each operation's pointer contract. The assembly
    // stub preserves the Windows x64 ABI and only rearranges argument registers
    // and its own incoming stack argument slots.
    unsafe { memdiver_raw_syscall6(ssn, args[0], args[1], args[2], args[3], args[4], args[5]) }
}

/// Executes the safe NtQuerySystemTime canary.
pub(super) unsafe fn time_canary(ssn: u32, output: *mut i64) -> i32 {
    // SAFETY: `output` is valid for one i64. On Linux, SSN 0x5a is chmod; the
    // stub sets RDI to -1 and RSI to zero so an unintercepted call fails safely.
    unsafe { memdiver_raw_time_canary(ssn, output) }
}
