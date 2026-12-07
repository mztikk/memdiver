//! Wine i686 syscall entry through a short-lived x64 compatibility transition.
//!
//! Wine's 32-bit syscall dispatcher is userland, but its Syscall User Dispatch
//! handler accepts an x64 `syscall` frame. The static stub switches to code
//! segment 0x33, uses an aligned 64-bit stack, and returns through segment 0x23.
//!
//! The x64 stack argument slots the kernel reads (`[rsp+0x28]`, `[rsp+0x30]`)
//! lie just past the end of `Control::stack`, on top of `args[2]` and `args[3]`.
//! That is sound only because the stub loads every argument into its register
//! before writing those slots; keep that order.
use std::arch::global_asm;
use std::mem::offset_of;

#[repr(C, align(16))]
struct Control {
    stack: [u64; 16],
    ssn: u64,
    saved_esp: u64,
    stack_top: u64,
    args: [u64; 6],
}

impl Control {
    fn new(ssn: u32, args: [usize; 6]) -> Self {
        Self {
            stack: [0; 16],
            ssn: u64::from(ssn),
            saved_esp: 0,
            stack_top: 0,
            args: args.map(|argument| {
                // The 32-bit all-ones value is NtCurrentProcess here. Non-empty
                // memory ranges cannot use the top address, so sign-extension
                // cannot confuse it with a valid buffer or region pointer.
                if argument == usize::MAX {
                    u64::MAX
                } else {
                    argument as u64
                }
            }),
        }
    }
}
const _: () = {
    assert!(offset_of!(Control, stack) == 0);
    assert!(offset_of!(Control, stack_top) % 16 == 0);
    assert!(offset_of!(Control, args) % 8 == 0);
};

global_asm!(
    ".text",
    ".code32",
    ".globl _memdiver_x86_raw_syscall@4",
    ".p2align 4",
    "_memdiver_x86_raw_syscall@4:",
    "push edi",
    "push esi",
    "mov eax, dword ptr [esp + 12]",
    "mov dword ptr [eax + {saved_esp}], esp",
    "mov edx, offset memdiver_x86_enter64",
    "push 0x33",
    "push edx",
    "retf",
    ".code64",
    ".p2align 4",
    "memdiver_x86_enter64:",
    "mov r12, rax",
    "mov rsp, qword ptr [r12 + {stack_top}]",
    "mov r10, qword ptr [r12 + {args} + 0]",
    "mov rdx, qword ptr [r12 + {args} + 8]",
    "mov r8, qword ptr [r12 + {args} + 16]",
    "mov r9, qword ptr [r12 + {args} + 24]",
    "mov rax, qword ptr [r12 + {args} + 32]",
    "mov qword ptr [rsp + 0x28], rax",
    "mov rax, qword ptr [r12 + {args} + 40]",
    "mov qword ptr [rsp + 0x30], rax",
    "mov eax, dword ptr [r12 + {ssn}]",
    "mov rdi, -1",
    "xor esi, esi",
    "syscall",
    "mov qword ptr [r12 + {ssn}], rax",
    "mov rsp, qword ptr [r12 + {stack_top}]",
    "mov rdx, r12",
    "push 0x23",
    "mov rax, offset memdiver_x86_return32",
    "push rax",
    "retfq",
    ".code32",
    ".p2align 4",
    "memdiver_x86_return32:",
    "mov eax, dword ptr [edx + {ssn}]",
    "mov esp, dword ptr [edx + {saved_esp}]",
    "pop esi",
    "pop edi",
    "ret 4",
    saved_esp = const offset_of!(Control, saved_esp),
    stack_top = const offset_of!(Control, stack_top),
    args = const offset_of!(Control, args),
    ssn = const offset_of!(Control, ssn),
);

unsafe extern "system" {
    fn memdiver_x86_raw_syscall(control: *mut Control) -> i32;
}

pub(super) unsafe fn invoke(ssn: u32, args: [usize; 6]) -> i32 {
    let mut control = Control::new(ssn, args);
    // Taken after the value has its final address: a pointer computed inside
    // `Control::new` would be stale if the value were copied on return.
    control.stack_top = control.stack.as_mut_ptr_range().end as u64;
    // SAFETY: `control` remains alive and 16-byte aligned until the stdcall
    // returns. Its stack has room for the far return, and the static assembly
    // restores the 32-bit ESP, EDI and ESI before `ret 4`.
    unsafe { memdiver_x86_raw_syscall(&raw mut control) }
}

/// Executes the safe NtQuerySystemTime canary through the x64 transition.
pub(super) unsafe fn time_canary(ssn: u32, output: *mut i64) -> i32 {
    // SAFETY: `output` is valid for one i64. The x64 stub sets RDI to -1 and RSI
    // to zero, so Linux SSN 0x5a (chmod) fails safely if Wine did not intercept it.
    unsafe { invoke(ssn, [output as usize, 0, 0, 0, 0, 0]) }
}
