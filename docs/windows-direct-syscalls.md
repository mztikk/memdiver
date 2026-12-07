# Windows direct syscalls: feasibility, Wine, and i686

Status: implemented for x86_64 Windows and i686 Wine behind the default-off
`windows-direct-syscalls` feature. Both Wine suites exercise the raw backend;
native Windows remains a CI target. Native 32-bit Windows and WOW64 fail closed.

Scope: an optional `memdiver-sys` Windows backend that issues raw Windows
system calls instead of calling the Win32/ntdll wrappers. The goal is to bypass
user-mode hooks placed on `kernel32.dll`, `psapi.dll`, `advapi32.dll`, or
`ntdll.dll` while keeping the existing `ProcessHandle` contract and remaining
usable under Wine.

Related rules:

- `AGENTS.md` (workspace invariants, unsafe policy, testing, gates).
- `.dsh/skills/memdiver-platform-backends/SKILL.md` (platform contract, matrix,
  unsupported-operation rule, gate commands).
- `Justfile` and `.github/workflows/ci.yml` (`--all-features` gates).

## Verdict

| Caller environment | Raw Windows syscalls? | Notes |
|---|---|---|
| x86_64 native Windows | Yes | `syscall` with dynamically resolved SSNs. |
| x86_64 Wine 11.5+ on Linux | Yes | Wine traps `syscall` with Syscall User Dispatch and emulates it. |
| x86 native 32-bit Windows OS | Yes, separate backend | `sysenter`/`int 0x2e`; only on a 32-bit kernel; `KiFastSystemCallRet` remains hookable. |
| x86 WOW64 (32-bit process on x64 Windows) | Unsupported | Heaven's Gate could reach x64 `syscall`, but only the Wine path is implemented and tested. |
| x86 Wine/WoW64 | Yes, via x64 transition | A static Heaven's Gate stub switches to segment 0x33, issues x64 syscalls, and returns through segment 0x23. |
| ARM64 Windows | Not in scope | Needs `svc` and a separate SSN layout; not investigated. |

The probe evidence below is from Wine 11.23 on an x86_64 Linux host. Native
Windows and native 32-bit Windows were not available for this investigation;
those rows are ABI/design analysis, not executed here.

A literal "no ntdll/kernel32 calls anywhere" build is not achievable with
`std`: heap allocation, threads, synchronization, file I/O, and Rust runtime
setup still use Win32/ntdll. The feature can cover the process and memory
operations; it cannot remove the entire import surface without a `no_std`
rewrite and a custom allocator.

A 64-bit caller using x64 direct syscalls can operate on 32-bit targets.
`NtReadVirtualMemory`, `NtQueryVirtualMemory`, `NtProtectVirtualMemory`, and
the region-based module scan are handle-based and do not require the caller and
target to share a bitness. An i686 caller backend is only needed when the
calling process itself must be 32-bit.

## Decisions

The implementation supports x86_64 Windows and i686 Wine with the same strict
canary and no-fallback policy. SSNs are read from validated loaded-ntdll
instruction prefixes. Native 32-bit Windows and WOW64 are outside the supported
backend.

| ID | Decision | Status |
|---|---|---|
| D1 | Implement the x86_64 direct-syscall backend first. | implemented |
| D2 | Build an i686-Wine backend through the x64 SUD frame rather than raw 32-bit entries. | implemented |
| D3 | Do not add a native-32-bit-Windows or WOW64 backend without a real caller target. | accepted |
| D4 | Use a narrowly scoped, static Heaven's Gate transition only for i686 Wine; never call Wine's internal dispatcher. | implemented |
| D5 | Use the `NtQueryVirtualMemory` image-region scan for module enumeration, with exact mappings and documented semantics. | implemented |
| D6 | Strict mode fails closed; x86_64 and i686 Wine gates enable the feature. | implemented |
| D7 | Direct file I/O for export resolution remains a separate phase and a documented exception. | accepted |

## Current backend and contract

The Windows backend in `crates/memdiver-sys/src/windows.rs` is built on:

- `OpenProcess`, `CloseHandle`
- `ReadProcessMemory`, `WriteProcessMemory`
- `VirtualQueryEx`, `VirtualProtectEx`
- `VirtualAllocEx`, `VirtualFreeEx`, `VirtualAlloc`, `VirtualFree`,
  `VirtualProtect`, `VirtualQuery`
- `WaitForSingleObject`
- `GetProcessTimes`, `IsWow64Process2`, `IsWow64Process`,
  `QueryFullProcessImageNameW`
- `CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`
- `EnumProcessModulesEx`, `GetModuleInformation`, `GetModuleFileNameExW`
- `GetSystemInfo`
- `OpenProcessToken`, `LookupPrivilegeValueW`, `AdjustTokenPrivileges`

`crates/memdiver-local/src/platform.rs` additionally calls
`ReadProcessMemory`/`WriteProcessMemory` for current-process reads and writes,
and `VirtualQuery` for its direct-reader cache. The i686 guarded copy installs a
vectored exception handler in `crates/memdiver-local/src/guarded_copy.rs`.

The feature must preserve the `ProcessHandle` contract from the platform skill:

- The kernel `HANDLE` pins the process; every query uses that handle.
- `read`/`write` return the actual transfer count. Short transfers are the safe
  layer's `PartialRead`/`PartialWrite` decision, not the sys layer's.
- `Error` keeps an `ErrorKind` and the raw OS code. `Error::transferred` keeps a
  prefix copied by a failed Windows transfer.
- `write_code` keeps write and protection-restore failures separate, restores
  every page on every path, and preserves the exact previous raw page
  protection.
- `RawRegion` reports committed regions only; `RawModule.mappings` carries the
  exact half-open mappings.
- Module export resolution stays in `memdiver-core`/`memdiver-image`, not in
  `memdiver-sys`. The sys layer supplies module paths and memory access only.
- `enable_debug_privilege` stays opt-in and never runs automatically.

`memdiver-sys` is the only place where the raw stubs may live. `memdiver-core`
and the façade remain `forbid(unsafe_code)`. The feature must be forwarded
through `memdiver-local`, `memdiver-core`, and `memdiver`; otherwise the
in-process `memdiver-local` paths remain hookable.

## x86_64 direct syscalls

### ABI

Windows x64 syscall ABI:

- `EAX` = system service number.
- `R10`, `RDX`, `R8`, `R9` = arguments 1-4.
- Arguments 5 and 6 at `[RSP+0x28]` and `[RSP+0x30]`.
- Return status in `RAX` (`NTSTATUS`).
- `syscall` clobbers `RCX` and `R11`.

A naked stub can expose the usual Windows x64 function signature and move the
arguments into the syscall registers. The stub must be static assembly, not
runtime-generated executable memory, so Arbitrary Code Guard and similar
mitigations do not block it and no W+X allocation is needed.

### SSN resolution

SSNs are undocumented and vary by Windows build. Do not hardcode them. Resolve
them at startup from the loaded or on-disk ntdll:

- Standard x64 ntdll stubs begin with `4C 8B D1 B8 <u32 little-endian SSN>`
  (`mov r10, rcx; mov eax, imm32`).
- Wine's x64 ntdll uses the same pattern. Observed examples: `NtClose` 0x0f,
  `NtReadVirtualMemory` 0x3f, `NtQuerySystemTime` 0x5a,
  `NtQueryInformationProcess` 0x19.

`GetProcAddress(ntdll, "Nt...")` plus stub-byte validation is the smallest
implementation. It does not parse PE files and respects the skill's rule that
PE parsing lives in `memdiver-image`/`memdiver-core`. It does trust the loaded
ntdll: a userland hook that rewrites the stub bytes can defeat it. A hook that
preserves the `4C 8B D1 B8` pattern but changes the SSN is the dangerous case.

An on-disk ntdll gives a source that userland hooks cannot patch. Parsing its
export table and stubs is PE parsing, which the platform skill says belongs to
`memdiver-image`/`memdiver-core`, not `memdiver-sys`. Options:

1. Bootstrap SSNs with `GetProcAddress` + stub validation (no PE parsing).
2. Resolve the table in `memdiver-core` using `memdiver-image` from a bounded
   ntdll file read, then hand the table to `memdiver-sys`.
3. Get explicit owner approval for a minimal, narrowly scoped ntdll export
   scanner in `memdiver-sys`.

The table must be initialized once before any handle is opened and cached in a
`OnceLock` or equivalent. No allocation on the read/write hot path.

### Operation mapping

| Current Win32 call | Direct replacement | Important detail |
|---|---|---|
| `OpenProcess` | `NtOpenProcess` | `OBJECT_ATTRIBUTES` + `CLIENT_ID`; read-only access mask. |
| `CloseHandle` | `NtClose` | `OwnedHandle::Drop`; resolve the SSN before opening handles. |
| `ReadProcessMemory` | `NtReadVirtualMemory` | `STATUS_PARTIAL_COPY`; preserve `NumberOfBytesRead`. |
| `WriteProcessMemory` | `NtWriteVirtualMemory` | Preserve `NumberOfBytesWritten`. |
| `VirtualQueryEx` | `NtQueryVirtualMemory(MemoryBasicInformation)` | End-of-address-space status handling. |
| `VirtualProtectEx` | `NtProtectVirtualMemory` | Per-page old protection for `write_code`; restore raw flags. |
| `VirtualAllocEx`/`VirtualFreeEx` | `NtAllocateVirtualMemory`/`NtFreeVirtualMemory` | Exact-hint comparison still applies. |
| Local `VirtualAlloc`/`VirtualFree`/`VirtualProtect`/`VirtualQuery` | Same with `NtCurrentProcess` | Includes `memdiver-local` paths. |
| `WaitForSingleObject` | `NtWaitForSingleObject` | `STATUS_TIMEOUT` means alive/not exited. |
| `GetProcessTimes` | `NtQueryInformationProcess(ProcessTimes)` | Creation time identity. |
| `IsWow64Process2`/`IsWow64Process` | `NtQueryInformationProcess(ProcessWow64Information)` | Enough for 32/64 pointer width on an x64 host. |
| `QueryFullProcessImageNameW` | `NtQueryInformationProcess(ProcessImageFileNameWin32)` | Returns a `UNICODE_STRING`; grow the buffer. |
| Toolhelp process list | `NtQuerySystemInformation(SystemProcessInformation)` | Linked records; grow on `STATUS_INFO_LENGTH_MISMATCH`. |
| `GetSystemInfo` | `NtQuerySystemInformation(SystemBasicInformation)` | Page size, allocation granularity, user range. |
| `OpenProcessToken`/`AdjustTokenPrivileges` | `NtOpenProcessToken`/`NtAdjustPrivilegesToken` | `SE_DEBUG_PRIVILEGE` LUID is 20 (`winnt.h`). |
| `LookupPrivilegeValueW` | None | Hardcode LUID 20, or accept one userland lookup. |
| `EnumProcessModulesEx` + `GetModuleInformation` + `GetModuleFileNameExW` | `NtQueryVirtualMemory` region scan | See below; no direct module-list syscall exists. |
| `File::open`/read for exports | `NtCreateFile`/`NtReadFile` | Extra phase; otherwise `std::fs` remains hookable. |

`NtQuerySystemInformation(SystemProcessInformation)` returns a linked list of
variable-length records. Parse with bounds checks: validate `NextEntryOffset`,
never panic on a zero or wrapping offset, read the image-name `UNICODE_STRING`
only within the returned buffer, and retry with a larger buffer on
`STATUS_INFO_LENGTH_MISMATCH`. The process creation time is available in the
record; opening each process for `ProcessImageFileNameWin32` preserves the
current image-path behavior.

`NtQueryInformationProcess(ProcessImageFileNameWin32)` is an undocumented native
information class (43). It is expected to be available on the Windows versions
this library already requires; verify it in Windows CI. Fall back to
`ProcessImageFileName` plus path conversion if it fails, or return a classified
error.

### Module enumeration

There is no syscall that returns a loaded-module list. Two approaches:

1. **PEB/Ldr walk**: `NtQueryInformationProcess(ProcessBasicInformation)` gives
   the PEB; read `PEB.Ldr` and `InLoadOrderModuleList` with
   `NtReadVirtualMemory`. Needs both 32-bit and 64-bit PEB/Ldr layouts and NT
   path conversion. Highest fragility.
2. **Image-region scan**: walk `NtQueryVirtualMemory(MemoryBasicInformation)`,
   keep committed `MEM_IMAGE` regions, group by `AllocationBase`, and query
   `MemoryMappedFilenameInformation` for the path. This was exercised under
   Wine: 42 image regions, all with paths, e.g.
   `\??\C:\windows\system32\ucrtbase.dll`. It avoids PEB layouts and works
   across target bitness.

The region scan has semantic differences: it reports image mappings rather than
loader entries, so manually mapped images may appear and the size is derived
from the mapped span. Those differences must be documented and tested.
`RawModule.mappings` should contain the exact image-region ranges, not a single
fabricated span.

Path conversion is required. Under Wine the paths were `\??\C:\...`; strip the
`\??\` prefix. Native Windows often reports
`\Device\HarddiskVolumeN\...`; converting that needs a drive map built with
`NtQuerySymbolicLinkObject`, or an explicitly documented limitation. If direct
file I/O is used, the NT path can be passed to `NtCreateFile`; the public
`Module::path` still needs a normal Win32 path.

### Error, partial-transfer, and `write_code` rules

Direct syscalls return `NTSTATUS`, not `GetLastError`. The public
`Error::raw_code` contract currently says "a `GetLastError` code on Windows", so
the direct backend must translate statuses to Win32 codes (via
`RtlNtStatusToDosError` or a bounded table) or change the contract with an
explicit API decision. The translation must preserve at least:

- `STATUS_ACCESS_DENIED` -> `ERROR_ACCESS_DENIED`
- `STATUS_INVALID_HANDLE` -> `ERROR_INVALID_HANDLE`
- `STATUS_INVALID_PARAMETER` -> `ERROR_INVALID_PARAMETER`
- `STATUS_INVALID_ADDRESS` / `STATUS_ACCESS_VIOLATION` / `STATUS_PARTIAL_COPY`
  -> `ERROR_INVALID_ADDRESS` / `ERROR_NOACCESS` / `ERROR_PARTIAL_COPY`
- `STATUS_INFO_LENGTH_MISMATCH` -> `ERROR_INSUFFICIENT_BUFFER`
- `STATUS_NOT_FOUND` / object-name statuses -> `ERROR_NOT_FOUND` and file statuses
- `STATUS_PROCESS_IS_TERMINATING` -> the process-exited classification
- `STATUS_TIMEOUT` -> the wait-timeout path
- `STATUS_NOT_ALL_ASSIGNED` -> `ERROR_NOT_ALL_ASSIGNED` for privilege changes

`NtReadVirtualMemory` and `NtWriteVirtualMemory` can report a partial copy with a
byte count. `Error::transferred` must be populated exactly as the current
`ReadProcessMemory`/`WriteProcessMemory` path does. The current Wine-specific
recovery in `read` (when `ERROR_PARTIAL_COPY` reports zero bytes, query the
readable region prefix and retry a shorter request) must be ported using
`NtQueryVirtualMemory` + `NtReadVirtualMemory`.

`write_code` must protect each page individually with
`PAGE_EXECUTE_READWRITE`, remember the exact raw `PAGE_PROTECTION_FLAGS`, write,
and restore every page on every exit path. `NtProtectVirtualMemory` returns the
previous protection for the requested range; a multi-page range still needs the
same per-page loop. The composite `CodeWriteError` behavior must not be flattened
into a single error.

## Wine

### Syscall User Dispatch

Wine 11.5 (March 2026) added Syscall User Dispatch on Linux. The Wine commit is
`cbb9906d75346c9ca9be8ac0b3ddb06d9d48824d`; the feature is also described in the
Wine 11.5 release announcement. It requires Linux 5.11 or newer and
`PR_SET_SYSCALL_USER_DISPATCH`; seccomp/container policy can still make Wine fail
to enable it. Wine bug 48291 is the compatibility issue that SUD addresses:
before 11.5, applications issuing the x86_64 `syscall` instruction crashed
because no emulation was available. The probes below used Wine 11.23. The
verified path is Wine on Linux; Wine on macOS has a different syscall layer and
is not covered.

Wine's x64 ntdll stubs use the normal Windows shape, so resolving SSNs from
Wine's ntdll yields the numbers Wine's dispatcher expects. Do not use native
Windows SSNs from a separate table unless they are checked against the loaded
Wine ntdll.

### Probes

Throwaway Win64 probes were built with `x86_64-w64-mingw32-gcc`, run in a fresh
Wine prefix under Wine 11.23 on Linux 7.3.7. SSNs were read from the loaded
ntdll stubs (`GetProcAddress` followed by the `mov eax, imm32` bytes), and a
naked x64 wrapper moved arguments into `R10`/`RDX`/`R8`/`R9` plus the stack
slots for arguments 5 and 6. The timing probe used `QueryPerformanceCounter`
over 200,000 calls. The 32-bit control probe used an i686 PE executing
`int 0x80` with Linux syscall 20 (`getpid`), and a native i386 Linux binary as
the control. Results:

| Probe | Result |
|---|---|
| `NtQuerySystemTime` raw vs direct ntdll | Both succeed and return the same 100 ns value. |
| `NtReadVirtualMemory` on self | Succeeds; 32/32 bytes. |
| `NtQueryVirtualMemory(MemoryBasicInformation)` | Succeeds; walks regions; 42 `MEM_IMAGE` regions, all with `\??\C:\...` paths. |
| `NtQuerySystemInformation(SystemProcessInformation)` | `STATUS_INFO_LENGTH_MISMATCH` with 4 KiB; growth/retry is required. The retry was not exercised to completion in this probe. |
| `NtQueryInformationProcess(ProcessImageFileNameWin32)` | Succeeds; 90-byte `UNICODE_STRING` returned. |
| `NtProtectVirtualMemory` | Succeeds; returns the old protection. |
| `NtAllocateVirtualMemory` / `NtFreeVirtualMemory` | Succeed. |
| `NtOpenProcess` | Succeeds. |
| `NtWaitForSingleObject` | Dispatched; `STATUS_ACCESS_DENIED` because the probe handle lacked `SYNCHRONIZE`. |
| Partial read across `PAGE_NOACCESS` | `STATUS_PARTIAL_COPY` with `NumberOfBytesRead = 0`, same as `ReadProcessMemory`; the current recovery path is still needed. |

The `NtWaitForSingleObject` access-denied result is a handle-rights result, not a
dispatcher gap.

### Performance

Wine 11.23, 200k iterations, 64-bit probe:

| Operation | ntdll call | raw syscall | Ratio |
|---|---:|---:|---:|
| `NtQuerySystemTime` | 44.3 ns | 743.5 ns | 16.8x |
| 8-byte `NtReadVirtualMemory` on self | 53.3 ns | 756.9 ns | 14.2x |

Raw syscalls are correct under Wine but pay a SIGSYS/dispatch round trip. For
large scans the copy dominates; for small reads and pointer chains the overhead
is significant. `memdiver-local`'s direct reader avoids a syscall per read and
remains the right hot-loop path. A Wine fast-path that uses ntdll instead of raw
syscalls is a policy choice, not a stealth win; if used, it must be explicit.

### Fail-closed startup check

Wine 11.5+ and Linux 5.11+ are necessary but not sufficient, because the `prctl`
can fail. Never execute a raw Windows SSN before a canary succeeds, or an old
Wine/kernel will interpret the SSN as a Linux syscall number.

Recommended canary:

1. Ensure the thread's SUD state is the one Wine configured.
2. Issue a harmless raw syscall whose Linux fallback is safe and detectable, for
   example `NtQuerySystemTime` (x64 SSN 0x5a) with invalid Linux argument
   registers so an unintercepted call becomes a failing Linux `chmod`, not a
   successful operation.
3. Require `STATUS_SUCCESS`, a plausible timestamp, and agreement with the
   normal ntdll query.
4. Cache success/failure. On failure, strict mode returns
   `ErrorKind::Unsupported` before any handle is opened; compatibility mode may
   use the normal backend, but the feature is then no longer "only".

Do not rely on `wine_get_version` alone. It does not prove that SUD is active.

### Wine 32-bit

This is covered in the i686 section. In summary: Wine's i386 ntdll uses a
userland dispatcher, and SUD traps the 32-bit `int 0x80` and `sysenter` entries
as well. The observed 32-bit Wine crash is consistent with the kernel trap plus
Wine's SIGSYS handler failing to emulate a 32-bit compatibility frame, not a
pass-through Linux syscall.

## i686

### Native 32-bit Windows (32-bit kernel)

This is the only environment with a straightforward 32-bit raw syscall path.

Windows x86 uses:

- `EAX` = SSN.
- Arguments on the stack.
- `EDX` = pointer to the stacked arguments (for the `sysenter` path).
- `sysenter`, or the older `int 0x2e`.

The ntdll shapes are approximately:

```asm
; KiFastSystemCall
mov edx, esp
sysenter

; KiFastSystemCallRet
ret

; KiIntSystemCall
lea edx, [esp+8]
int 0x2e
ret
```

A direct `sysenter` call can set `EAX` to the SSN, put the arguments on the
stack, set `EDX = ESP`, and execute `sysenter`. The kernel returns to
`SystemCallReturn` (`KiFastSystemCallRet`), which executes `ret` against the
top of the user stack. The caller can place its own return address at the top of
that stack, but `KiFastSystemCallRet` still executes; the claim that the kernel
reads the user EIP directly from `[EDX]` and bypasses `KiFastSystemCallRet` was
not confirmed by the Windows syscall documentation examined here. That return
stub is in ntdll and can be hooked. `int 0x2e` may return via `iret` to the
instruction after the interrupt, depending on the build, and must be verified on
the target Windows version.

Consequences:

- This path exists only on a real 32-bit Windows kernel.
- It is not usable from WOW64 on a 64-bit kernel.
- The repo's i686 tests run under Wine, not a 32-bit Windows OS, so they cannot
  validate it.
- It needs its own 32-bit SSN resolver and its own return-stub handling.
- If it is implemented, it should be a separate feature/backend, not folded into
  the x64 `syscall` backend.

### WOW64 (32-bit process on x64 Windows)

Microsoft documents that 32-bit binaries making system calls are rebuilt to use
a custom calling sequence, intercepted entirely in user mode by WOW64; it
transitions to native 64-bit mode and performs the native syscall. This is not
the 32-bit `sysenter` path.

`sysenter` on a 64-bit Windows kernel is reported to be unavailable because the
`IA32_SYSENTER_CS` MSR is zero, causing a general-protection fault. That is
community evidence, not something this investigation could test on a native
Windows machine. The supported 32-bit WOW64 transition uses the TEB's
`WOW32Reserved`/`fs:[0xC0]` path, which is userland and therefore hookable.

The standard bypass is **Heaven's Gate**: far-return to 64-bit code segment 0x33,
switch to a 64-bit stack, execute an x64 `syscall` with x64 SSNs, then far-return
to 32-bit. It is a known WOW64 technique and is specifically detected by
anti-cheat. It is not a general-purpose library backend.

### Wine i686

Wine 11.23 i386 ntdll stubs are userland dispatchers, not raw syscalls. Observed
bytes:

- `NtClose`: `mov eax, 0xf; mov edx, 0x1000e394; call edx; ret 4`
- `NtQueryInformationProcess`: `mov eax, 0x19; call dword ptr fs:[0xc0]; ret 0x14`

`fs:[0xc0]` was observed at a normal ntdll code address (e.g. `0x7b788000`), not
as a raw entry point. The i386 and x64 Wine ntdll stub tables carry identical
SSNs for the sampled functions (`NtClose` 0x0f, `NtQueryInformationProcess` 0x19,
`NtReadVirtualMemory` 0x3f, `NtQuerySystemTime` 0x5a), which suggests a shared
dispatch table but does not prove a supported 32-bit-raw path.

Raw 32-bit `int 0x80` from a Wine 32-bit PE faulted; a native 32-bit Linux
binary's `int 0x80` worked on the same host. The kernel side explains it:

- `do_int80_emulation` calls `syscall_enter_from_user_mode_work`
  (`arch/x86/entry/syscall_32.c`).
- `do_SYSENTER_32` calls `do_fast_syscall_32`, which reaches the same
  `syscall_enter_from_user_mode_work` path.
- That path calls `syscall_trace_enter`, which checks
  `SYSCALL_WORK_SYSCALL_USER_DISPATCH` and calls `syscall_user_dispatch`
  (`include/linux/entry-common.h`).

So SUD traps the 32-bit `int 0x80` and `sysenter` entries as well. The observed
crash is consistent with Wine's SIGSYS handler receiving a compatibility frame
it does not reconstruct correctly, preserving `EAX` (the Windows SSN), and
resuming at a garbage EIP. Therefore:

- Raw 32-bit `int 0x80` did not work under Wine 11.23. `sysenter` was not
  separately probed, but it reaches the same SUD-trapped compatibility entry,
  so it is not a workaround.
- Neither instruction reaches the Linux syscall table directly while SUD is
  enabled; both hit the shared entry path before dispatch.
- A raw `syscall` opcode is invalid in 32-bit mode.
- Calling Wine's `fs:[0xc0]`/dispatcher directly bypasses the PE `Nt*` export but
  remains Wine userland, undocumented, version-specific, and hookable. It is not
  a direct syscall.

Heaven's Gate is the implemented Wine path: a 32-bit guest far-returns to
segment 0x33, switches to an aligned 64-bit stack, executes the x64 `syscall`,
and far-returns through segment 0x23. The stub is static, per-call state is on
its own stack, `EDI`/`ESI` are preserved for the i686 ABI, and the
`NtCurrentProcess` pseudo-handle is sign-extended to x64. NT output structures
and `SIZE_T` fields use explicit x64 layouts. Wine's canary proves the frame
before any process handle is opened. The technique remains anti-cheat
detectable and is not a stealth guarantee.

## Implemented feature

`windows-direct-syscalls` supports x86_64 Windows and i686 Wine. No native
32-bit or WOW64 backend is provided. It is default off and additive. On Linux
it is a no-op: no platform behavior changes and no `Unsupported` result is
introduced for operations that already work.

The backend is strict and fails closed:

- x86_64 native Windows: direct if the canary and SSN resolution succeed.
- x86_64 Wine 11.5+ with SUD: direct if the canary succeeds.
- i686 Wine 11.5+ with SUD: direct through the x64 transition if the canary succeeds.
- Native 32-bit Windows, WOW64, old Wine, failed canary:
  `ErrorKind::Unsupported`.
- There is no compatibility fallback in this feature; the default build remains
  the explicit standard-backend choice.

The backend must be selected once, before any handle is opened, and must not
switch mid-handle. Handles opened by one backend must be closed by the same
backend's close path (both `CloseHandle` and `NtClose` can close kernel handles,
but the invariant should be explicit).

Implementation shape:

- `crates/memdiver-sys/src/windows/direct.rs` with the shared wrappers,
  `direct/x86_64.rs` for the native stub, and `direct/x86.rs` for the Wine
  transition, SSN table, and explicit x64 NT layouts.
- Keep the existing `windows.rs` public functions and select the backend with
  `#[cfg(feature = ...)]`.
- Resolve SSNs with `GetProcAddress` + prefix validation. No PE parsing was
  added to `memdiver-sys`; an on-disk resolver remains possible future work.
- Refactor `memdiver-local`'s Windows `ProcessSelf` and direct-reader region
  queries to the same backend; otherwise local access remains hooked.
- Implement module enumeration with the `NtQueryVirtualMemory` region scan and
  exact image mappings, or a PEB walk if loader-list parity is required.
- Port the partial-read recovery and `write_code` protection-restore behavior.
- Keep `read_into` allocation-free; the SSN table is initialized once.
- Treat file I/O for export resolution as a separate phase. Until it is direct,
  document that `std::fs`/`CreateFile` remains on the hookable path.

## Gates and testing

Host, x86_64 and i686 test gates use `--all-features`. `just windows-default`
checks and lints the standard Win32 backend with default features, because
`--all-features` compiles it out on x86 targets. CI has no i686 job and no
default-feature Windows job; its Linux and native Windows x86_64 jobs use
`--all-features`.

```sh
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-targets --all-features
cargo check --workspace --all-targets --all-features --target i686-pc-windows-gnu
cargo nextest run --profile wine --workspace --all-targets --all-features \
  --target i686-pc-windows-gnu
```

The i686 canary and full integration suite exercise the actual x64 transition;
there is no standard-backend fallback in that configuration.

Required tests:

- Pure unit tests for the SSN stub parser, malformed/truncated bytes, missing
  exports, and a hooked/unknown stub shape.
- A startup-canary test: success on native Windows/Wine 11.5+, failure path on
  an unsupported configuration.
- Integration tests through `memdiver` on x86_64 native Windows and on x86_64
  and i686 Wine 11.5+.
- Partial read/write, `Error::transferred`, `write_code` restore failure and
  exact protection round-trip.
- Region enumeration and module enumeration, including path conversion and
  `RawModule.mappings`.
- Process enumeration, creation-time identity, wait/timeout, and
  `enable_debug_privilege`.
- The `Unsupported` path on targets where the feature is compiled but not
  supported.
- i686 native Windows tests only if a real 32-bit Windows runner exists. Wine
  i686 tests cover the supported x64 transition, not native 32-bit syscalls.

Update the README feature matrix and module docs; a new public feature needs a
matrix row. If a gate is not run locally, the commit body must say so.

## Security and risk

- Direct syscalls bypass user-mode hooks in the caller's `kernel32`/`psapi`/
  `advapi32`/`ntdll` code. They do not bypass kernel callbacks, object/process
  callbacks, ETW, or anti-cheat drivers.
- A `syscall` instruction outside ntdll is a known anti-cheat/EDR heuristic.
  Heaven's Gate is more detectable. This is an arms race, not a stealth
  guarantee.
- SSN resolution from hooked ntdll stubs can be defeated or poisoned; fail
  closed on an unexpected stub shape.
- Wine's SUD handler is userland; it can be instrumented. Wine 11.5+ is a
  compatibility floor, not a stealth property.
- Raw syscalls under Wine are roughly 14-17x slower per call in the measured
  probe. Do not enable them in a Wine hot loop without measuring.
- Old Wine without SUD can turn a Windows SSN into a Linux syscall number. The
  canary is mandatory.
- The feature must not silently fall back on native Windows; that would defeat
  the reason to enable it. Fallback on Wine or unsupported targets is a separate,
  explicit policy.

## Remaining research

1. Is `int 0x2e` still usable on current 32-bit Windows builds, or is `sysenter`
   the only supported direct entry? This matters only to a possible future
   native-32-bit backend.

## References

Repository:

- `AGENTS.md`
- `.dsh/skills/memdiver-platform-backends/SKILL.md`
- `crates/memdiver-sys/src/windows.rs`
- `crates/memdiver-sys/src/lib.rs`
- `crates/memdiver-local/src/platform.rs`
- `crates/memdiver-local/src/guarded_copy.rs`
- `Justfile`
- `.github/workflows/ci.yml`
- `README.md`

External:

- Wine commit `cbb9906d75346c9ca9be8ac0b3ddb06d9d48824d`,
  <https://gitlab.winehq.org/wine/wine/-/commit/cbb9906d75346c9ca9be8ac0b3ddb06d9d48824d>
- Wine 11.5 release note,
  <https://gitlab.winehq.org/wine/wine/-/releases/wine-11.5>
- Phoronix coverage of Wine 11.5 Syscall User Dispatch,
  <https://www.phoronix.com/news/Wine-11.5-Released>
- Linux Syscall User Dispatch,
  <https://docs.kernel.org/admin-guide/syscall-user-dispatch.html>
- Linux compat `sysenter` entry,
  <https://github.com/torvalds/linux/blob/master/arch/x86/entry/entry_64_compat.S>
- Linux `do_int80_emulation`,
  <https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscall_32.c>
- Linux shared syscall entry (`syscall_trace_enter` / SUD),
  <https://github.com/torvalds/linux/blob/master/include/linux/entry-common.h>
- Microsoft, WOW64 Implementation Details,
  <https://learn.microsoft.com/en-us/windows/win32/winprog64/wow64-implementation-details>
- Geoff Chappell, The SYSENTER and SYSEXIT Instructions,
  <https://www.geoffchappell.com/studies/windows/km/cpu/sep.htm>
- Stack Overflow, "Windows 7 x86 perform a direct system call using sysenter",
  <https://stackoverflow.com/questions/19753554/windows-7-x86-perform-a-direct-system-call-using-sysenter>
- Stack Overflow, "C++ SYSENTER x86 calls in inline assembly",
  <https://stackoverflow.com/questions/63471746/c-sysenter-x86-calls-in-inline-assembly>
