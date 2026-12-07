---
name: memdiver-platform-backends
description: Use when adding or changing an operating-system operation in memdiver-sys, when Linux and Windows behaviour must stay in parity, or when reviewing unsafe platform code and its safe wrapper.
---

# Working on the platform backends

Read [AGENTS.md](../../../AGENTS.md) first. This skill covers the concrete
workflow for `crates/memdiver-sys`. OS-facing unsafe also belongs here;
`memdiver-local` separately owns in-process unsafe code.

## Contract

Both `src/linux.rs` and `src/windows.rs` expose the same `ProcessHandle` API
(plus a free `processes()` enumeration function):

```text
open(pid) -> Result<Self>
open_with(pid, writable: bool) -> Result<Self>
pid() -> u32
start_time() -> u64
exe_path() -> Result<Option<PathBuf>>
pointer_width() -> Result<PointerWidth>
read(address: u64, &mut [u8]) -> Result<usize>
write(address: u64, &[u8]) -> Result<usize>
write_code(address: u64, &[u8]) -> Result<usize, CodeWriteError>
is_alive() -> bool
wait_for_exit(timeout: Option<Duration>) -> Result<bool>
regions() -> Result<Vec<RawRegion>>
regions_without_paths() -> Result<Vec<RawRegion>>
modules() -> Result<Vec<RawModule>>
read_module_file(base: u64, path: &Path) -> Result<Vec<u8>>
protect(address, len, Protection) -> Result<Protection>
processes() -> Result<Vec<RawProcessInfo>>
enable_debug_privilege() -> Result<()>
```

Module export resolution is a core concern: it reads the module file reported
by the OS, parses PE with `memdiver-image`, and parses ELF with `goblin`. Do not
move file-format parsing into `memdiver-sys`; the sys layer only supplies module
paths and memory access.

The safe layer owns name matching, ambiguity handling, scan scoping, pointer
chains, and string framing; the sys layer returns raw facts only.
`RawProcessInfo.start_time`/`ProcessHandle::start_time` carry the opaque
identity used to verify name-based opens, and `RawModule.mappings` carries the
module's exact half-open mapping ranges (the `base`/`size` span may include
gaps).

Reads and writes return the actual transfer count; the safe layer decides that
a short transfer is `PartialRead`/`PartialWrite`. Never hide a short transfer
inside the sys layer. `write_code` returns a transfer count on success and a
`CodeWriteError` that keeps the write/protection failure and the restoration
failure separately; the safe layer turns that into the user-facing composite
error. Every error must be `memdiver_sys::Error` with an `ErrorKind` and the raw
OS code where one exists, except for the structured scoped-write outcome.

`write_code` does not flush the target's instruction cache. On x86/x86_64 the
instruction and data caches are coherent; on other architectures, including
ARM64, callers must not assume patched code is visible and no cache-flush
operation is provided. The API itself remains available on every supported
target; only the visibility guarantee is architecture-specific.

The pinned-instance invariants are not negotiable:

* Linux: keep `/proc/<pid>` and `/proc/<pid>/mem` open, capture the start time
  from `/proc/<pid>/stat`, and reject zombies/reused PIDs before reopening
  procfs files. Use `openat` relative to the directory descriptor. Open the
  memory file `O_RDONLY` for read-only handles.
* Windows: keep the kernel `HANDLE` and use it for every pinned query. Never
  enumerate modules or query regions by PID alone. Tool Help is acceptable only
  for the system-wide process snapshot; process handles used afterward are
  pinned and opened with only the required rights.

## Adding an operation

1. **Decide the platform matrix.** Implement it on both platforms, or return
   `ErrorKind::Unsupported` from the one that cannot support it. Never fake
   success.
2. **Write the raw implementation** in `linux.rs` and `windows.rs`. Keep it
   policy-free: no user-facing error strings beyond OS context, no `Address`
   type, no allocation decisions that belong to core.
3. **Validate before the OS call.** Check `u64` → `i64` (Linux) or
   `u64` → `usize` (Windows) conversions and length overflow. Capture
   `GetLastError` immediately after a failed Win32 call; retry `EINTR` on
   Linux.
4. **Add pure unit tests** for parsers, permission translation, address checks,
   and every malformed-input path you can construct without a live process.
5. **Add the safe wrapper** in `memdiver-core`: validate the range, add process /
   address / length context, map special `ErrorKind`s (`Unsupported`,
   `InvalidProtection`), and keep the OS error as `source`. If an operation can
   fail in more than one step, keep each failure instead of flattening them; see
   the `write_code` composite errors.
6. **Add an integration test** through `memdiver` using the fixture. If the
   operation is platform-specific, add the platform-gated test and ensure the
   other platform covers the `Unsupported` case. Use the
   `memdiver-integration-testing` skill.
7. **Update the README feature matrix** and the module-level docs. `AGENTS.md`
   and the skill must not drift from the code.
8. **Run the gates**:

   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-targets --all-features
   cargo clippy --workspace --all-targets --all-features --target x86_64-pc-windows-gnu -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
   ```

## Platform gotchas

### Linux

* Paths in `/proc/<pid>/maps` are bytes, not text. Parse with
  `OsString::from_vec`; skip the whitespace padding the kernel inserts between
  the inode and pathname; strip `" (deleted)"`. Test with a padded line and a
  `[heap]`/`[vdso]` special mapping.
* Parse `/proc/<pid>/stat` after the **last** `)`. The comm field may contain
  spaces and parentheses.
* Start time is token index 18 after the state token. Verify with a real
  process if you touch the parser.
* `pread`/`pwrite` can return `EINTR`; retry. Use `pread64`/`pwrite64` and
  reject ranges above `i64::MAX`.
* Modules are file-backed mappings with an executable segment; merge all
  segments of the same file and keep the exact mapping ranges. Anonymous
  executable mappings are not modules.
* Process enumeration reads `/proc`, captures the start time from
  `/proc/<pid>/stat`, prefers the executable basename, falls back to `comm`,
  skips vanished processes, and sorts by PID. Name matching is
  case-sensitive.
* Pointer width comes from the ELF class byte of `/proc/<pid>/exe`.
* `wait_for_exit` prefers a verified pidfd and blocks in `poll`; fall back to
  10 ms procfs liveness polling only when `pidfd_open` is unavailable or denied.
  Verify the pidfd against the captured start time before trusting it.
* Linux cannot change another process's protection: return
  `ErrorKind::Unsupported`. `write_code` is still supported and is a plain
  `write` through `/proc/<pid>/mem`; no protection step is needed or possible.
  It does not synchronize the target's instruction cache; the coherence
  guarantee is x86/x86_64-only.

### Windows

* `windows-direct-syscalls` selects the strict raw x64 backend on x86_64 and
  i686 Wine. Its static stubs, validated SSN table, canary and NTSTATUS
  translation are private to `memdiver-sys`; no platform FFI moves into core or
  local. Every public entry point fails with `ErrorKind::Unsupported` before
  using Win32 when the direct backend is unavailable. i686 Wine transitions to
  the x64 ABI with explicit x64 layouts and preserved i686 callee-saved
  registers; native 32-bit Windows and WOW64 are unsupported. The Windows
  check, clippy and Wine recipes use `--all-features`; `windows-default`
  checks and lints the standard Win32 backend with default features.
* `OpenProcess` returns null on failure. `GetLastError` must be read before any
  other call.
* Store handles as `usize` inside `OwnedHandle`; close exactly once in `Drop`.
  Do not derive `Copy`.
* `EnumProcessModulesEx` takes a byte count and may race with module
  load/unload. Retry a bounded number of times on `ERROR_PARTIAL_COPY` or
  `ERROR_INSUFFICIENT_BUFFER`; never loop forever.
* `VirtualQueryEx` reports free, reserved, and committed regions. Only return
  committed ones. `ERROR_INVALID_PARAMETER` after forward progress means the
  end of the address space; an immediate failure is not an empty map.
* `VirtualProtectEx` cannot represent write-only pages, or executable pages
  that are writable without being readable. Return `InvalidProtection` instead
  of widening access. Execute-only is `PAGE_EXECUTE`. The old protection is for
  the first page of a multi-page range only; pages in one range can differ. Use
  `write_code` rather than a single protect/reprotect pair when a range must be
  restored.
* `write_code` protects every page covering the request individually with
  `PAGE_EXECUTE_READWRITE`, stores the exact raw `PAGE_PROTECTION_FLAGS` returned
  for that page, writes, and restores each page with the same raw value on every
  path. Raw flags matter: a `Protection` round trip can turn
  `PAGE_EXECUTE_WRITECOPY` into `PAGE_EXECUTE_READWRITE`. Restore all changed
  pages even when one restore fails, and preflight the committed range before
  changing anything. Use `GetSystemInfo().dwPageSize` rather than assuming 4 KiB.
  The write does not call `FlushInstructionCache`; only x86/x86_64 gets the
  coherent-cache visibility guarantee. ARM64 and other architectures need an
  explicit flush that the library does not provide yet.
* `WaitForSingleObject(handle, 0) == WAIT_TIMEOUT` is the liveness check. Do not
  use `GetExitCodeProcess == STILL_ACTIVE`; the exit code is ambiguous.
* `wait_for_exit` uses `WaitForSingleObject` with millisecond timeouts. `None`
  means `INFINITE`; cap very large durations instead of overflowing `u32`.
* `enable_debug_privilege` opens the current process token, looks up
  `SeDebugPrivilege`, and calls `AdjustTokenPrivileges`. A true return can still
  mean `ERROR_NOT_ALL_ASSIGNED`; check `GetLastError` and map it to
  `PermissionDenied`. Never enable privileges automatically.
* Process enumeration uses `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`.
  Check the `INVALID_HANDLE_VALUE` sentinel, capture `GetLastError` immediately,
  and retry `ERROR_BAD_LENGTH`. Close the snapshot on every path. Query image
  paths with a short-lived limited-rights handle; failure means `None`.
* Pointer width uses `IsWow64Process`; a WOW64 target is 32-bit, otherwise use
  the host pointer width. Core pointer-chain arithmetic must respect the
  target width.
* `ReadProcessMemory`/`WriteProcessMemory` may copy partial data and still
  return failure. Report the error and expose the copied count through
  `Error::transferred`; never infer success from bytes copied.

## Unsafe review checklist

For every `unsafe` block:

* Is the handle/file descriptor valid and owned by the caller at that moment?
* Does the pointer cover exactly the length passed to the OS? Is the buffer
  writable/readable for that length?
* Are integer conversions checked before casting?
* Can the OS write back a garbage length? Validate or bound it before slicing.
* Does every error path still close resources exactly once?
* Is the wrapper `Send + Sync` only because the stored state is, not by accident?

Do not use `unsafe` to shortcut a borrow-checker error. Restructure.
