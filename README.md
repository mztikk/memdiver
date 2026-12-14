# memdiver

[![crates.io](https://img.shields.io/crates/v/memdiver.svg)](https://crates.io/crates/memdiver)
[![docs.rs](https://docs.rs/memdiver/badge.svg)](https://docs.rs/memdiver)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue.svg)](#toolchain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

`memdiver` is a production-grade Rust library for reading and writing the memory
of another process on Linux and Windows.

It is built around a small set of guarantees that matter in real deployments:
a handle pins the process it was opened for, transfers are never silently
truncated, every OS failure keeps its platform error code and context, typed
access is restricted to plain-old-data, and every public operation has unit or
real cross-process integration coverage (some platform paths are only exercised
in CI).

## Features

| Operation | Linux | Windows |
|-----------|:-----:|:-------:|
| Open and pin a process by PID | yes | yes |
| Enumerate processes and open by name | yes | yes |
| Read-only process handles | yes | yes |
| Read bytes at an address | yes | yes |
| Write bytes at an address | yes | yes |
| Scoped code write with protection restore | yes | yes |
| Typed `Pod` reads and writes (unaligned safe) | yes | yes |
| Object-safe `Memory` trait and `MemoryExt` typed helpers | yes | yes |
| In-process ProcessSelf/Direct/Guarded read modes | yes (Guarded: Windows i686 only, unavailable here) | yes (Guarded: i686 only) |
| Local raw typed/volatile access and scoped code writes | yes | yes |
| Enumerate committed memory regions | yes | yes |
| Look up the region containing an address | yes | yes |
| Enumerate loaded modules | yes | yes |
| Look up a module by name or address | yes | yes |
| Read region protection | yes | yes |
| Change region protection | no | yes |
| Change current-process protection (`protect_local`) | yes | yes |
| Allocate memory in a process (`Process::allocate`, `allocate_near`) | no (`Unsupported`) | yes |
| Allocate memory in the current process (`allocate_local`, `allocate_local_near`) | yes | yes |
| Owning RAII allocation handle (`Allocation`, frees exactly once) | yes | yes |
| Wine/Proton process discovery (`discover_wine_processes`) | yes | no (use name matching) |
| Public slice pattern matching, all/overlapping and unique searches | yes | yes |
| PE signature scanning, expected-RVA evidence and checked address resolution | yes | yes |
| Reusable signature snapshots | loaded PE modules | loaded PE modules |
| Wildcard pattern scan in one module or all modules | yes | yes |
| Wildcard pattern scan in all readable memory | yes | yes |
| Typed value scanning | yes | yes |
| Batch reads and writes | yes | yes |
| Pointer width detection and pointer chains | yes | yes |
| Bounded C strings and UTF-16LE strings | yes | yes |
| Wait for process exit | yes | yes |
| Enable SeDebugPrivilege (opt-in) | no | yes |
| PE32/PE32+ file and loaded-image headers, sections, imports, exports and base relocations | yes | yes |
| Module exports (PE via `memdiver-image`, ELF via goblin) | yes | yes |
| Detect target exit | yes | yes |
| PID reuse cannot redirect access | yes | yes |
| `windows-direct-syscalls` for process and memory operations | no-op | x86_64 + i686 Wine; fail closed |

`Process::write_code` is available on Linux and Windows. Its instruction-cache
coherence guarantee is limited to x86/x86_64: on other architectures, including
ARM64, patched code may not be observed without a cache flush, which the library
does not provide yet.

## Design highlights

* **Pinned handles.** On Linux the open handle keeps `/proc/<pid>/mem` and
  `/proc/<pid>` descriptors and the process start time, so later queries cannot
  silently attach to a process that reused the PID. On Windows the kernel
  `HANDLE` is kept for every operation, including module enumeration.
* **Process discovery without silent ambiguity.** `Process::list` enumerates
  visible processes and captures each process's start time (Linux) or creation
  time (Windows); `Process::open_by_name` opens only a unique match, verifies the
  opened handle against that identity and the image name, and reports candidates
  when several processes share a name.
* **Pattern scanning built in.** Wildcard and nibble-mask patterns can be
  scanned in one module, across every module (`find_pattern`), or across all
  readable memory, with chunked reads, alignment filtering, and result limits.
  Slice and process scans use the same SIMD filter on builds with SSE2 or
  AArch64 NEON. It checks up to two positions at 64 possible starts per
  block. For patterns with no exact bytes and at least three constrained
  nibbles, it checks a third position only in blocks with surviving candidates.
  It verifies each remaining candidate against the full pattern. Two distinct
  exact bytes take priority over a trailing nibble mask. Exact pairs skip
  masking in the SIMD loop, even if other bytes have wildcards. When the
  only exact bytes repeat, a conflicting nibble can reject uniform runs. An exact
  byte lets `memchr` skip an empty prefix. Short inputs, tails and other
  targets use `memchr` for exact anchors or a scalar search for nibble masks.
* **Navigation primitives.** Pointer-width detection, pointer-chain resolution,
  bounded C/UTF-16 string reads, and module-at-address lookup turn raw addresses
  into usable values. C-string reads use `memchr` to find the first NUL.
  On SSE2 and AArch64 NEON builds, UTF-16LE reads check 16 complete code units
  at a time. Short tails and other targets use scalar comparisons.
* **Value and batch operations.** Typed values can be scanned directly, and
  independent ranges can be read or written in one call with the failing entry
  identified in the error.
* **Exports and process control.** Named PE/ELF module exports are resolved to
  live addresses; processes can be awaited and, on Windows, the caller can
  opt in to enabling `SeDebugPrivilege`.
* **Read-only handles.** Open with `ProcessAccess::ReadOnly` when writes are not
  needed; write and protection operations are rejected before any OS call.
* **Scoped code writes.** `Process::write_code` writes a code patch while
  temporarily making the covering pages writable. On Windows each page's exact
  previous protection is captured and restored on every exit path, even when the
  write or a later protection change fails; restoration failures are reported
  as composite errors that keep both failures. On Linux the helper is a normal
  `/proc/<pid>/mem` write because protection changes are not needed.
  Protection-changing operations through one handle are serialized; separate
  handles to the same process are not coordinated.
* **No silent truncation.** A read or write that transfers fewer bytes than
  requested returns `Error::PartialRead` / `Error::PartialWrite` with both
  counts. Nothing is quietly shortened. A stale Linux descriptor after a target
  exec is reported as `Error::AddressSpaceReplaced`, never as an empty scan.
* **Errors with context.** Operating-system failures identify the process,
  address, and length where those apply, and keep the original OS error as the
  `source()`. Raw `errno` / `GetLastError` values are available through
  `OsError::raw_code()`. Structural failures (overflow, allocation, unsupported
  operation) have dedicated variants.
* **Typed access is sound.** `read_value` and `write_value` accept only
  [`bytemuck::Pod`](https://docs.rs/bytemuck/latest/bytemuck/trait.Pod.html)
  types and copy through unaligned buffers; no references or invalid bit
  patterns can be constructed from arbitrary memory.
* **No panics on untrusted input.** Bad addresses, integer overflow, malformed
  procfs data, and permission failures are returned as errors.
* **Narrow unsafe surface.** `memdiver`, `memdiver-core` and `memdiver-image`
  forbid `unsafe` code. FFI and platform-specific logic live in `memdiver-sys`
  (and the later in-process `memdiver-local` crate), with every `unsafe` block
  carrying a `SAFETY` justification.

## Installation

The crates are published on crates.io:

```toml
[dependencies]
memdiver = "0.6"
```

The workspace publishes `memdiver` (the façade), `memdiver-core` (safe API),
`memdiver-image` (safe PE parser), `memdiver-local` (in-process memory access)
and `memdiver-sys` (operating-system bindings). Use a `path` dependency when
working inside the workspace.

The crate is a façade over `memdiver-core`, `memdiver-image` and
`memdiver-local`; core and local use the low-level `memdiver-sys` bindings.
Most users only need `memdiver`.

### Optional Windows direct syscalls

```toml
memdiver = { version = "0.6", features = ["windows-direct-syscalls"] }
```

On x86_64 Windows and i686 Wine this uses raw x64 system calls for process and
memory operations, including `memdiver-local` reads, writes, queries,
allocation and protection. The i686 backend uses a static Heaven's Gate
transition with an aligned 64-bit stack and a checked return to 32-bit mode.
It bypasses user-mode hooks on those operations, but not kernel callbacks, ETW,
or anti-cheat drivers. SSNs are resolved once from validated loaded-ntdll stubs,
and a startup canary must succeed before a handle is opened. Initialization and
operations fail with `Error::Unsupported` rather than silently using Win32.
The feature is a no-op on Linux and unsupported on native 32-bit Windows,
WOW64, and non-x86 Windows architectures.

This is not a no-imports or stealth guarantee: the Rust runtime and SSN lookup
still use ordinary DLL facilities, a hook that rewrites an SSN while preserving
the stub prefix can poison resolution, and module export files are still read
with `std::fs`. Direct module enumeration scans image regions, so manually
mapped images can appear; exact mapping ranges are retained. Under Wine, raw
syscalls require working Syscall User Dispatch (Wine 11.5 or newer on a
supporting Linux kernel) and are substantially slower for small transfers. The
i686 transition is a known anti-cheat heuristic, not a stealth mechanism.

### Optional profiling

The library crates can record [`profiling`](https://crates.io/crates/profiling)
scopes. Enable the `profile-with-puffin` feature on `memdiver` to turn it on
everywhere (the facade only forwards the feature; it has no scopes of its own),
or on one crate (it also enables the crates below it). The feature ships from
0.5.0:

```toml
memdiver = { version = "0.6", features = ["profile-with-puffin"] }
# The application calls the `profiling`/puffin API itself, so it depends on
# `profiling` directly, with the same backend feature (1.0.18 or newer):
profiling = { version = "1.0.18", features = ["profile-with-puffin"] }
```

| Crate | Scopes |
|---|---|
| `memdiver-sys` | One per operating-system operation: `ProcessHandle::{open_with, read, write, regions, regions_without_paths, modules, read_module_file}`, `processes`, `local_regions`. Zero-length transfers record nothing. Operations that leave a resource in a transient state (protection changes, raw allocations, frees run from `Drop`, the write inside a scoped code write) are deliberately not instrumented. `Process::write_code` is scoped in `memdiver-core` before its protection lock is taken; `Process::protect` has no scope. |
| `memdiver-core` | Composite operations: `Process::{open_with, open_by_name_with, find_pattern*, find_patterns*, read_many, write_many, write_code, resolve_pointer_chain, module_exports_of, resolve_signature_in_module_of, signature_snapshot_of, allocate, allocate_near}`, `scan_chunk` (one per scanned chunk), `scan_image`, `read_c_string`, `read_utf16_string`, `allocate_local`, `allocate_local_near`, `wine::discover`. Value scans appear as `find_patterns*`. The `sys` scopes nest underneath. |
| `memdiver-image` | `PeImage::{parse_with_layout, exports, imports, base_relocations, read_rva_relocated}`. |
| `memdiver-local` | `ProcessSelf::read`/`write`, `platform::query_region`, `platform::enumerate_regions`, `platform::write_code_current`, `DirectMemory::copy_checked`. |

The feature is off by default and the scopes then compile to nothing (the
`profiling` dependency is not even built). When it is on, nothing is recorded until the application calls
`profiling::puffin::set_scopes_on(true)`. The library never enables puffin, ends
a frame, or opens a server: call `profiling::finish_frame!()` once per frame and
attach `puffin_http`/`puffin_egui` yourself. Reads through a `DirectSession` never
open a scope, even on a region-cache miss, because a scope costs more than the
few nanoseconds they take. While puffin is recording, scopes on the other
transfer paths allocate in puffin's buffers, so the allocation-free `read_into`
guarantee holds only with the feature or puffin off. Only one `profiling` backend can be enabled at a time.
`just bench-local-all` measures the cost of each configuration for
`memdiver-local`.

## Quick start

```rust
use memdiver::{Address, Process};

fn main() -> Result<(), memdiver::Error> {
    // Open any process you are allowed to inspect.
    let process = Process::open(1234)?;

    // Raw bytes.
    let bytes = process.read_bytes(Address::new(0x7ff6_0000_0000), 64)?;
    println!("{bytes:02x?}");

    // Typed access, with no alignment requirement.
    let value: u32 = process.read_value(Address::new(0x7ff6_0000_0100))?;
    process.write_value(Address::new(0x7ff6_0000_0100), value + 1)?;

    // Memory map and modules.
    if let Some(region) = process.region_at(Address::new(0x7ff6_0000_0000))? {
        println!(
            "{:#x}..{:#x} {:?} {:?}",
            region.base().get(),
            region.end().get(),
            region.protection(),
            region.path()
        );
    }

    for module in process.modules()? {
        println!("{:#x} {:<10} {}", module.base().get(), module.size(), module.path().display());
    }

    Ok(())
}
```

A typical discovery-and-scan workflow:

```rust
use memdiver::{Pattern, Process, ScanOptions};

fn main() -> Result<(), memdiver::Error> {
    // Fails with ProcessNameNotFound or AmbiguousProcessName instead of
    // silently picking a random process.
    let process = Process::open_by_name("game.exe")?;

    let pattern = Pattern::parse("48 8B 05 ?? ?? ?? ??")?;
    if let Some(hit) = process.find_pattern(&pattern)? {
        // find_pattern searches every loaded module; attribute the hit...
        let module = process.module_at(hit)?.expect("hit is in a module");
        println!("hit in {} at {hit}", module.name());

        // ...then follow a pointer chain. Offsets are applied after each
        // dereference; the last one is the final displacement.
        let width = process.pointer_width()?;
        let target = process.resolve_pointer_chain(hit, &[0x3, 0x10], width)?;

        // Strings are always bounded.
        let label = process.read_c_string(target, 256)?;
        println!("label bytes: {label:02x?}");

        let _all = process.find_patterns(&pattern, &ScanOptions::default())?;
    }

    Ok(())
}
```

Reading a value out of your own process is a self-contained way to try the API:

```rust
use memdiver::{Address, Process};

fn main() -> Result<(), memdiver::Error> {
    let process = Process::open(std::process::id())?;
    let magic = std::hint::black_box(0xDEAD_BEEFu32);
    let address = Address::new((&magic as *const u32) as u64);

    let value: u32 = process.read_value(address)?;
    assert_eq!(value, magic);
    Ok(())
}
```

### Resolving several signatures in one PE module

Use a snapshot when each signature should see the same saved bytes.

```rust
use memdiver::{Module, Process, ResolvedSignature, Result, Signature};

fn resolve_pair(process: &Process, module: &Module, a: &Signature, b: &Signature)
    -> Result<[ResolvedSignature; 2]>
{
    let snapshot = process.signature_snapshot_of(module)?;
    Ok([snapshot.resolve(a)?, snapshot.resolve(b)?])
}
```

Capture reads the headers and sections separately through the pinned process
and retains one `SizeOfImage` buffer. The process can change between reads.
Each resolution parses the saved headers and scans eligible sections locally
with the captured load address. Expected RVAs and uniqueness checks still apply.
The snapshot remains usable after exit, so an address can be stale. Capture
again after changes or use `resolve_signature_in_module_of` for fresh reads.
An ELF module on Linux fails PE parsing.

## API overview

| Item | Purpose |
|------|---------|
| `Process::open(pid)` / `open_readonly(pid)` | Open and pin a process with read-write or read-only access. |
| `Process::list()` | Enumerate visible processes as `ProcessInfo`. |
| `Process::find_by_name(name)` | Find all matching processes. |
| `Process::open_by_name(name)` | Open the unique match, or return an ambiguity error. |
| `Process::pid()` / `start_time()` / `name()` / `exe_path()` | Identity of the pinned process (`start_time` is the Linux start time or Windows creation time). |
| `Process::is_alive()` | Liveness, zombie-aware on Linux. |
| `Process::read` / `write` | Byte-slice transfers. |
| `Process::write_code` | Reversible code write with temporary/page-by-page protection restore. |
| `Process::read_bytes` | Allocate and read a byte range. |
| `Process::read_value` / `write_value` | Typed `Pod` transfers. |
| `Process::regions` / `region_at` | Committed regions and address lookup. |
| `Process::region_map` / `RegionMap` | Sorted snapshot with binary-search lookups for repeated address queries. |
| `Process::modules` / `module` / `module_at` | Loaded executable modules and address lookup. |
| `Process::module_map` / `ModuleMap` | Sorted snapshot with binary-search lookups for repeated module queries. |
| `Process::find_pattern` | First match across every loaded module. |
| `Process::find_patterns` | All matches across readable memory. |
| `Process::find_pattern_in_module` / `find_patterns_in_module` / `find_patterns_in_modules` | Module-scoped scans; names use the platform rules. The `_of` variants take a `Module` snapshot. |
| `Process::pointer_width` / `read_pointer` / `resolve_pointer_chain` | Pointer-width detection and chain traversal. |
| `Process::read_c_string` / `read_c_string_lossy` / `read_utf16_string` | Bounded string reads. |
| `Process::find_values` / `find_values_in_modules` / `find_values_in_module` | Search for typed values. |
| `Process::read_many` / `write_many` | Batched transfers with indexed errors. |
| `Process::wait_for_exit` | Block with an optional timeout until the process exits. |
| `Process::module_exports` / `module_export` | Named PE/ELF exports resolved to live addresses; the `_of` variants take a `Module` and are unambiguous. |
| `enable_debug_privilege()` | Opt-in Windows `SeDebugPrivilege` helper (Linux: unsupported). |
| `Process::protect` | Change page protection (Windows only). |
| `Address` | `u64` target address with checked arithmetic and hex formatting. |
| `Memory`, `MemoryExt` | Object-safe caller-buffer memory access with typed `Pod`, pointer, chain and bounded string helpers; `Process` implements it. |
| `memdiver::testing::{BufferMemory, BufferRegion, ReadFault}` (`testing` feature) | Sparse deterministic memory with injected read faults/short reads and transfer counters. |
| `memdiver::local::{LocalMemory, LocalMode, ProcessSelfMemory}` | Fault-safe, cached direct and i686 guarded in-process read modes with scoped code writes. |
| `memdiver::local::{RegionCache, SnapshotMemory, AccessMemory, ReadFault}` | Game-free snapshot reads, fault classification and cached readability. |
| `memdiver::local::raw` | Unaligned typed and volatile accessors for established local addresses. |
| `CycleCheck` | Allocation-free Brent cycle detection for hot linked-node walks. |
| `Pattern`, `FindError`, `ScanOptions` | Spaced/compact wildcard patterns, exact constructors, borrowed-slice `matches_at`/`find_first`/`find_all`/`find_unique`, and process-scan filtering. |
| `memdiver::image::{PeImage, ImageLayout, BaseRelocation, RelocationKind}` | Bounds-checked PE32/PE32+ headers, sections, directories, RVA reads, imports, exports and base relocations over file or loaded bytes; `read_rva_relocated` gives an RVA range as the loader maps it at another base. |
| `Signature`, `Resolve`, `SectionFilter`, `SignatureMatch`, `ResolvedSignature`, `SignatureError`, `scan_image` | Unique PE section-local signature resolution with mandatory expected-RVA evidence and checked Match/MatchMinus/Rel32/AbsolutePointer/AddressOperand32/RipRelative32 rules. |
| `Process::signature_snapshot[_of]`, `SignatureSnapshot::resolve` | Capture by name or by `Module`, then resolve multiple signatures without further process reads. |
| `Process::resolve_signature_in_module[_of]` | Resolve a signature against a copied loaded PE module using its live base. |
| `Export` | A named module export and its live address. |
| `PointerWidth`, `ProcessAccess`, `ProcessInfo` | Public supporting types. |
| `Protection` | Read / write / execute / guard flags. |
| `Region`, `Module` | Snapshots with base, size, bounds checks, exact `Module::mappings`, and metadata. |

Fallible process and operating-system operations return `memdiver::Result<T>`, an alias for
`Result<T, memdiver::Error>`. `Pattern::find_unique` instead returns its typed
`FindError` for missing or ambiguous slice matches.

### Errors

`Error` is non-exhaustive and keeps structured context:

```rust
use memdiver::{Error, Process};

match Process::open(1234) {
    Ok(process) => { /* ... */ }
    Err(Error::ProcessNotFound { pid, .. }) => eprintln!("no process {pid}"),
    Err(Error::AccessDenied { pid, source }) => {
        eprintln!("access to {pid} denied: {source} (code {:?})", source.raw_code())
    }
    Err(error) => eprintln!("{error}"),
}
```

Transfers are all-or-nothing from the API's perspective. A short OS transfer is
an error, even though the caller's buffer may contain the bytes that were
transferred before the failure. On Windows the OS can copy a partial buffer and
then fail the call; `memdiver` reports `PartialRead`/`PartialWrite` with the
copied count in that case and never claims success.

Scoped code writes add `Error::CodeWrite` and `Error::CodeWriteRestore` for the
case where restoration of the original page protection also fails. Both variants
keep the write/protection failure (when there was one) and the restore failure
with process, address, and range context.

## Platform details

### Linux

* Memory I/O uses positional `pread`/`pwrite` on `/proc/<pid>/mem`.
* Regions are parsed from `/proc/<pid>/maps`; paths are raw bytes and may be
  non-UTF-8. A deleted suffix (`" (deleted)"`) is removed.
* Module names are matched with the platform's process-name rules (case-sensitive
  on Linux, ASCII case-insensitive on Windows); a name that matches several
  modules returns `Error::AmbiguousModuleName` with the candidates, and the
  `_of` scan/export variants target a specific `Module` snapshot.
* Modules are file-backed mappings with at least one executable segment. All
  segments of the same `(device, inode)` are merged; distinct files that share a
  path (for example a deleted mapping and its replacement) are separate modules.
  Anonymous executable mappings are not modules. A module exposes its exact
  half-open mapping ranges, so `Module::contains` and module-scoped scans skip
  unmapped gaps inside the module's address span.
* Process enumeration reads `/proc`, captures the start time from
  `/proc/<pid>/stat`, prefers the executable file name and falls back to
  `/proc/<pid>/comm`. Names match case-sensitively.
* Pointer width comes from the ELF class of `/proc/<pid>/exe`.
* Pattern and value scans read readable, non-guard regions in chunks with
  overlap. Unreadable regions and failed chunk reads are skipped; scans are
  best-effort over live memory.
* ELF exports are read from the module file, filtered to defined global/weak
  default/protected dynamic symbols, and rebased using the ELF type
  (`ET_DYN`: module base + symbol value; `ET_EXEC`: absolute symbol value).
  The file is opened relative to the pinned `/proc/<pid>` directory descriptor
  (`root/...`, the target's mount namespace), so a reused PID cannot redirect
  the lookup; its inode must still match the mapping, and the read is bounded to
  a regular file of at most 1 GiB. ELF dynamic symbols come from the dynamic segment;
  symbol-version information additionally needs the version sections.
* `wait_for_exit` blocks in `poll` on a pidfd, so an idle wait causes no
  periodic wakeups. Kernels before 5.3, or hosts whose seccomp policy denies
  `pidfd_open`, fall back to polling `/proc/<pid>/stat` at 10 ms intervals with
  start-time verification.
* The process start time from `/proc/<pid>/stat` is captured at open time and
  compared on later queries, so a reused PID is not mistaken for the original
  process. Zombies are reported as not alive.
* C and UTF-16 string reads return the readable prefix when a later chunk hits
  the end of a mapping; address-space replacement, process exit, range overflow
  and allocation failures still abort the read.
* The pinned `/proc/<pid>/mem` descriptor refers to the address space at open
  time. A target `execve` keeps the PID and start time but installs a new
  address space; subsequent reads return `Error::AddressSpaceReplaced`. Open a
  new handle after an exec. Scans propagate this error instead of returning an
  empty best-effort result.
* `/proc/<pid>/mem` offsets are signed 64-bit values. Addresses or ranges above
  `i64::MAX` are rejected as invalid rather than wrapped.
* Reading an unmapped address is reported as `ErrorKind::InvalidAddress` (the
  raw `EIO` is preserved), matching the Windows `ERROR_INVALID_ADDRESS` class.
* Linux has no API for changing another process's page protections;
  `Process::protect` returns `Error::Unsupported`. `Process::write_code` still
  works: it writes through `/proc/<pid>/mem` and skips the protection step. It
  does not synchronize the target's instruction cache; the coherence guarantee
  is limited to x86/x86_64.

### Requirements and troubleshooting (Linux)

Opening `/proc/<pid>/mem` is subject to the kernel's ptrace access check:

* The target normally must be a descendant of the calling process, or the caller
  must have `CAP_SYS_PTRACE`.
* With `kernel.yama.ptrace_scope = 1`, a non-descendant target is denied. A
  process can opt in with `prctl(PR_SET_PTRACER, ...)`, and a debugger can attach
  normally.
* `ptrace_scope = 2` requires root; `ptrace_scope = 3` disables attaching.
* Container runtimes may drop `CAP_SYS_PTRACE`, block `/proc/<pid>/mem`, or mount
  `/proc` with `hidepid=2`. Run the test suite outside such a sandbox, or grant
  the needed capability explicitly.
* Reading an address that is not mapped fails with an OS error; reading the
  entire requested range must succeed for `read` to return `Ok`.

Check the current setting with:

```sh
cat /proc/sys/kernel/yama/ptrace_scope
```

### Windows

* With `windows-direct-syscalls`, the operations below use their native `Nt*`
  counterparts on x86_64. Process enumeration uses
  `NtQuerySystemInformation(SystemProcessInformation)`, and modules are grouped
  from `NtQueryVirtualMemory` image regions with NT paths converted through
  direct symbolic-link queries. Adjacent image regions are merged without
  hiding real gaps. There is no Win32 fallback after initialization failure.
* `OpenProcess` is requested with query, VM-read, VM-write, VM-operation, and
  synchronize access. If any right is denied, opening fails with
  `Error::AccessDenied`; run elevated when inspecting higher-integrity processes.
* Reads and writes use `ReadProcessMemory` and `WriteProcessMemory`.
* Regions come from `VirtualQueryEx`. Only committed regions are returned.
  Region paths are filled from the module list when the region belongs to a
  module; other mapped sections have no path.
* Modules come from `EnumProcessModulesEx` through the pinned handle, with
  `GetModuleInformation` and `GetModuleFileNameExW` for metadata. Enumeration is
  retried when the module list changes during a snapshot; a retryable error
  after the target exits is reported as a process exit.
* Process enumeration uses a Tool Help process snapshot; image paths, creation
  times and metadata are queried with limited-rights handles. Names match ASCII
  case-insensitively.
* Pointer width uses `IsWow64Process2` and falls back to `IsWow64Process` when
  the call fails. `IsWow64Process2` is a static `kernel32` import, so the
  library requires Windows 10 1709 or newer to load; older Windows cannot run
  the binary.
* Pattern scans skip unreadable and guard regions and skip failed chunk reads.
  A transfer that fails after the target exits is classified as a process exit,
  so a scan racing the exit aborts instead of returning a partial result.
* `Process::protect` uses `VirtualProtectEx` and returns the previous protection
  of the first page in the range. A multi-page range can contain pages with
  different protections, so that single value is not sufficient to restore the
  whole range. Use `Process::write_code` for reversible code patching; it
  captures and restores the exact previous protection of every page. Windows
  cannot represent write-only pages, or pages that are writable and executable
  without being readable; those requests return `Error::InvalidProtection`.
  Execute-only (`PAGE_EXECUTE`) and guard pages are representable.
* `Process::write_code` checks that the whole range is committed, changes each
  page covering the range to `PAGE_EXECUTE_READWRITE`, writes the bytes, and
  restores the page's exact original protection. If the write or a protection
  change fails, it restores everything already changed and returns the original
  failure; if restoration also fails, the error retains both failures. It does
  not call `FlushInstructionCache`; instruction/data cache coherence is only
  guaranteed on x86/x86_64, so callers on ARM64 must not assume patched code is
  visible.
* Guard pages are reported through `Protection::GUARD`.
* Opening a process checks the newly opened handle with
  `WaitForSingleObject(handle, 0)` and rejects an already-terminated process as
  `ProcessExited`; a process that exits immediately after a successful open is
  an inherent race detected by the next operation.
* `wait_for_exit` uses `WaitForSingleObject` on the pinned handle.
* PE exports are parsed from the module file and converted with
  `live_module_base + RVA`; forwarded exports and unnamed ordinals are skipped.
  Only absolute local drive paths are opened (UNC/network and device paths are
  rejected before opening), and the file's `SizeOfImage` must match the live
  module's image size so a replaced file is not parsed silently.
* `enable_debug_privilege` opens the current process token and enables
  `SeDebugPrivilege`. It is opt-in, never automatic, and normally requires
  administrator rights.
* Protected processes, anti-cheat drivers, and kernel-only processes can deny
  even an elevated handle. That is reported as an OS error, not hidden.

## Security

This library gives the caller the ability to read and modify arbitrary memory in
a process it has been granted access to. The OS permission model is the only
access boundary. Writing to a live process can corrupt its state or crash it.
Reading memory can expose secrets. Use the library only with processes and data
you are authorized to access. Prefer `Process::open_readonly` (or
`ProcessAccess::ReadOnly` via `Process::open_with`) when writes are not needed.
`enable_debug_privilege` is opt-in and broadens the current process's access; call
it only when the task actually needs it.

Typed reads are memory-safe in Rust because only `Pod` types are accepted, but
the bytes read can still be semantically invalid for the target program. The
library does not suspend, coordinate with, or otherwise make the target's
execution deterministic; concurrent target mutation can make a read
inconsistent. Use synchronization appropriate for the target if consistency is
required.

## Limitations

* Linux and Windows only. Other targets fail to compile with an explicit error.
* Processes are opened by PID or by a unique image name; matching by path or
  command line is out of scope.
* Linux cannot change page protections.
* Symbol resolution is limited to named module exports.
* Reads and writes are not atomic with respect to the target's own accesses.
* `Process::write_code` does not flush the target's instruction cache. The
  visibility guarantee is limited to x86/x86_64, where instruction and data
  caches are coherent. On other architectures, including ARM64, the target may
  execute stale instructions after a patch, and no cache-flush API is provided
  yet.
* The library never attaches a debugger, suspends threads, or injects code.
* Pattern and value scans are best-effort snapshots of live memory: unreadable
  regions and failed chunk reads are skipped, and there is no
  cancellation/progress API yet. A replaced address space or an exited process
  is fatal and is reported instead of being treated as "not found".
* Module exports are parsed from the module file reported by the OS, not from
  the live mapped image. A deleted or replaced file, or PE forwarders and
  unnamed ordinal exports, can make the result incomplete or unavailable. On
  Linux the file is resolved through the pinned target descriptor and the inode
  is checked; on Windows the path is opened in the caller's namespace and must be
  an absolute local drive path whose `SizeOfImage` matches the live module. ELF dynamic
  symbols are read from the dynamic segment; symbol-version information needs
  the version sections, which a stripped file may lack.
* Batched transfers are sequential under the hood; they do not currently use
  scatter/gather syscalls.
* Linux wait-for-exit uses a pidfd where available and falls back to 10 ms
  procfs polling on older or restricted kernels. No portable exit code is
  exposed for non-child processes.
* `enable_debug_privilege` is Windows-only, opt-in, and normally requires
  administrator rights; it does not bypass protected-process policies.
* Process-name matching uses the platform's process image name. Linux
  `comm` names are only used when the executable name is unavailable.
* Wildcard patterns support whole bytes and nibble masks; there is no regular
  expression or string-mask syntax.
* Pointer chains use caller-supplied offsets; the library does not discover
  pointer paths.
* On a 32-bit Windows build, addresses above `usize::MAX` cannot be passed to
  the Win32 APIs, and module enumeration is subject to the OS's 32/64-bit
  limitations. Build `memdiver` for the target's bitness when full access is
  required.

## Development

```sh
just check           # fmt, clippy, tests, doc tests, docs
just ci              # check + Windows cross-check/clippy
just test            # unit/integration tests only (cargo-nextest)
just bench-pattern   # Criterion slice scans with simulated consumer workloads
just bench-signatures # Criterion fresh and reused PE captures
just bench-parsing   # Criterion string reads and procfs maps parsing
just wine-test       # Windows x86_64 and i686 tests under Wine
just example         # run the inspection example
```

`just bench-pattern` and the scanner tests share three deterministic 1 MiB
inputs. They model sparse, moderate and frequent first-byte matches using
aggregate statistics from 87 scans across nine executables. Each case uses
the median pattern length, wildcard run count and approximate frequencies
of first-byte and two-byte matches for one group of scans. The generator
inserts a near miss and one match at the last possible offset. All bytes
and patterns are synthetic. No external checkout or game files are needed.
These cases measure the scanner in isolation and cannot predict the total
time to scan a specific executable.

`just bench-signatures` compares eight fresh captures with one shared capture
for eight distinct signatures. Both timings include reads through a read-only
handle to the benchmark process. The synthetic PE32+ image has a 1 MiB section.

Set `MEMDIVER_TEST_PE` to a DLL with named exports and imports to include
both tables in `just bench-parsing`. The benchmarks use in-memory buffers
to measure parsing independently of process reads and file I/O.

Tests run under [cargo-nextest](https://nexte.st) (`cargo install cargo-nextest
--locked`), which starts one process per test; doc tests run through
`cargo test --doc`. The profiles live in `.config/nextest.toml`.

The end-to-end suite starts a real child process (`memdiver-fixture`), reads and
writes its heap buffer through the public API, and verifies the results from the
child's point of view. It also exercises process discovery and by-name opening,
read-only handles, regions, modules, pattern and typed-value scanning (including
a signature embedded in the fixture's executable), pointer chains, bounded
strings (including a readable prefix at a mapping boundary), batched transfers,
scoped code writes, waiting for exit, module exports against libc/ntdll,
protection changes (Windows), the opt-in privilege helper, liveness,
process-identity verification, short transfers at mapping boundaries, scans
across adjacent mappings and after process exit, errors, and concurrent access.

Windows behaviour is type-checked and linted on Linux via the
`x86_64-pc-windows-gnu` target and fully executed on Windows in CI. See
[AGENTS.md](AGENTS.md) and the skills under [`skills`](skills) for the
development rules.

### Workspace layout

```text
crates/memdiver          façade crate and examples (no unsafe)
crates/memdiver-core     safe, platform-independent API (no unsafe)
crates/memdiver-image    safe PE32/PE32+ file/loaded-image parser (no unsafe)
crates/memdiver-local    in-process ProcessSelf/Direct/Guarded memory (unsafe allowed)
crates/memdiver-sys      Linux/Windows bindings (unsafe OS mechanism)
crates/memdiver-integration-tests
                        fixture binary + end-to-end tests
```

Dependency direction is strictly one-way:
`memdiver` → `memdiver-core` → `memdiver-sys`, with `memdiver-image` used by
both the façade and core, and `memdiver-local` depending on core/sys.

### Toolchain

The workspace uses Rust edition 2024 and has an MSRV of **1.92**. Formatting is
checked by `rustfmt`; lints are checked with `clippy -D warnings` for both the
host and the Windows target. Continuous integration runs the Linux suite, the
Windows suite, and an MSRV check.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
