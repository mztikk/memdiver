# Changelog

All notable changes to this project are documented in this file.

This project follows [SemVer](https://semver.org/). Before 1.0, the minor
version is bumped for backwards-incompatible changes.

## [Unreleased]

## [0.6.1] - 2026-12-14

### Changed

- UTF-16LE reads check for NUL in blocks of 16 units on SSE2 and AArch64
  NEON builds. Strict C-string reads, PE import and export name parsing, and
  procfs maps line splitting now use `memchr`. Run `just bench-parsing` to
  measure these paths with in-memory inputs.
- Slice and process pattern scans now use a shared SIMD filter on SSE2 and
  AArch64 NEON builds. The existing `memchr` and scalar paths handle short
  inputs and other targets. Run `just bench-pattern` to measure slice scans.
- New dependencies: `memdiver-core` depends on `wide` 1.8, and
  `memdiver-sys` and `memdiver-image` depend on `memchr` 2. MSRV remains
  **1.92**.

### Added

- `memdiver_sys::maps_lines` splits a procfs maps snapshot on LF without
  decoding or trimming path bytes. It is the shared line iterator that
  `memdiver-core` and `memdiver-local` use.

### Gate

Run on the release tree:
- `just ci` (`check`, `windows-check`, `windows-clippy`, `windows-default`);
- `just wine-test` (x86_64 and i686 with `--all-features`);
- MSRV 1.92 checks (`cargo +1.92.0 check` on Linux, `x86_64-pc-windows-gnu`, and
  `i686-pc-windows-gnu`, with `--all-features` and default features);
- `just package` (`cargo package --list` for all five publishable crates);
- `cargo publish --workspace --dry-run`.

Not run: native Windows and the GitHub Actions jobs.

## [0.6.0] - 2026-12-09

### Breaking changes

- The low-level `memdiver_sys::{page_size, allocation_granularity,
  application_range}` helpers now return `Result`, allowing the strict direct
  backend to report initialization/query failure instead of inventing fallback
  values. `memdiver` and `memdiver-core` public allocation APIs are unchanged.
- `windows-sys` updated from 0.61 to 0.101. Dependents that relied on
  `windows-sys` 0.61 features via feature unification must declare them
  explicitly (or move to 0.101).

### Changed

- `windows-sys` updated from 0.61 to 0.101.
- `criterion` (dev-dependency of `memdiver-local`) updated from 0.7 to 0.8
  (pulls `alloca` 0.4 + `cc`, so `--all-targets` Windows cross-checks require
  MinGW-w64; CI's `msrv` job installs `gcc-mingw-w64-x86-64`).
- Compatible dependency lockfile updates (`goblin` 0.10.7, `memchr` 2.8.4,
  `serde` 1.0.230, `serde_json` 1.0.157, and transitive crates). MSRV remains
  **1.92**.

### Added

- `windows-direct-syscalls` on `memdiver`, `memdiver-core`, `memdiver-local`,
  `memdiver-sys` and the integration-test crate. On x86_64 Windows and i686
  Wine, process and memory operations use raw x64 system calls after validated
  SSN resolution and a startup canary; current-process operations use the same
  backend. i686 Wine enters the x64 ABI through a static Heaven's Gate
  transition with an aligned stack and preserved i686 callee-saved registers.
  The feature covers process/module/region enumeration, waits, pointer width,
  privileges, allocation, protection, partial transfers and scoped code writes.
  It is default-off, a Linux no-op, and fails closed with `Unsupported` on
  native 32-bit Windows, WOW64, other architectures, or failed initialization.
  Module export file I/O remains on the documented ordinary file path.

### Gate

Run on the release tree:
- `just ci` (`check`, `windows-check`, `windows-clippy`, `windows-default`);
- `just wine-test` (x86_64 and i686 with `--all-features`, plus default features);
- MSRV 1.92 checks (`cargo +1.92.0 check` on Linux, `x86_64-pc-windows-gnu`, and
  `i686-pc-windows-gnu`, with `--all-features` and default features);
- `just package` (`cargo package --list` for all five publishable crates);
- `cargo publish --workspace --dry-run`.

Not run: native Windows and the GitHub Actions jobs.

## [0.5.0] - 2026-12-06

### Breaking changes

- `memdiver_image::PeError` is now `#[non_exhaustive]` and has two new
  variants, `BadRelocations` and `CannotRelocate`. A downstream `match` on it
  needs a wildcard arm. Later additions are then minor, as for the other
  error enums.
- The MSRV is now 1.92 and `windows-sys` is 0.61 (see Changed). A dependent
  that used a `windows-sys` 0.59 feature without declaring it, and got it only
  through feature unification with this crate, must now declare it; for
  example, i686 `CONTEXT`/`GetThreadContext` need `Win32_System_Kernel`.

### Changed

- MSRV raised from 1.85 to **1.92**, the minimum of puffin 0.20 (used by
  `profile-with-puffin`). The collapsible-`if` and `is_multiple_of` lints this
  enables were applied (let chains, `as_chunks`).
- `windows-sys` updated from 0.59 to 0.61.
- Tests run under cargo-nextest (`just test`, `just wine-test` and CI); doc
  tests still run through `cargo test --doc`. Install with
  `cargo install cargo-nextest --locked`.

### Added

- Base relocations in `memdiver-image`: `PeImage::base_relocations` decodes
  the relocation directory (`HIGHLOW`, and `DIR64` in PE32+ images; a zero-size
  block ends the table, as for the Windows and Wine loaders), and
  `PeImage::read_rva_relocated` returns an RVA range as the loader maps it at
  another base, so offline bytes can be compared with a rebased live module.
  Malformed tables, unsupported types, overlapping fields, a PE32 base above
  4 GiB and stripped relocations are errors. Covered by unit tests and a
  Windows integration test that compares every relocated field in the
  fixture's read-only sections with the live, rebased module.
- `profile-with-puffin` feature on every library crate (`memdiver`,
  `memdiver-core`, `memdiver-image`, `memdiver-local`, `memdiver-sys`; each
  enables the crates it depends on): records `profiling`/puffin scopes around
  OS operations (`memdiver-sys`), process opening, scans, batches, exports,
  signature resolution and allocation (`memdiver-core`), PE parsing
  (`memdiver-image`) and current-process transfers, region queries and
  `LocalMemory` direct copies (`memdiver-local`). The scopes compile to nothing
  without the feature and stay inert until the application enables puffin; the
  library never ends frames or starts servers. Tests in
  `memdiver-local/tests/puffin_scopes.rs` and
  `memdiver-integration-tests/tests/profiling.rs`.
- Criterion benchmarks for the `memdiver-local` read, query and write paths
  (`just bench-local-all` compares the instrumentation off, compiled in and
  recording).

### Gate

Run on the release tree:
- `just ci`;
- `just wine-test` (x86_64 and i686);
- `cargo package --list` for the five publishable crates;
- `cargo publish --workspace --dry-run`.

Dependents: scratch copies of `memdiver-call` (with `memdiver-inject`) and
`hookrys` were built against this checkout. Both pass `just ci` (hookrys's
includes its Wine suite), and memdiver-call passes `just wine-test`, once
they declare `Win32_System_Kernel`. Not run: native Windows and the GitHub
Actions jobs.

## [0.4.0] - 2026-11-29

### Breaking changes

- No public items were removed or renamed in this release. The version bump
  follows the extraction program's new API surface: two new crates
  (`memdiver-image`, `memdiver-local`) and a broad set of new operations.
  The only behavioral reclassification is that Linux `EIO` and Windows
  `ERROR_NOACCESS` now report `OsErrorKind::InvalidAddress` instead of
  `Other` (DL-003(5)); code matching on the raw OS code is unaffected.

### Added

- Memory allocation primitives: `Process::allocate`/`Process::allocate_near`
  (Windows remote and local), `allocate_local`/`allocate_local_near` (every
  platform), and `protect_local` for current-process protection changes on
  Linux and Windows. Every allocation is an owning `Allocation` handle that
  releases exactly once. The near search keeps the base within one signed
  32-bit displacement of a target and searches free regions in
  allocation-granularity steps; Linux remote allocation returns
  `Unsupported` instead of faking success. New `Error::Allocate` and
  `Error::Free` variants carry the process, size and OS error.
- Wine/Proton process discovery: `discover_wine_processes`,
  `classify_wine_process`, `mapped_image`, `matches_image`, `looks_like_wine`
  and `base_name` classify `/proc/<pid>/{comm,exe,cmdline,maps}`, find the
  Windows image path and base, tolerate the 15-character `comm` limit, and
  take the game image names as a parameter. Ported from Runeforge's
  `runeforge-wow/src/discovery.rs`.
- New `memdiver-local` crate implements in-process `ProcessSelf`, cached
  `Direct` and i686 Windows `Guarded` read modes, raw typed/volatile accessors,
  scoped code writes and generic `RegionCache`/`SnapshotMemory` helpers.
- Object-safe `Memory` trait with allocation-free caller-buffer `read_into`,
  scoped-code `write_code`, region queries and `MemoryExt` typed `Pod`/pointer/
  chain/string helpers. `Process` implements the trait; a `testing` feature
  supplies sparse `BufferMemory`, injected read faults and counters, while
  ungated `CycleCheck` supports production linked-node walks.
- Generic `Signature`/`Resolve`/`SectionFilter` resolution ports SenLoom's six
  checked address rules and Grimoire's unique-and-expected-RVA evidence policy
  over PE file or loaded bytes, with live `Process` module resolution.
- New safe `memdiver-image` crate ports SenLoom's bounds-checked PE32/PE32+
  parser for borrowed file and loaded-image bytes, including sections, data
  directories, RVA translation, imports and exports. Core PE export resolution
  now uses it; goblin remains only for ELF.
- Public `Pattern` slice scanning supports checked-offset matching, first/all/
  unique searches, exact constructors, and both spaced and compact IDA syntax.
  `FindError` rejects missing and ambiguous unique matches with exact match
  evidence.

### Fixed

- Windows reads under Wine recover a proven readable prefix when
  `ReadProcessMemory` reports `ERROR_PARTIAL_COPY` with a zero count and does
  not copy the prefix. The original error remains unchanged unless a bounded
  retry reads the complete prefix. The same zero-count recovery applies to
  the in-process `memdiver-local` Windows read path (DL-003(7)).
- Local Windows partial transfers report `PartialRead`/`PartialWrite` with
  both counts instead of dropping the transferred prefix (DL-003).
- `WritableGuard` mid-loop protection failures now restore the already
  changed pages and return a composite error keeping both failures plus the
  number of additional restoration failures.

## [0.3.0] - 2026-11-09

### Breaking changes

- `memdiver_core::Error` gained context: `AddressSpaceReplaced` now keeps its
  `OsError` source, `ReadOnly` carries the rejected address/length,
  `InvalidLength` carries the PID and address, and `ModuleFile`/`ModuleExports`/
  `ModuleParse`/`ModuleNotFound`/`AmbiguousModuleName` name the PID (and module
  file path where known). Patterns that name every field need the new fields;
  use `..` for forward compatibility.
- `memdiver_sys::RawModule` gained a public `mappings` field with the module's
  exact half-open mapping ranges; `base`/`size` remain the containing span.
- `memdiver_sys::RawProcessInfo` gained a public `start_time` field. It is the
  process identity captured during enumeration (Linux start time, Windows
  creation time) and is used to verify name-based opens.
- `memdiver_sys::CodeWriteFailure::Protect.source`, `CodeWriteFailure::Write`
  and `RestoreFailure.source` now carry a boxed `memdiver_sys::Error`. The
  composite error is a cold path and boxing keeps `CodeWriteError` small now
  that `Error` carries a partial-transfer count; dereference the box when
  matching or constructing these values.

### Added

- `memdiver_sys::Error::transferred` exposes the number of bytes a failed
  Windows transfer copied before failing.
- `Process::start_time`, `ProcessInfo::start_time` and `ProcessHandle::start_time`
  expose the opaque process-instance identity captured at open/enumeration time.
- `Module::mappings` exposes a module's exact half-open mapping ranges.
- `Process::find_pattern_in_module_of`, `find_patterns_in_module_of` and
  `find_values_in_module_of` scan one `Module` snapshot unambiguously.
- `Process::open_by_name` now compares that identity with the opened handle, so
  a PID reused by a same-named process is rejected instead of silently attached
  to. A candidate whose identity or image name cannot be read is not verified.

### Fixed

- Windows: a failed `ReadProcessMemory`/`WriteProcessMemory` against an exited
  target is now classified as `ProcessExited` instead of a generic OS error, so
  a scan that races process exit aborts instead of returning a partial or empty
  result. `ERROR_PARTIAL_COPY` is classified as `InvalidAddress` while the
  target is still alive.
- Linux: module files are opened through the pinned `/proc/<pid>` directory
  descriptor instead of constructing a fresh `/proc/<pid>/root` path, so a PID
  reused during export resolution cannot redirect the lookup.
- Protection-changing operations (`write_code` and `protect`) are serialized per
  handle, so concurrent calls through one handle cannot interleave their
  protect/write/restore steps and leave a page writable and executable. Separate
  handles are documented as uncoordinated.
- Windows `ReadProcessMemory`/`WriteProcessMemory` failures that copy a prefix
  now expose the copied count (`memdiver_sys::Error::transferred`) and are
  reported as `PartialRead`/`PartialWrite` by the safe API instead of a generic
  read/write error.
- C and UTF-16 string reads return the readable prefix when a later chunk hits
  the end of a mapping, on every platform. Address-space replacement, process
  exit, range overflow and allocation failures still abort the read.
- Windows process enumeration now derives the name from the executable path when
  it is available, so the name and path metadata come from one process
  instance.
- `Module::contains` and module-scoped scans now use a module's exact mappings
  instead of its address span, so readable memory in an unmapped gap (or another
  module mapped inside the span) is no longer treated as part of the module.
- Windows `OpenProcess` can succeed for a terminated process while another
  handle keeps its object alive. `ProcessHandle::open` now checks the signaled
  state and returns `ProcessExited` instead of a handle whose first operation
  fails.
- Windows process/module errors classify `ERROR_FILE_NOT_FOUND` and
  `ERROR_PATH_NOT_FOUND` as `NotFound`, and module enumeration checks the pinned
  handle's liveness before retrying an `ERROR_INVALID_HANDLE`/`ERROR_PARTIAL_COPY`
  race, so an exited target reports `ProcessExited` instead of a vanished module.
- Windows region enumeration now propagates `ProcessExited` when the target dies
  while module paths are being filled, instead of swallowing the error and
  reporting a best-effort path set.
- Windows module-file resolution rejects UNC/network and device-namespace paths
  before opening them, and refuses a PE file whose `SizeOfImage` does not match
  the loaded module. Both prevent a target-controlled path or replaced file from
  being parsed as the module.
- Scan performance: one chunk buffer is reused across ranges and chunks (it is no
  longer zero-filled before every read), module scans skip regions outside the
  module, all-wildcard patterns take a linear path, and Linux path-free scans no
  longer allocate a `PathBuf` per file-backed mapping. Core snapshots are no
  longer re-sorted after the backends sort them, `region_at`/`module_at` find
  one-shot entries without building a map, strings read 4 KiB chunks and move
  valid UTF-8 out of the buffer, and Windows `exe_path` grows a small buffer
  instead of allocating 64 KiB per call.
- Module-name resolution is shared by `Process::module`, module-scoped scans and
  exports. Names use the platform's process-name rules, and a name that matches
  several modules now returns `Error::AmbiguousModuleName` instead of silently
  selecting the first one.

### Tests

- Added fixture targets for a short-transfer page boundary (`BOUNDARY`) and two
  adjacent readable mappings with different protections (`ADJACENT`). Tests
  cover a real `PartialRead` and C-string readable prefix at a mapping end, a
  pattern spanning adjacent mappings, a scan after process exit, the snapshot
  map APIs, a Windows protection round trip on the fixture's `MULTI` target, and
  concurrent code writes to one page.
- Added a synthetic PE export table covering named, forwarded and ordinal-only
  exports, and a real versioned-ELF check comparing a libc export's default
  version address with the fixture's own `dlsym` result.
- The harness now consumes the re-exec'd fixture's new `READY` line and removes
  a uniquely named fixture copy if construction unwinds.

### Gate

Run on the release tree: `just ci`, the release test suite, the
`x86_64-pc-windows-gnu` cross-check/clippy, extra musl and 32-bit Windows
checks, and package-content checks. MSRV 1.85 and native Windows runtime tests
are covered by CI.

## [0.2.0] - 2026-11-08

This release contains breaking changes to the public error types and to several
edge-case behaviours. It also fixes the findings of the 0.1.1 code review.

### Breaking changes

- `Error::ModuleFile.source` is now `memdiver_sys::Error` instead of
  `std::io::Error`, so module-file failures retain the platform error kind and
  raw code. Match the source as an OS error and use `raw_code()` for the raw
  value.
- `Error::AddressRange` now carries `pid`, and `Error::InvalidProtection` now
  carries `pid`, `address` and `len`. Patterns that name every field must add
  the new fields; use `..` for forward compatibility. The `Error` enum remains
  `#[non_exhaustive]`.
- `Process::module_exports`/`module_export` now match module names using the
  platform rules (case-sensitive on Linux, ASCII case-insensitive on Windows)
  and return `Error::AmbiguousModuleName` when a name matches several loaded
  modules. Use the new `module_exports_of`/`module_export_of` methods with a
  `Module` snapshot to target one module unambiguously.
- `Process::open_by_name` no longer returns a handle when the opened process's
  image name cannot be read. An unavailable image name (`Ok(None)`) is treated
  as unverified and the bounded retry ends in `Error::ProcessChanged`. On
  Windows, executable-path query failures are errors instead of a silent
  `None`.
- On Linux, a target `execve` keeps the PID and start time but replaces the
  address space. The pinned memory descriptor then returns zero bytes; reads,
  writes and scans report the new `Error::AddressSpaceReplaced` instead of a
  silent `PartialRead { transferred: 0 }` or an empty scan. Reopen the process
  after an exec.
- `Process::read_c_string`/`read_utf16_string` now return the readable prefix
  when a chunk crosses the end of a mapping, instead of failing even when the
  terminator was readable. A first chunk that transfers zero bytes still fails.
- `Process::protect` on a read-only handle rejects an empty range with
  `Error::ReadOnly` before `Error::InvalidLength`, consistent with the rest of
  the read-only contract.
- Linux modules are now merged by `(device, inode)` rather than rendered path
  text. A deleted mapping and a replacement file at the same path are separate
  modules.
- Pattern scan methods coalesce adjacent readable regions before scanning;
  a pattern spanning a mapping boundary is now found.

### Added

- `RegionMap` and `ModuleMap`, with `Process::region_map` and
  `Process::module_map`, for repeated address/module lookups from one snapshot.
- `Process::module_exports_of` and `Process::module_export_of`.
- `Error::AddressSpaceReplaced`, `Error::ModuleParse`,
  `Error::AmbiguousModuleName` and `Error::PointerChainNull`.
- `memdiver_sys::MAX_MODULE_FILE_SIZE`, `ProcessHandle::read_module_file` and
  `ProcessHandle::regions_without_paths`.
- `ErrorKind::AddressSpaceReplaced` in `memdiver-sys`.

### Fixed

- Versioned ELF exports now prefer the default (non-hidden) symbol version
  instead of whichever compatibility definition appeared last in the dynamic
  symbol table.
- Module files are resolved through the target's mount namespace on Linux,
  checked against the mapped inode, and read only if they are regular files no
  larger than 1 GiB. Device files such as `/dev/zero`, FIFOs and replaced files
  are rejected before parsing.
- Linux `execve` invalidation of the pinned memory descriptor is detected and
  propagated by reads, writes and scans.
- Unmapped Linux addresses (`EIO` from `/proc/<pid>/mem`) are classified as
  `InvalidAddress` rather than a generic I/O error.
- Linux liveness polling reads `/proc/<pid>/stat` into a fixed buffer and only
  reads `/proc/<pid>/comm` when the executable name is unavailable.
- Windows pointer width uses the `IsWow64Process2` machine pair, so 32-bit ARM
  processes on ARM64 are reported as 32-bit.
- Windows module-unload races (`ERROR_INVALID_HANDLE` from a per-module query)
  are retried and reported as a vanished module, not process exit.
- A finite Windows wait timeout of exactly `u32::MAX` milliseconds no longer
  becomes `INFINITE`.
- Windows executable/module paths are preserved as WTF-16 instead of being
  lossily converted; path buffers are reused during enumeration.
- Windows scans no longer enumerate the module list when paths are not needed,
  and region path filling uses binary search.
- C and UTF-16 string reads tolerate a short transfer at the end of a mapping.
- Scan result growth is fallible (`Error::Allocation`); pattern parsing enforces
  its size limit before allocating and truncates malformed tokens in errors.
- `Process::read_value` reads directly into the value instead of allocating,
  zero-filling and copying a temporary buffer.
- Range and protection errors include process/range context; `write_value`
  identifies itself in read-only errors; allocation messages and batch
  allocation are more precise.
- Null pointer chains return `Error::PointerChainNull`.
- Documentation, `AGENTS.md` and the README were updated for the new contracts.

### Tests

- Added regression coverage for versioned exports, target-namespace/device
  module rejection, Linux exec invalidation, page-boundary strings, module
  merging by inode, valid-but-unreadable names, scan limits and range
  coalescing, 32-bit pointer reads, read-only target immutability, Linux code
  writes, Windows protection round trips and unaligned multi-page code writes.
- The fixture harness now has I/O timeouts, cleans up on handshake failures, and
  can launch a uniquely named copy of the fixture for deterministic name-based
  open tests.
- Stabilized wait/liveness tests and added start-time-mismatch, zombie,
  polling-fallback and `POLLHUP` coverage.

### Gate

Run on the release tree: `just check`, the Windows cross-check/clippy for
`x86_64-pc-windows-gnu`, the release test suite, and package-content checks.
MSRV 1.85 and native Windows runtime tests are covered by CI.
