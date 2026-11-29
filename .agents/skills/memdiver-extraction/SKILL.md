---
name: memdiver-extraction
description: Use when building memdiver shared memory APIs.
---

# memdiver extraction phases (plan sections 1 and 2)

Repo: `~/repos/memdiver` (GitHub `mztikk/memdiver`, workspace crates `memdiver-sys`, `memdiver-core`, `memdiver`, `memdiver-integration-tests`; 0.3.0 published). Existing invariants in `AGENTS.md` (1-18) and the unsafe policy stay in force; read `.dsh/skills/memdiver-platform-backends`, `-integration-testing` and `-review-gate` before phase 1. Source repos are read-only fixtures:

- SenLoom `~/repos/cold-steel-modding-framework/crates/{senloom-memory,senloom-pattern,senloom-pe}`, `senloom-game/src/{profile.rs,resolve.rs,image.rs}`, `senloom-hook/src/windows_backend.rs` (`CodeAllocation`)
- Runeforge `~/repos/wow-multihack/crates/runeforge-core/src/{memory.rs,testing.rs,detect.rs}`, `runeforge-wow/src/{memory.rs,discovery.rs}`
- Grimoire `~/repos/grimoire/crates/{grimoire-pattern,grimoire-core/src/{pe.rs,anchors.rs},grimoire-game/src/{memory.rs,guarded_copy.rs,objects/memory.rs},grimoire-hook/src/platform.rs,grimoire-proxy/src/bin/grimoire_injector/{win.rs,execution.rs,manual_map.rs}}`

Dependency direction stays one way. New workspace members: `memdiver-image`, `memdiver-local`. `memdiver-core`, `memdiver`, `memdiver-image` are `#![forbid(unsafe_code)]`; unsafe only in `memdiver-sys` and `memdiver-local`.

Task ids below are the review ids (`md-p1-pattern` ...). Split a phase into several commits when it is large (`md-p4-trait-1`, ...). Each phase ends with: README feature matrix updated, CHANGELOG `[Unreleased]` entries (mark breaking changes), `just ci` green, Wine runs recorded where noted.

## P1 `md-p1-pattern`: public slice scanning and unique resolution

- `Pattern` gets public matching over `&[u8]`: `matches_at`, `find_first`, `find_all` (overlapping, deterministic), `find_unique` returning a typed error for zero or several matches, `Pattern::exact(bytes)`. Keep memdiver's nibble masks, `??` and lone `?`, anchor-byte/memchr acceleration and the 1 MiB limit.
- Sources: `senloom-pattern/src/lib.rs` (API shape, `find_unique`, `FindError`, tests), `grimoire-pattern/src/lib.rs` (`resolve_unique` policy: zero or several matches is a failure, never "first match"; tests incl. `tests/`), memdiver `pattern.rs`/`scan.rs`.
- Accept the byte syntaxes of both projects (`48 8B 05 ?? ?? ?? ??`, compact `488B05????????`, as SenLoom does) if memdiver's tokenizer does not already; document the grammar.
- Process-level scanning (`find_pattern*`) reuses the same matcher. Existing public API stays compatible unless a break is justified in the decision log.
- Acceptance: ported test vectors from both source crates pass; property-style test that anchored and unanchored matching agree; benchmark-free but a test over a 16 MiB buffer proves linear behaviour.

## P2 `md-p2-image`: `memdiver-image` (PE32/PE32+, owner decision: SenLoom's parser)

- New safe crate from `senloom-pe` (872 LOC + tests): bounds-checked `PeImage<'a>` over `&[u8]` that works for a file mapping and for a copied loaded region (both layouts: file offsets and loaded RVAs), machine/bitness, sections, data directories, RVA to offset, `read_rva`, exports, imports.
- Parity list must also cover what Grimoire and Runeforge needed: `grimoire-core/src/pe.rs` (file offsets, `raw_bytes`, `is_writable_data`, `loaded_size`) and `runeforge-core/src/detect.rs` (`pe_sections` from a header, `scan_len`). `detect_build`/`find_build` are WoW logic and stay in Runeforge.
- `memdiver-core` module export code switches from goblin to `memdiver-image` for PE; goblin stays for ELF only (drop `pe32`/`pe64` goblin features if nothing else needs them). AGENTS invariant 16 stays (exports come from the module file, bounded, `SizeOfImage` matched against the live image).
- Acceptance: all `senloom-pe` tests ported; every existing memdiver export test still passes; fuzz-style tests for truncated and hostile headers return errors, never panic.

## P3 `md-p3-signature`: signature resolution

- Public types in `memdiver-core` (or `memdiver-image` if it needs the image): `Signature` (name, pattern, optional expected RVA used as evidence, section filter), `Resolve` (from SenLoom `ResolveSpec`: `Match`, `MatchMinus`, `Rel32`, `AbsolutePointer`, `AddressOperand32`, `RipRelative32`), `SectionFilter` (`Any`/`Executable`/`Data`), and resolution over a `PeImage` + bytes (SenLoom `resolve_address_spec`, `scan_image`) and over a live process.
- Grimoire policy preserved as an option: the pattern must be unique AND, if an expected RVA is given, equal to it, otherwise the resolution fails closed (see `grimoire-core/src/anchors.rs` header and `grimoire-pattern::resolve_unique`).
- The data tables (which pattern, which RVA, `AnchorKey`, `Anchor`, `CodePatch`) stay in the projects.
- Acceptance: SenLoom `resolve.rs` and Grimoire pattern/anchor resolution tests ported against synthetic images (Grimoire's `grimoire-core` `testing` feature builds synthetic PE32 images; port that builder into a test-support module or `testing` feature).

## P4 `md-p4-memory-trait`: the memory trait

- `Memory` trait in `memdiver-core`: object-safe (Runeforge passes `&dyn`), `Send + Sync`, methods `read(&self, Address, &mut [u8])`, `write`, `write_code`, `query(Address) -> Result<Option<Region>>`, `regions`, `is_readable`, plus provided helpers. A `MemoryExt` blanket extension (`T: Memory + ?Sized`) gives typed reads/writes (`Pod`), `read_array`, `read_pointer(width)`, C-string and UTF-16 helpers, pointer chains, zero-copy `read_into` (no `Vec` per read) from SenLoom `MemoryExt` and memdiver's existing `Process` helpers.
- `Process` implements it by delegation. `BufferMemory` (SenLoom) becomes a test double in a `testing` feature of `memdiver-core` (sparse regions, protection, fault injection hooks for failing reads as Runeforge's `FakeMemory` and its `FailRead`/`Counting` test doubles need).
- Error type: memdiver `Error` (context, OS code). SenLoom's `MemoryError` variants (Unmapped, AccessDenied, Partial, Platform, UnterminatedString) must be representable.
- Sources: `senloom-memory/src/{lib.rs,tests.rs}`, `runeforge-core/src/memory.rs` (trait contract: exact-length reads, `read_into`, `write_code` default, `start_time`; `MIN_ADDRESS`/`MAX_ADDRESS_EXCLUSIVE`/`MAX_TRANSFER`/`validate_range` are WoW-32-bit policy and stay in Runeforge), `runeforge-core/src/testing.rs` (the generic part of `FakeMemory` only).
- Address type: keep `Address(u64)`; add `From<usize>`/`From<u32>`/`to_usize` helpers and document 32-bit consumers.
- Generic pointer-walk helper from `runeforge-core/src/memory.rs` `CycleCheck` (Brent cycle detection) goes in as a small public utility with its tests; the `TSHashTable` walkers stay in Runeforge.
- Acceptance: a generic function over `&dyn Memory` runs identically against `Process` (integration fixture) and `BufferMemory`; trait-object test; doc tests.

## P5 `md-p5-local`: `memdiver-local` (in-process backend, unsafe allowed, `// SAFETY:` everywhere)

- `LocalMemory` implements `Memory` for the current process with selectable read strategies, ported from Grimoire and SenLoom:
  - `ProcessSelf`: `ReadProcessMemory`/`WriteProcessMemory` on the current-process pseudo handle (Grimoire `InProcessMemory`, SenLoom `ProcessMemory`): fails instead of faulting. Linux: `/proc/self/mem`.
  - `Direct`: direct copy with a page-readability check cached per call batch (Grimoire `DirectMemory`, `VirtualQuery`), with `RegionCache` (+ `with_lasting_bounds` for the image) and the "answer valid until game code runs again" semantics.
  - `Guarded` (i686 Windows only): the `rep movsb` copy with vectored exception handler (Grimoire `guarded_copy.rs`: self-test against a no-access page, a guard page and a released range; guard-page restore; installed once for the process lifetime, never removed). Port the `global_asm!` and its comments exactly; keep the residual-risk note.
  - Mode choice documented with the Wine cost note from Grimoire's `memory.rs` and `guarded_copy.rs` headers.
- Raw typed accessors for known-valid game addresses (`read_unaligned`/`write_unaligned`/volatile variants behind safe-where-possible APIs or `unsafe` ones with a `# Safety` section) so SenLoom's runtime pokes (`cs3_title.rs`, `movie_skip.rs`, `input_hook.rs`) have a home.
- `WritableGuard`/scoped code write (SenLoom `senloom-memory/src/windows_backend.rs`, Grimoire `platform::patch_code`): fail closed, single committed region rule, restores protection on every path, instruction-cache flush for local writes (local backend may flush; remote `write_code` does not, per AGENTS invariant 18).
- Region-cache and snapshot-memory abstractions from `grimoire-game/src/objects/memory.rs` (`RegionCache`, `Region`, `ReadFault`, `SnapshotMemory`, `AccessMemory`, `is_user_pointer`, `range_in_user_space`) move here as generic, game-free items; the object-list walk stays in Grimoire.
- Acceptance: unit and in-process integration tests on Linux; the same on `x86_64-pc-windows-gnu` and `i686-pc-windows-gnu` under Wine (follow `~/repos/memdiver-call/README.md` for the workspace-local prefixes and runner variables); guarded-copy self-test and fault tests run on i686 under Wine; record what Wine cannot prove.

## P6 `md-p6-alloc-protect-query`: allocation, protection, query, discovery

- `memdiver-sys` and `memdiver-core`: allocate executable/data memory in a process, optionally within a signed 32-bit displacement of a target (`allocate_near`, searches free regions in allocation-granularity steps; Windows `VirtualAlloc(Ex)`, Linux local `mmap` with hint and `MAP_FIXED_NOREPLACE` guided by `/proc/self/maps`), `free`, owning RAII handle, local and remote on Windows, local only on Linux (remote Linux allocation returns `Unsupported`, documented in the matrix; do not fake it).
- `protect` for the local process on Linux (`mprotect`), existing remote semantics unchanged. Sources: `senloom-hook` `CodeAllocation::allocate_near`, `grimoire-hook/src/platform.rs` (`alloc_exec`, `free_exec`, `write_exec`, `patch_code`), injector `win.rs`/`execution.rs`/`manual_map.rs` (`VirtualAllocEx`, `VirtualProtectEx`, `VirtualQueryEx`, `VirtualFreeEx`: the remote primitives that memdiver-inject will use).
- Wine/Proton process discovery in `memdiver-core`: extend `ProcessInfo` or add `wine` helpers: from `/proc/<pid>/{comm,exe,cmdline,maps}` classify a Wine process, find the Windows image path and name, tolerate the 15-character `comm` limit. Source: `runeforge-wow/src/discovery.rs` (its tests move too; WoW-specific names stay a parameter).
- Acceptance: near-allocation tests (found within range, refuses when impossible, frees), `x86_64` and `i686` Wine runs, Linux native runs; matrix updated.

## P7 `md-p7-release-prep`

- Version `0.4.0` (breaking changes listed in CHANGELOG), README matrix and crate docs complete, `cargo package --list` for every library crate, docs build with warnings denied.
- Prove downstream compatibility: in a scratch copy (never committed) of `~/repos/memdiver-call`, patch `memdiver` to this checkout and run its tests; record result. If it breaks, list the required changes in `docs/extraction/DOWNSTREAM.md`.
- Do not publish. Final report states exactly what the owner must run to publish, in dependency order (memdiver, then memdiver-call, then hookrys/memdiver-inject).