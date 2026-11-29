# Extraction plan v2: everything memory and hooking moves out

Supersedes sections 2.2 and 4-6 of `memory-and-hooking-extraction.md` (inventory and hook comparison there still hold).
Basis: your answers plus a second pass over every `VirtualAlloc/Protect/Query`, `ReadProcessMemory`/`WriteProcessMemory`, `SuspendThread`, raw-pointer and iced-x86 use in SenLoom, Runeforge and Grimoire. No code was changed.

## 0. Decisions

| # | Decision |
|---|---|
| 1 | Hook library lives in the existing `hookrys` repo (name and history only); everything prototype-quality — engine, macros and their interface — is discarded. The design comes from the project code described below. |
| 2 | PE/image parsing moves to SenLoom's `senloom-pe` parser (PE32 + PE32+, exports, imports, works on file or copied memory). |
| 3 | `memdiver-local` is a separate crate. |
| 4 | Stealth: no blocker, code shapes and feature gating accepted. Panic/path strings are handled in the build profile, see section 4. |
| 8 | Injection/manual-map becomes a new `memdiver-inject` crate in the `memdiver-call` repo. |
| 9 | Runeforge's `MemoryAccess` trait is replaced outright by memdiver's; no compatibility shim. |
| 10 | Dependencies use published crates.io versions. Library packages prepare releases; the owner publishes. Local path overrides are development-only and never committed. |
| 5 | `external-memory-whale` is dead; ignore it. |
| 6 | Hooking library supports Linux as well as Windows (x86, x64). |
| 7 | Scope: move everything hooking and memory related out of the three projects. |

## 1. What is left in the projects (target ownership)

Rule: a project keeps only game knowledge (which address, what the bytes mean, when to hook, what to do in the detour). Anything that decides how to read, write, scan, parse an image, allocate, protect, relocate or freeze threads moves.

### Moves to memdiver

| Today | Where | Goes to |
|---|---|---|
| `senloom-memory` (trait, `ProcessMemory`, `BufferMemory`, `MemoryExt`, `WritableGuard`) | SenLoom | `memdiver-core` trait + `memdiver-local` + `testing` feature |
| `runeforge-core::memory::MemoryAccess`, `FakeMemory`, `MemdiverMemory` adapter | Runeforge | memdiver trait directly. Runeforge's `GameClient` holds `M: Memory` plus its own `base`/`build` fields instead of a trait that carries them. Touches ~97 references; `validate_range` (32-bit window) stays as a Runeforge check |
| `grimoire-game/src/memory.rs` (`InProcessMemory`, `DirectMemory`), `guarded_copy.rs` | Grimoire | `memdiver-local` (all three read modes) |
| `grimoire-game/src/objects/memory.rs` (`RegionCache`, `Region`, `ReadFault`, `SnapshotMemory`, `AccessMemory`, `is_user_pointer`, `range_in_user_space`) | Grimoire | `memdiver-local` / core. The object-list walk and snapshot layout stay (game structure) |
| `runeforge-core::memory::CycleCheck` (Brent cycle detection for linked-node walks) | Runeforge | memdiver pointer-walk helper. The `TSHashTable` walkers stay (WoW structure) |
| Raw pointer reads/writes of game addresses: `cs3_title.rs` (15), `movie_skip.rs` (6), `input_hook.rs`, `cs3_input.rs`, `cs4_input.rs`, `capture.rs` | SenLoom | typed `LocalMemory`/local-pointer accessors; no `unsafe` left in the runtime for game memory |
| `senloom-pattern`, `grimoire-pattern`, `runeforge-core::detect::pe_sections`, `grimoire-core::pe`, `senloom-pe` | all | one `Pattern` (public slice scanning, `find_unique`) and one image parser (the `senloom-pe` one) |
| Signature resolution mechanics: SenLoom `ResolveSpec` (`Match`, `MatchMinus`, `Rel32`, `AbsolutePointer`, `AddressOperand32`, `RipRelative32`), `SectionFilter`, `resolve_address_spec`, `scan_image`; Grimoire `resolve_unique`, expected-RVA cross-check | SenLoom, Grimoire | memdiver `Signature` + `Resolve` types. The anchor tables (the actual patterns and RVAs, `AnchorKey`, `Anchor`, `CodePatch` data) stay as game data |
| Injector low-level calls: `VirtualAllocEx`, `VirtualProtectEx`, `VirtualQueryEx`, `Read/WriteProcessMemory`, `VirtualFreeEx` in `grimoire_injector/win.rs`, `execution.rs`, `manual_map.rs`; `grimoire-loader/inject.rs` | Grimoire | memdiver remote allocate/protect/free/query (all missing today) |
| Manual-map logic (map sections, relocations, imports, TLS, call DllMain) and remote-thread execution | Grimoire | needs memdiver + image parser + remote execution (`memdiver-call`). See decision A |
| Wine/Proton process classification from `/proc` (`comm`, `exe`, `cmdline`, `maps`) | `runeforge-wow/discovery.rs` | memdiver process discovery (it already lists processes; add "is this a Wine process, which prefix, which Windows image") |

### Moves to hookrys

| Today | Where | Goes to |
|---|---|---|
| `senloom-hook` (planner, relocator, `InlineHook`, `CodeAllocation`, thread redirect, `keep_alive`) | SenLoom | hookrys core |
| `grimoire-hook/engine.rs`, `platform.rs` (Hook state machine, ThreadFreeze, patch_code, `Hook::replace`) | Grimoire | hookrys core |
| Generic part of `shield.rs`: hide all patches, run a callback, show again, stats ring (`run_with_hooks_hidden`, `WindowStats`, `StatsRing`, `WritePass`) | Grimoire | hookrys `HookSet::hidden(|| ...)` with the no-alloc / no-lock / no-freeze contract. The Warden decision logic (builtin-module identification, vtable offsets, terminal-state policy) stays: it is game policy |
| Boilerplate around each detour: `OnceLock<Mutex<Option<InlineHook>>>`, trampoline in a static, `install_with` + `keep_alive` (14 sites in SenLoom, the `install_*` functions in `grimoire-hook/lib.rs`) | both | `#[hook_gen]`/`create_hook!`-style macros and a registry. Detour bodies and the list of what to hook stay in the projects |
| `catch_unwind` around detours (SenLoom review finding C1: 14 detours lack it) | SenLoom | macro option on by default |
| `iced-x86` dependency | SenLoom, Grimoire | only hookrys |

### Stays (not memory, not hooking)

Game offsets and readers, anchor data tables, object-list/snapshot layouts, rotation/pathfinder/combat logic, Lua bridge (`grimoire-lua`; its raw slices are FFI over Lua's own buffers), DLL proxy export forwarding (`senloom-proxy`, `grimoire-proxy` `exports.rs`/`real.rs`/`crash.rs`), Warden policy, config/logging.

## 2. memdiver after the extraction

```
memdiver-sys     OS mechanism. NEW: remote and local allocate (near-address), free, protect (Linux too via mprotect/ptrace-free paths),
                 query (VirtualQuery/VirtualQueryEx, /proc maps)
memdiver-core    safe API, forbid(unsafe_code). NEW: Memory trait + ext, public Pattern slice scan, Signature/Resolve,
                 remote allocation handle, pointer-walk helpers
memdiver-image   NEW: PE32/PE32+ (+ ELF) parser from senloom-pe, plus goblin only if still needed for ELF
memdiver-local   NEW: unsafe in-process backend: ReadProcessMemory-on-self, direct copy + region cache, i686 guarded copy (VEH),
                 raw typed pointer accessors, scoped code write
memdiver         facade
```

Keep: pinned handles, no silent truncation, OS error codes, integration fixture. The new crates get the same quality gate (`just ci`, Windows target check/clippy) plus i686 and Wine runs as in memdiver-call.

Hot-path requirement from Grimoire: the trait has caller-buffer `read_into`, no per-read `Vec`, and `LocalMemory` stays usable generically (monomorphised) so object-manager reads are not slower than today.

## 3. hookrys after the extraction

Only the repo and name are reused. The prototype engine, macros, macro interface and Linux cave-finder work are deliberately discarded; keep `hookrys-macros` only if a macro design written from the projects' detour patterns needs it. Section 3.1 is therefore a record of why the prototype interface was not kept, not a design constraint. The planner comes from SenLoom, the lifecycle state machine from Grimoire, and any macro layer is written fresh to match the detour patterns of both projects.

### 3.1 Are the hookrys macros compatible with how the projects hook?

Short answer: the macro surface fits, the current expansion does not. Checked by reading `hookrys-macros/src/lib.rs`, SenLoom's 14 detours (`input_hook.rs`, `movie_skip.rs`, `render.rs`, `cs3_*`, `cs4_input.rs`, `reverie_input.rs`, `battle_fsm.rs`) and Grimoire's detours in `grimoire-hook/src/lib.rs`, and by running two probes in a scratch copy of hookrys (`~/.hermes/cache/scratch/hookrys-check`).

How the projects hook today: `unsafe extern "<abi>" fn detour(args) -> ret` (`thiscall`, `system`, `win64`, `C`), the original's address in a `static AtomicUsize` that is published by `install_with(|trampoline| ...)` before other threads resume, a `trampoline == 0` guard, the original called through a `transmute` to a typed fn pointer, the body wrapped in `catch_unwind` (`detour_body!`), and the hook leaked with `keep_alive`.

What fits: a typed detour that receives the gateway as first parameter (`#[hook_gen] fn detour(gateway: extern "..." fn(..), args..)`), the ABI copied from the declared fn type, an arbitrary target-address expression (needed for vtable entries resolved at runtime, as in `render.rs`), optional state, and one generated `create_<name>_hook(target)` per detour. This removes about 25 lines of identical boilerplate per detour.

What does not fit the current expansion (both defects reproduced):
1. **Lock held across the whole detour.** The generated wrapper keeps the `Mutex` guard alive while it calls the user function and the gateway. A detour that re-enters the hooked function hangs (probe `reentrant_detour` timed out, exit 124), and two threads calling a hooked function are serialised (probe: a 300 ms detour took 300 ms for one thread and 600 ms for the second). Game code does recurse and render/UI hooks run on several threads, and the input and Idle hooks are on hot paths.
2. **Uninitialised window.** The holder is filled after the hook is installed, and an unfilled or poisoned holder calls `panic!`, which aborts the game across an `extern` boundary. The projects solved this with `install_with` publication.
3. **Tied to the old engine.** The expansion names `TrampolineHook::new_default`, `HookStrategy` and `TrampolineHookOptions`; the engine is being replaced (and at HEAD it does not compile on Linux; the uncommitted working copy does not either, its cave-finder port still references Win32 types; its engine also panics with an index-out-of-bounds in `hook.rs:244` for a prologue containing a `call`).
4. **Safe-looking but unsound.** `create_hook!` transmutes the gateway to a user-declared type inside a safe macro; a wrong signature is undefined behaviour. Variadic targets are dropped silently (Grimoire's variadic `FrameScript_SignalEvent` is outside macros anyway).
5. No `catch_unwind` (SenLoom's `detour_body!`), and no `unsafe extern` types.

Decision (superseded by decision 1 in section 0): none of the prototype is kept. Section 3.1 stays as the evidence for that decision: it shows the interface was unsafe for the real detour patterns. Any macro layer is designed fresh from the two project patterns (typed detour + gateway, published trampoline, catch_unwind, lock-free) rather than from `hookrys-macros`.
- per-hook `static` slot with atomics (lock-free, re-entrant, concurrent), trampoline published through `install_with`, state behind `&'static` or `Arc` loaded atomically;
- accepts `unsafe extern "thiscall"/"system"/"win64"/"C"` fn types; the generated install function is `unsafe` (caller vouches for the signature);
- explicit `fallback` for the empty-slot case (default value) instead of `panic!`;
- optional `catch_unwind` (default on). Note: Grimoire builds with `panic = "abort"`, so there the guard is inert and the rule stays "a detour must not panic";
- regression tests: the two probes above (re-entrancy, concurrency), plus thiscall/win64 shape tests on Windows/Wine.

What stays outside the macros and uses the plain API: runtime-resolved or per-instance vtable hooks installed from inside other detours (`render.rs`), in-place code patches (`Hook::replace`), grouped hide/show for the Warden window, and the fan-out of the two post-call lifecycle detours. The macros are a convenience layer over the same `Hook` type, not the only way in.

Proposed layout (inside the existing `hookrys` workspace):

```
hookrys-plan     pure: decode, relocate, build trampoline + patch (SenLoom planner), host-testable on any OS
hookrys          Hook / HookSet state machine (prepare, activate, restore, hide, show, replace-patch), reservation,
                 thread policy (Redirect | AbortIfBusy | None), publish-before-resume, keep_alive
                 backends: windows (x86, x64), unix (x86_64): near alloc via memdiver, icache flush, thread freeze
hookrys-macros   hook_gen / create_hook / state / catch_unwind option
```

Depends on `memdiver` (read prologue, protection-aware code write, near allocation). Never the reverse.

Behavioural contract (carried over from section 3 of v1): fail closed, reject rather than guess, hide/show with no alloc/lock/freeze, panics never unwind into the game, leaked hooks keep their trampoline page.

Linux scope: x86_64 native processes, usable in host tests and for hooking native Linux programs. Thread redirect on Linux needs a different mechanism than Windows (signals or ptrace-free stop-the-world is not available in-process); v1 can offer `Redirect` on Windows and `AbortIfBusy`/`None` on Linux, with the limitation documented.

If you later prefer a clean slate instead of hookrys, free names on crates.io today: `hookwright`, `detourist`, `gancho`, `hookworm`, `hookforge`, `hookloom`, `detourkit`, `jumpgate`, `hookshot`, `hookpoint`. Taken: `tethys`, `prologue`, `grapnel`, `hookline`.

## 4. Stealth, explained

You are right: everything is compiled in and statically linked into `grimoire_proxy.dll`. "Shared library" in my first note was misleading; there is no extra DLL. The real question is only what ends up inside that one binary and whether moving code between crates changes it.

What I found in `docs/plans/M7-WARDEN.md` and `grimoire-core/build.rs`:
- The detection surface Grimoire already tracks is: loaded modules, the proxy DLL on disk, inline-hook bytes in the client, the added Lua state, and memory signatures. The stealth build randomises the addon/Lua chunk token per build and installs the scan shield.
- The binary already contains `runeforge-core`, `iced-x86`, `windows-sys`, `std`, and Grimoire's own crates. The same logic in `memdiver-local` and `hookrys` instead of `grimoire-hook`/`grimoire-game` does not add a new kind of exposure.

Remaining, much smaller points:
1. Strings and paths: panic locations and error text embed crate names and file paths (`memdiver-0.4.x/src/...`). Grimoire's own paths are already in the binary, so this is not new. Which build settings remove them (checked against the installed toolchain, rustc/cargo 1.100.0, and the current `release` DLLs in `grimoire/target`):
   - `strip = "symbols"` (stable profile setting) removes the symbol table and, on the gnu target, the DWARF debug info that `debug = "line-tables-only"` puts in the DLL. It does not touch panic-location strings, which sit in `.rodata`. Grimoire keeps `strip = "none"` in `release` and strips in `verify-stealth` after the symbolized DllMain check; a `release-stealth` profile with `strip` set would break that check, so keep the current flow.
   - `panic = "abort"` (already set) drops unwinding but keeps the location strings.
   - The profile option `trim-paths` is still nightly-only in cargo 1.100 (`cargo -Z help` lists it under `-Z trim-paths`), so it is not usable on the pinned stable toolchain.
   - Stable alternative: `--remap-path-prefix` through rustflags (`.cargo/config.toml` or the stealth `just` recipes). It rewrites the prefixes, e.g. `/home/user/.cargo/registry/src/...`, `/home/user/.rustup/toolchains/...` and `/rustc/<hash>/` to neutral values. Today the unstripped release DLL contains about 2,350 `.rs` path strings, including your home directory path.
   - Removing the location strings entirely needs nightly `-Zlocation-detail=none`; not available on the pinned 1.100.0. What remains after remapping are short relative names such as `lib.rs`.
   So the decision is: stealth recipes add remap flags for `$HOME`, cargo registry, rustup toolchain and workspace root, plus the existing post-build strip. `verify-stealth` gains a check that no `/home/` or registry path survives.
2. Public code has known byte shapes. That only matters if a server-supplied check scans for them. Nothing in the plan suggests that; unverified.
3. Real engineering requirement: features the stealth build must not contain (dev hooks, verbose error formatting, logging) have to stay feature-gated in the new crates, and the shield's "no alloc, no lock, no freeze while hidden" contract has to be part of hookrys' tested API.

Conclusion: not a blocker. After migrating Grimoire, run its existing `verify-stealth` and the live Warden qualification again.

## 5. Order of work

Each step is independently shippable and gets the per-commit blocking review you require.

1. memdiver: public `Pattern` slice scanning + `find_unique`; port SenLoom/Grimoire pattern tests.
2. memdiver: `memdiver-image` from `senloom-pe` (+ tests), replacing goblin for PE.
3. memdiver: `Signature`/`Resolve` from SenLoom `ResolveSpec` and Grimoire `resolve_unique`.
4. memdiver: `Memory` trait, `BufferMemory`, ext helpers; `Process` implements it.
5. memdiver: `memdiver-local` (three read modes, region cache, raw typed accessors, scoped code write) with i686/x64 Wine tests.
6. memdiver: allocate/free/protect/query for local and remote; Wine-aware process discovery.
7. hookrys: commit or drop the 2 uncommitted files; add `hookrys-plan` (SenLoom planner + tests), state machine (Grimoire tests with a test writer), Windows then unix backends, macros.
8. Migrate SenLoom (cleanest boundary, 13 files use `senloom_memory`, 14 hook sites). Delete `senloom-memory`, `senloom-pe`, `senloom-pattern`, `senloom-hook`.
9. Migrate Runeforge (`GameClient` over the memdiver trait; delete the trait, `FakeMemory` core, `MemdiverMemory`, `pe_sections`, discovery helpers).
10. Migrate Grimoire last (strictest invariants, plus the injector). Delete `grimoire-pattern`, `grimoire-core::pe`, `grimoire-hook` engine/platform, `grimoire-game` memory/guarded_copy.
11. Per project: delete old code only after the live validation that project already uses (SenLoom live game runs, Grimoire live client and the stealth Warden runs).

Constraints for the migration:
- SenLoom (22 files) and Grimoire (23 files) have uncommitted changes; start only from a committed state.
- Grimoire depends on Runeforge by path with a pinned rev, so memdiver changes reach Grimoire through Runeforge. Local `[patch.crates-io]`/path overrides are development-only and never committed; publish memdiver 0.4 (then memdiver-call 0.4 and memdiver-inject) before the final switch, and pin the published versions in consumer manifests.
- `memdiver-call` pins `memdiver = "0.3"`: either keep additions backwards compatible or release both together.
- `forbid(unsafe_code)` in Runeforge stays satisfiable: all unsafe ends up in `memdiver-sys`, `memdiver-local` and the hookrys backends.

## 6. Resolved

- Injection / manual map: new `memdiver-inject` crate in the `memdiver-call` repo (memory writing plus remote execution; memdiver cannot depend on `memdiver-call`, which depends on published memdiver). It uses memdiver's remote allocate/protect/write, the image parser, and `memdiver-call` for remote execution, and replaces `grimoire_injector/{win,execution,manual_map}.rs` and `grimoire-loader/inject.rs`.
- Runeforge's `MemoryAccess` trait is deleted and replaced by memdiver's; `GameClient` takes `M: Memory`. No shim.

Nothing is open. The handoff package is written at `/home/user/extraction-handoff/` (six numbered work packages, shared review tooling, contract copies).
