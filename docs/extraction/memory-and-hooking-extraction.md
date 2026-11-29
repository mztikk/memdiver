# Extracting memory and hooking code: investigation

Scope: `cold-steel-modding-framework` (SenLoom), `wow-multihack` (Runeforge), `grimoire`, `memdiver`.
Targets: (1) everything memory read/write related goes to **memdiver**; (2) everything hooking related goes to a **new hooking library**.
Status: investigation only. No code was changed. Observations are from reading the repos on 2026-11-28.
**Superseded in part:** decisions, scope, naming and migration order are now in `extraction-plan-v2.md` (sections 2.2 and 4-6 below are replaced by it; the inventory and comparison tables remain valid).

Repo locations (note the odd directory name):

| Project | Path | State |
|---|---|---|
| memdiver | `~/repos/memdiver` (origin `mztikk/memdiver`, 0.3.0 on crates.io) | clean |
| memdiver-call | `~/repos/memdiver-call` (depends on published `memdiver 0.3`) | clean |
| SenLoom | `~/repos/cold-steel-modding-framework` | 22 uncommitted files |
| Runeforge | `~/repos/wow-multihack` | clean |
| Grimoire | `~/repos/grimoire` | 23 uncommitted files |
| hookrys (old hook prototype) | `~/repos/hookrys` | 2 uncommitted files |
| external-memory-whale | `~/repos/external-memory-whale` | parallel attempt at the same memdiver spec (single "Initial commit"); not examined beyond its crate list |

## 1. What exists today

### Memory

| Capability | memdiver | SenLoom | Runeforge | Grimoire |
|---|---|---|---|---|
| Out-of-process read/write, pinned handle, regions, modules, pattern scan, exports | `memdiver-core` (4.8k LOC) + `memdiver-sys` (3.9k) | none | uses memdiver via `runeforge-wow/src/memory.rs` (`MemdiverMemory`) | via runeforge |
| Memory trait | none (concrete `Process`) | `senloom-memory::MemoryAccess` (read/write/query/regions) + `MemoryExt` typed helpers + `BufferMemory` fake | `runeforge-core::memory::MemoryAccess` (adds `pid`, `label`, `module_base`, `write_code`, `start_time`, `detected_build`) + `FakeMemory` in `testing.rs` | implements runeforge's trait twice |
| In-process memory | `Process::open(own pid)` works but is not a designed mode | `ProcessMemory` (ReadProcessMemory on self) + `WritableGuard` (scoped protection change), 1.0k LOC | n/a | `InProcessMemory` (RPM on self, read-only), `DirectMemory` (direct copy, VirtualQuery page cache, `RegionCache`), `guarded_copy.rs` (i686 `rep movsb` + vectored exception handler, 309 LOC); `memory.rs` is 714 LOC |
| Raw volatile pokes | n/a | `movie_skip.rs`, `input_hook.rs` call `write_volatile` directly on game addresses | n/a | `grimoire-lua`, `pathfinder.rs`, `proxy` also touch raw pointers |
| Scoped code write with protection restore | `Process::write_code` | `WritableGuard` | delegates to memdiver | `platform::patch_code` (fail-closed, single-region rule) |

### Patterns and image parsing (not strictly memory, but the same duplication, and the scanners need it)

| | memdiver | SenLoom | Runeforge | Grimoire |
|---|---|---|---|---|
| Pattern | `Pattern` (nibble masks, anchor byte). Slice matching is `pub(crate)`, so it cannot scan a file or buffer | `senloom-pattern` (651 LOC): nibble masks, memchr, `find_all`, `find_unique` | none | `grimoire-pattern` (449 LOC): byte + `??` only, bound to its own `PeImage`, `resolve_unique` fail-on-0-or-many policy |
| PE parsing | goblin (exports only) | `senloom-pe` (1.1k LOC): PE32/PE32+, bounds-checked, exports/imports, works on file or copied memory | `detect::pe_sections` (header-only) | `grimoire-core/src/pe.rs` (439 LOC, PE32 only, file offsets) |

### Hooking

| | SenLoom `senloom-hook` (2.1k) | Grimoire `grimoire-hook` (5.1k, of which ~1.0k is the Warden shield) | hookrys (1.2k + 0.75k macros) |
|---|---|---|---|
| Architectures | x86 + x64, iced-x86 decode/encode | **i686 only** (`compile_error!` otherwise), iced decode only | x86 + x64, iced `code_asm` |
| Relocation | Full: RIP-relative re-encoded, rel jmp/call/jcc re-encoded or via absolute slots, short jcc widened; rejects `ret`, loops, far branches, XBEGIN | None. Rejects ip-relative operands and control flow in the stolen bytes, max 32 stolen bytes | Naive (copies instructions) |
| Trampoline memory | `VirtualAlloc` within ±2 GiB, relay jump for far detours | plain `alloc_exec`, detour must be reachable by `E9 rel32` | allocating / cave-finder strategies, Windows + Linux (`rustix`) |
| Thread safety | Suspend all other threads, **redirect** IPs inside the stolen prologue into the trampoline, resume | Suspend, **abort** if any IP is inside the patched range (`ThreadBusy`) | none |
| Lifecycle | `install`, `install_with(publish)` (publishes trampoline before threads resume), `uninstall`, `keep_alive` leak, per-target reservation | two-phase `prepare` then `activate`, `restore`, **hide/show** (put stock bytes back and reapply, no alloc/lock, for the Warden scan window), `degraded`, `flush_failed`, in-place `Hook::replace` code patches | RAII drop restores |
| Ergonomics | raw addresses | raw addresses | `#[hook_gen]`, `create_hook!`, state-carrying hooks, strategy traits (`HookStrategy`, `TrampolineStrategy`) |
| Quality | production, unit-tested planner on any host | production, host-testable via `TestWriter` | prototype: `println!` debug output in the library, `unwrap`s, `unsafe impl Send/Sync`, no rollback, no relocation guarantees |

Grimoire's design doc considered `retour` and chose a hand-written engine; nothing uses an external hooking crate today.

Callers: SenLoom has 14 detours, all `InlineHook::install_with` + `keep_alive` (input, menu, title, movie skip, render/D3D present, battle FSM). Grimoire hooks are anchor-resolved 3.3.5a client functions plus two in-place code patches.

### Overlap summary

- 3 hook engines, 3 pattern scanners (+ memdiver's), 4 PE parsers, 3 memory abstractions, 3 "write code with restored protection" implementations, 4 independent "read process memory of self via RPM" implementations.
- Address types differ: `GuestAddress(u64)` (SenLoom), `u64` (Runeforge), `usize` (Grimoire hook), `Address(u64)` (memdiver).
- Lint stances differ: memdiver-core and all Runeforge crates `forbid(unsafe_code)`; SenLoom/Grimoire allow unsafe with `undocumented_unsafe_blocks` denied. MSRVs 1.85 / 1.90 / 1.95 / 1.100.

## 2. Recommended target architecture

```
memdiver workspace (existing repo)
  memdiver-sys        OS mechanism (existing) + NEW: allocate/free executable memory (near-address)
  memdiver-core       safe API (existing, forbid unsafe) + NEW public pattern/image/memory-trait modules
  memdiver-local      NEW: unsafe in-process backend (guarded copy, direct reader, region cache)
  memdiver-image      NEW (or module of core): PE/ELF header parsing over &[u8]
  memdiver            facade, re-exports
  memdiver-call       stays in its own repo, unchanged

hook library (NEW repo, name TBD, section 4)
  <hook>-plan         pure planner/relocator/trampoline builder, no OS, any-host tests (from senloom planner)
  <hook>              Hook state machine + Windows/unix backends (alloc via memdiver, thread freeze, icache flush)
  <hook>-macros       typed detour generation (from hookrys)
```

Dependency direction: hook library -> memdiver. Never the reverse. SenLoom, Runeforge, Grimoire -> both.

### 2.1 memdiver additions (everything memory)

1. **A public memory trait** in `memdiver-core`: `Memory` with `read`, `write`, `write_code`, `query(addr) -> Option<Region>`, `regions`, plus an extension trait for typed/pointer/C-string helpers (SenLoom's `MemoryExt`, memdiver's existing `read_value`/`read_c_string`/`resolve_pointer_chain` become provided methods). Implementors: `Process` (external), `LocalMemory` (in-process), `BufferMemory` (behind a `testing` feature; replaces SenLoom's `BufferMemory` and Runeforge's `FakeMemory` core).
   Runeforge's `MemoryAccess` stays, but as a thin domain adapter (it carries `module_base`, `detected_build`, the 32-bit `validate_range`, `MAX_TRANSFER`); it is not game-agnostic and should not move. Its `MemdiverMemory` and Grimoire's two backends become small wrappers over the shared trait.
2. **Public slice scanning on `Pattern`**: `matches_at`, `find_first`, `find_all`, `find_unique` over `&[u8]`. Today they are private, which is why SenLoom and Grimoire each wrote their own scanner. Take memchr anchoring from memdiver, `find_unique` policy and error type from SenLoom/Grimoire. Add `Pattern::exact`. Needed so offline tools (file on disk) and in-process scans share one implementation.
3. **Image parsing** (`memdiver-image` or `core::image`): one bounds-checked PE32/PE32+ (and ELF, already via goblin) header parser over `&[u8]` that works for a file mapping and a copied memory region, with sections, RVA<->offset, exports, imports, data directories. Replaces `senloom-pe`, `grimoire-core::pe`, `runeforge-core::detect::pe_sections`. Open choice: keep goblin or adopt SenLoom's hand-rolled parser (see section 5).
4. **`memdiver-local`** (unsafe allowed, kept out of the forbid-unsafe core): `LocalMemory` with a mode choice
   - `ReadProcessMemory` on the current-process pseudo-handle (Grimoire `InProcessMemory`, SenLoom `ProcessMemory`),
   - direct copy with a `VirtualQuery` region cache and lasting image bounds (Grimoire `DirectMemory`),
   - i686 guarded copy with vectored exception handler (`guarded_copy.rs`; unique and valuable, motivated by Wine syscall cost per the comments in that file).
   Plus raw typed `read_volatile`/`write_volatile` helpers so `movie_skip.rs`/`input_hook.rs` stop open-coding pointer pokes.
5. **Allocation**: `alloc_executable_near(target, size)` and `free` in `memdiver-sys`, with a safe owning handle in `core`. The hook library needs it, and remote allocation (`VirtualAllocEx`/`mmap` via ptrace) is a natural pairing with `memdiver-call`.
6. **Unify protection/region types**: SenLoom's `Protection` enum and `RegionInfo` are subsumed by memdiver's `Protection` bitflags and `Region`.
7. Keep memdiver's invariants (no silent truncation, pinned handles, error with OS code). Add real integration tests for `LocalMemory` (fixture is already in `memdiver-integration-tests`; run on Linux native, and under Wine for i686/x86_64 Windows like memdiver-call does).

### 2.2 What stays in the consumers

- Runeforge: offsets, engine, unit/spell/player readers, `MemoryAccess` adapter, `validate_range`.
- Grimoire: anchors (game-specific signature table), `grimoire-game` readers, build guard, Warden shield policy (`shield.rs`), injector/manual map, Lua bridge.
- SenLoom: game profiles, `Image::from_process`, runtime, proxy DLL, injector.
- DLL proxy/injector/manual-map (`senloom-proxy`, `grimoire-proxy`) are neither memory nor hooking. Out of scope; a later `loader` crate could unify them.

## 3. Hooking library design

Take the best of each rather than picking one:

| Piece | Source | Reason |
|---|---|---|
| Planner / relocator / trampoline builder | SenLoom `planner.rs` (1.0k LOC, host-tested) | Only complete relocator; x86 + x64 |
| Lifecycle state machine: `prepare` (no write), `activate`, `restore`, `hide`/`show`, `degraded`, `flush_failed`, in-place `replace` patches | Grimoire `engine.rs` | Needed by the Warden shield; also makes rollback explicit |
| Thread handling as a pluggable policy: `Redirect` (SenLoom) or `Abort if busy` (Grimoire) or `None` (caller guarantees main thread) | both | Grimoire's shield forbids freezing inside the window; SenLoom needs redirect |
| `install_with(publish)` semantics (trampoline published before threads resume) | SenLoom | Real race it already fixed |
| Per-target reservation (no double hook) | SenLoom | |
| Near allocation with relay jump for far detours | SenLoom + memdiver alloc | |
| Linux/unix trampoline memory | hookrys | Host-testable real hooks on the dev machine |
| Typed detour macros (`#[hook_gen]`, gateway + state) | hookrys-macros | Best ergonomics of the three; rewrite to drop `println!`, `unwrap`, add `catch_unwind` option (SenLoom review C1: 14 detours lack panic containment) |
| `CodeWriter` trait + `TestWriter` | Grimoire | Lets the state machine be unit-tested on any host |

Behavioural contract to preserve (these are regressions if lost):
- Fail closed: any error leaves target bytes unchanged. Verified-original-bytes check for patches.
- Reject rather than guess unrelocatable prologues.
- `hide`/`show` must not allocate, lock, or freeze threads (Grimoire shield invariants).
- Panic never unwinds into the game.
- Hooks can be leaked for process lifetime (`keep_alive`) and uninstall retains the trampoline page.

Platform matrix to commit to: Windows x86 and x64 (including under Wine/Proton, which is how every game here runs); Linux x86_64 for host testing. Everything else out of scope.

## 4. Name

`hookrys` already exists as the user's old prototype (unpublished; crates.io shows 404 for it). Options: reuse the name and repo as the shell for the new design (history shows 26 commits, last Dec 2025; I would keep the macros and discard the engine), or start fresh. Availability checked on crates.io (free): `hookwright`, `detourist`, `gancho`, `hookworm`, `hookdiver`, `detourer`, `rehook`. Taken: `grapnel`, `hookline`.

## 5. Migration order and risks

Order (each step independently shippable, per-commit blocking review as for the other projects):

1. memdiver: public `Pattern` slice scanning + `find_unique`; port SenLoom/Grimoire pattern test vectors. Release 0.4.
2. memdiver: image parser (decide goblin vs hand-rolled first); port `senloom-pe` tests.
3. memdiver: `Memory` trait, `BufferMemory`, typed ext; `Process` implements it.
4. memdiver: `memdiver-local` with all three Grimoire/SenLoom modes + Wine-run integration tests.
5. memdiver: executable allocation API.
6. Hook library: planner first (copy SenLoom planner with tests), then state machine, then Windows backend over memdiver, then macros.
7. Migrate consumers one at a time behind their existing interfaces so diffs stay mechanical: SenLoom first (it already has the cleanest `MemoryAccess` boundary: 13 files use `senloom_memory`), then Runeforge's `runeforge-wow` adapter, then Grimoire (97 `MemoryAccess` references, the 1.0k-line shield, the strictest invariants). Delete `senloom-memory`, `senloom-pe`, `senloom-pattern`, `senloom-hook`, `grimoire-pattern`, `grimoire-hook` engine/platform, `grimoire-core::pe` only after live validation of each game/client.

Risks and unknowns:

- **Uncommitted work** in SenLoom (22 files) and Grimoire (23 files). Migration must start from committed state; the Grimoire handoff rule is main-only commits with review per commit.
- **Grimoire stealth builds.** `grimoire-core/build.rs` generates a compile-time identity for the stealth distributions. A shared published library adds fixed symbol names, panic/error strings, and an identifiable code pattern (`guarded_copy` asm, hook trampoline shape) to those builds. I did not verify how much this matters for the Warden threat model; it needs an explicit decision (feature flag that strips strings and avoids public crate fingerprints, or keep stealth-only code inside Grimoire) before step 7 for Grimoire.
- **Performance.** Grimoire documents that a syscall per read is too slow under Wine for the object manager, which is why `DirectMemory` and the guarded copy exist. The trait must stay zero-cost for hot loops (generic or `read_into` with caller buffers, no `Vec` per read), otherwise Grimoire cannot adopt it.
- **i686 correctness.** Grimoire's code is `compile_error!` on non-x86; both new libraries must keep i686-pc-windows-msvc/gnu in CI (memdiver-call already runs i686 tests under Wine).
- **`forbid(unsafe_code)`.** Runeforge forbids unsafe everywhere; all unsafe must stay behind memdiver-sys/local and the hook backend, which is the intended split.
- **memdiver-call** pins `memdiver = "0.3"`; the new minor must not break it (public additions only, or bump both in lockstep).
- Grimoire consumes Runeforge by path with a pinned rev; the dependency graph is Grimoire -> Runeforge -> memdiver, so memdiver releases must propagate through Runeforge first. Use `[patch.crates-io]` to path/git during development.
- Version/MSRV skew (1.85 to 1.100): pick the lowest the libraries can support; consumers are higher so this is not a blocker.

## 6. Decisions needed from you

1. Hook library name, and whether it reuses the `hookrys` repo or starts fresh.
2. PE parsing: keep goblin in memdiver, or move to the hand-rolled bounds-checked parser from `senloom-pe`.
3. `memdiver-local` as a separate crate (recommended, keeps core `forbid(unsafe_code)`), or inside `memdiver-sys`.
4. Grimoire stealth: shared libraries allowed in stealth builds, or keep that code vendored/feature-gated.
5. `external-memory-whale`: archive it (recommended) or mine it for anything first.
6. Linux-native hooking in scope for v1 (needed for host tests only) or Windows-only first.
