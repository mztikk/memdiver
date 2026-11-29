# P4 memory trait parity map

Sources: SenLoom `senloom-memory/src/{lib.rs,tests.rs,windows_backend.rs}`; Runeforge `runeforge-core/src/{memory.rs,testing.rs}` generic `FakeMemory`/`MemoryReadExt`/`MemoryWriteExt`/`CycleCheck` portions; existing memdiver `Process`, `Region`, `Error`, pointer/string helpers.

| Source item | memdiver destination / disposition |
|---|---|
| SenLoom `MemoryAccess` read/write/query/regions/is_readable | Object-safe `Memory` with caller-buffer `read`/`read_into`, `write`, `write_code`, `query`, `regions`, `is_readable`; `Process` implements it |
| SenLoom `MemoryExt` typed scalars/array/pointer/string/chain helpers | Blanket `MemoryExt` for `T: Memory + ?Sized`, including generic and `&dyn Memory` callers. Pointer chains intentionally retain memdiver's existing post-dereference offsets and null-as-error contract (DL-002); SenLoom's pre-dereference/`Ok(None)` behavior is not silently claimed as identical. |
| SenLoom `BufferMemory` constructors/read-only/query/snapshot | `memdiver-core::testing::BufferMemory` behind the `testing` feature |
| SenLoom `Protection`, `RegionInfo` | Existing memdiver `Protection` bitflags and `Region` |
| SenLoom `windows_backend::{ProcessMemory,WritableGuard}` | Deferred to P5 `memdiver-local`, not claimed by P4 |
| SenLoom error-conversion and Windows self-access tests | Error variants are represented by `Error::MemoryRange`, `ReadOnly`, `PartialRead/Write` and `UnterminatedString`; live current-process access is deferred to P5 |
| SenLoom `MemoryError` Unmapped/AccessDenied/Partial/Platform | Existing `Error::MemoryRange`, `ReadOnly`, `PartialRead/Write` and OS-context variants |
| SenLoom strict NUL-terminated `read_c_bytes` | `MemoryExt::read_c_bytes_strict` retains the missing-terminator error and rejects a zero window; `read_c_bytes` preserves memdiver's readable-prefix behavior. The strict helper eagerly reads its bounded window, so an unmapped tail is `PartialRead` rather than SenLoom's chunked earlier-prefix result (DL-002). |
| SenLoom `MemoryError::UnterminatedString` | New `Error::UnterminatedString` |
| Runeforge exact-length `read_into` hot-path contract | Required through the caller-buffer trait method with no per-read allocation; typed reads use `Pod` and stack storage |
| Runeforge default `write_code` | Provided default delegates to `write`; backends with scoped protection override it |
| Runeforge `FakeMemory` sparse regions and fault hooks | `BufferMemory` supports multiple mapped regions, injected read faults/short reads and transfer counters |
| Runeforge `read_u32/u64/f32`, strict UTF-8 string | Folded into `MemoryExt`, with UTF-8 strictness represented by `read_c_bytes`/lossy helpers |
| Runeforge `MIN_ADDRESS`, `MAX_ADDRESS_EXCLUSIVE`, `MAX_TRANSFER`, `validate_range` | Stay in Runeforge as WoW policy |
| Runeforge `pid`, `label`, `module_base`, `is_alive`, `start_time`, `detected_build` | Stay as consumer/domain adapters; only an optional zero-default `pid` is supplied for generic error context |
| Runeforge `CycleCheck` Brent detector | Ungated public allocation-free `CycleCheck` utility with its exhaustive prefix/cycle tests; production consumers need no `testing` feature |
| Runeforge `TSHashTable` walkers, fake game/client tables | Stay in Runeforge |

Tests: port SenLoom BufferMemory typed/bounds/read-only/pointer-chain/string/query tests and Runeforge `read_into`, short-read and CycleCheck tests. Add sparse-region/fault/counting coverage and an integration test running identical generic `&dyn Memory` code against `BufferMemory` and the live fixture `Process`.
