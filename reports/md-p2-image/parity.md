# P2 image parser parity map

Sources read completely: SenLoom `senloom-pe/src/{lib.rs,tests.rs}` and its Cargo manifest; Grimoire `grimoire-core/src/pe.rs`; Runeforge `runeforge-core/src/detect.rs`; existing memdiver PE/ELF export implementation and tests.

| Source item | memdiver-image / core disposition |
|---|---|
| SenLoom borrowed `PeImage<'a>` and header fields | `memdiver_image::PeImage<'a>` with `#![forbid(unsafe_code)]` |
| PE32/PE32+, machine, image base, alignments, timestamps, characteristics | Same public accessors; no game policy |
| Sections, names, virtual spans, executable/writable/code flags | Same API plus Grimoire/Runeforge helpers |
| Data directories and export/import directory lookup | Same API; declared count is additionally bounded by optional-header room |
| File RVA -> offset and `read_rva` | `ImageLayout::File`; ranges must remain file-backed within one header/section range |
| Copied loaded-image support claimed by SenLoom docs | Made explicit and functional with `ImageLayout::Loaded`; loaded RVAs map directly and remain bounds checked |
| Named, ordinal-only and forwarded exports | Same `Export` model and lazy `exports()` decoding; checked counts, ordinal arithmetic and table ranges |
| Named and ordinal imports, IAT RVAs, PE32/PE32+ thunk widths | Same `Import` model and lazy `imports()` decoding; all descriptor/thunk arithmetic checked; explicit descriptor/thunk termination and global decoded-item/string/allocation budgets prevent amplification |
| SenLoom `PeError` variants and result alias | Ported without the SenLoom core-error conversion; parser errors remain typed sources in core |
| Grimoire `raw_bytes`, `loaded_size`, `is_writable_data` | `Section::{raw_bytes,loaded_size,is_writable_data}` |
| Grimoire header/section/range mapping and loaded extent lookup | `PeImage` header mapping, loaded `section_for_rva`, checked `read_rva` |
| Grimoire PE32-only optional magic restriction | Generalized to the owner-selected SenLoom PE32 + PE32+ parser |
| Runeforge `pe_sections` | `PeImage::parse` + `sections()`; zero/truncated/hostile headers return `PeError` |
| Runeforge `PeSection::scan_len` | `Section::scan_len`, preserving virtual-size-zero behavior |
| Runeforge build banner scanning and supported build tables | Intentionally stay in Runeforge as WoW policy |
| Existing goblin PE export parsing | Replaced by `memdiver-image`; forwarders/ordinal-only exports skipped, live-base rebase and bounds retained |
| Existing goblin ELF export parsing/version preference | Unchanged; goblin retains only ELF features |
| Existing bounded module-file and Windows `SizeOfImage` checks | Unchanged |

Tests: port every SenLoom synthetic test, including all truncation lengths, malformed export tables and optional real-game test (environment-dependent, not ignored). Add loaded-layout exports/imports/RVA tests, ordinal imports, Grimoire raw/loaded/writable cases, Runeforge PE32+ and `scan_len` cases, optional-header directory truncation, and deterministic hostile/truncated inputs. Existing memdiver PE export tests and real Linux/Windows module export integration tests remain in force.
