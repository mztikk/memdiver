# Review: md-p5-local
Plan sections / phase ids: extraction-plan-v2 phase P5 (`memdiver-local`, memory-and-hooking-extraction); memdiver-extraction skill phase 5
Diff: reports/reviews/md-p5-local.diff
Diff SHA-256: 446ead093f0016119e73fc92928ad2b6b4e353db5cbde3fc1cb0f56b90dad332
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval
Reviewer: extraction-reviewer (agent-6, four rounds)
Verdict: APPROVED

Findings (round 1, CHANGES_REQUIRED — all fixed):
- MAJOR crates/memdiver-local/src/platform.rs:310 - silent u64->usize truncation on i686 in query/WritableGuard/copy paths - disposition: fixed (try_from + local_address_fits preflight, i686 tests)
- MAJOR crates/memdiver-local/src/platform.rs:173 - Windows partial transfers dropped the transferred count - disposition: fixed (PartialRead/PartialWrite with both counts, DL-001 zero-count recovery ported to the local read path, boundary test cross-platform)
- MAJOR crates/memdiver-local/src/local.rs:736 - unsafe block without SAFETY comment - disposition: fixed
- MAJOR crates/memdiver-local/src/platform.rs:577 - instruction-cache flush omission unrecorded - disposition: fixed (recorded DL-003(6) + parity + write_code docs; skill permits the local backend not to flush, invariant 18 stands)
- MINOR core/README feature matrix claimed Guarded on Linux - disposition: fixed (Windows i686-only stated everywhere)
- MINOR pid() returned 0 on local backends - disposition: fixed (override std::process::id(), tested)
- MINOR local_address_fits doc/usage - disposition: fixed (doc, test, used by preflight)
- MINOR zero-length reads gated on the thread binding - disposition: fixed (short-circuit first, tested in every mode)
- MINOR read-only non-empty write_code untested - disposition: fixed (unit + integration assertions)
- MINOR WritableGuard multi-page/refusal paths untested - disposition: fixed (windows_guard tests under Wine)
- MINOR frame_stamp 32-bit window undocumented - disposition: fixed
- MINOR local regions always Private/None - disposition: fixed (Linux maps path/kind parsing, Windows Type-based kind; Windows paths scoped in Region::path docs, DL-003(8))
- MINOR last-error captured after std::process::id() - disposition: fixed (captured first everywhere)
- MINOR Win32_System_Kernel feature unused - disposition: fixed (kept: windows-sys gates AddVectoredExceptionHandler/EXCEPTION_POINTERS behind it for the i686 guarded copy; documented in Cargo.toml)
- MINOR read-only backend opened /proc/self/mem read-write - disposition: fixed (read-only descriptor)
- MINOR parity overstated the ported test matrix - disposition: fixed (spanning-block sub-case ported; wording corrected)
- MINOR windows From<io::Error> boundary untested - disposition: fixed

Findings (round 2, CHANGES_REQUIRED — all fixed):
- MAJOR crates/memdiver-core/src/region.rs:90 - Region::path doc contradicted the delivered path behavior - disposition: fixed (doc matches code, DL-003(8))
- MAJOR crates/memdiver-local/src/platform.rs:361 - maps parsing/kind plumbing untested - disposition: fixed (maps_lines_parse_paths_kinds_and_padding, region_kinds_follow_the_allocation_type, local_regions_report_kind_and_paths)
- MINOR parity "(Linux)" on the boundary test - disposition: fixed
- MINOR parity attribution/spanning naming - disposition: fixed
- MINOR DL-003(4) binding-state qualifier - disposition: fixed
- MINOR strict transfer guard asymmetry on reads - disposition: fixed (and the same guard on writes in round 4)
- MINOR multi-page guard test asserted only the restore - disposition: fixed (active PAGE_EXECUTE_READWRITE assertions)

Findings (round 3, APPROVED with waived MINORs — both fixed instead of waived, round 4 confirmed):
- MINOR empty-path maps branch unasserted - disposition: fixed (pathless line -> Private/None case)
- MINOR Windows write branch lacked the strict < len guard - disposition: fixed

Findings (round 4): none. Verdict APPROVED.

Verification: `just ci` (fmt-check, clippy -D warnings, tests, doc tests, docs, x86_64/i686 windows-check and windows-clippy), `just wine-test` (x86_64 and i686 suites under workspace-local Wine prefixes, including the i686 guarded-copy self-test and the windows_guard tests), `cargo test --workspace --all-targets --all-features --release`, `just package` — all exit 0 on the committed tree (reports/md-p5-local/verification.txt). Not run and why: native Windows (no Windows host; Wine only) and live-game validation (no game data in the library).

Ported sources and tests: Grimoire `grimoire-game/src/memory.rs` (InProcessMemory, DirectMemory, DirectSession, word-wise volatile copy, thread binding), `guarded_copy.rs` (rep movsb + VEH, probe, guard restore), `objects/memory.rs` (RegionCache/SnapshotMemory/field readers/is_user_pointer/range_in_user_space) -> `crates/memdiver-local`; SenLoom `senloom-memory/src/windows_backend.rs` (WritableGuard raw per-page protections) and Grimoire `patch_code` (single committed-region rule) -> `WritableGuard`/`LocalMemory::write_code`; memdiver-sys maps rules -> local region path/kind parsing. Grimoire's scheduler `stamp` fast path and its flush step are intentionally omitted (DL-003(3)/(6)); the full source RegionCache/adapter test matrix, including the spanning-block query-count sub-case, is ported (parity map lists every item).

No-degradation check: pass - pre-existing behavior changes are the recorded ERROR_NOACCESS/EIO reclassifications (DL-003(5), tested); no test, lint, rule, or gate was weakened; source repositories untouched.

Waivers: none (both round-3 waived MINORs were fixed and re-reviewed instead).
