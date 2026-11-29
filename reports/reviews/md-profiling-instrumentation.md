# Review: md-profiling-instrumentation
Plan sections / phase ids: post-P7, owner-requested (not an extraction-plan-v2 phase): feature-flagged `profiling`/puffin scopes in the library crates, Criterion benchmarks for memdiver-local, MSRV 1.85 -> 1.92, windows-sys 0.59 -> 0.61. Rule changes recorded in DL-005 and STATUS.md.
Diff: reports/reviews/md-profiling-instrumentation.diff
Diff SHA-256: 2c9b4aa2e5a19b23215f630992844f6f40be7409c4456ac4a74aa799a862503c
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval (reports/md-profiling-instrumentation/verification.txt is part of the reviewed snapshot)
Reviewer: extraction-reviewer (seven rounds; rounds 1-5 CHANGES_REQUIRED, rounds 6 and 7 APPROVED)
Verdict: APPROVED

Findings (all fixed unless noted):
- round 1 BLOCKER crates/memdiver-sys/src/windows.rs, crates/memdiver-local/src/platform.rs - instrumented write inside the writable-protection window of write_code - fixed (uninstrumented `write_unprofiled` helpers)
- round 1 BLOCKER memory.rs / local.rs - scopes on caller-buffer read paths, cold DirectSession read reached an instrumented query - fixed (`query_region_unprofiled`; DirectSession never records); the remaining allocation while puffin records is a recorded opt-in exception to invariant 19 (AGENTS.md, DL-005(5), STATUS.md)
- round 1 MAJOR Allocation::drop reached instrumented free - fixed (free scopes removed)
- round 1 MINOR tests/lint reason/facade wording - fixed (frame-based off/on/off assertions, `reason` on the allow, facade documented as forwarding-only)
- round 2 BLOCKER protection-change scopes (protect, protect_local) - fixed (removed)
- round 2 BLOCKER Process::write_code/protect called instrumented sys methods under protection_lock - fixed (sys scopes removed; core `Process::write_code` scope declared before the lock)
- round 2 BLOCKER STATUS.md/memory.rs claims - fixed (STATUS lists both relaxations; memory.rs doc qualified)
- round 2 MAJOR raw allocation scopes before an owner exists - fixed (removed)
- round 2 MAJOR benches/tests wrote through shared-reference addresses - fixed (owned `allocate_local` mappings, fixture CODE target)
- round 3 BLOCKER Process::protect scope - fixed (removed entirely)
- round 3 BLOCKER Linux write_code under protection_lock used instrumented write - fixed (Linux `write_unprofiled`; test asserts only `Process::write_code` records for it)
- round 3 MAJOR protection restoration unverified in the profiling test - fixed (CODE page region protection compared before/after)
- round 3 MINOR DL-005 one long line - fixed (numbered list)
- round 4 MAJOR verification record merged host and Wine results - fixed (regenerated, one command per entry)
- round 4 MAJOR memdiver-local package included tests/benches - fixed (`exclude = ["benches/", "tests/"]`, package list recorded)
- round 4 MINOR DL-005(6) local helper Windows-only - fixed
- round 5 MAJOR CI MSRV command mismatch - not a workflow mismatch (CI used `+1.92.0` throughout; the record said the local alias `+1.92`); fixed by running and recording the exact CI commands, including the Windows MSRV check
- round 5 MINOR README facade wording, unreleased feature, Wine runner settings and flake-rate wording - fixed
- round 6 MINOR README snippet lacked a direct `profiling` dependency, typo - fixed (round 7 APPROVED)

Verification: see reports/md-profiling-instrumentation/verification.txt. `just ci` exit 0 (298 tests); `cargo +1.92.0 check ... --all-features --locked` for Linux and x86_64-pc-windows-gnu exit 0; `cargo package --list` for the five publishable crates exit 0; default-feature clippy and tests exit 0 (296 tests); Wine x86_64 (286 tests, one re-run after the pre-existing flake below) and i686 (287 tests) exit 0, including both profiling tests. Not run: native Windows, cargo +1.85 (MSRV is now 1.92), live games, a full `cargo package -p memdiver-local` verify (the registry memdiver-core 0.4.0 lacks the new feature until release).

Ported sources and tests: none (not a migration). New tests: crates/memdiver-local/tests/puffin_scopes.rs, crates/memdiver-integration-tests/tests/profiling.rs; new benchmark crates/memdiver-local/benches/local_reads.rs.

No-degradation check: pass, with two recorded relaxations of AGENTS.md rules: MSRV 1.85 -> 1.92 (DL-005(1)) and one opt-in exception to invariant 19 while puffin records (DL-005(5)). The CI MSRV job keeps its checks (`--all-features --locked`, Linux and Windows) on 1.92.0. Clippy lints enabled by the new MSRV were applied mechanically (let chains, is_multiple_of, as_chunks) with no behaviour change.

Waivers: none. Known and not fixed (out of scope, disclosed): memdiver-sys `a_second_hinted_local_claim_is_refused_not_moved` fails intermittently under Wine in parallel runs; reproduced on the unmodified baseline 18622d9 (6/40 vs 10/40 on this tree, inconclusive difference; alone and with --test-threads=1 it passes). Recommended as a separate fix.
