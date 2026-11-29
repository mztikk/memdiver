# Review: md-p6-alloc-protect-query
Plan sections / phase ids: extraction-plan-v2 phase P6 (allocation, protection, query, Wine/Proton discovery); memdiver-extraction skill phase 6
Diff: reports/reviews/md-p6-alloc-protect-query.diff
Diff SHA-256: 90e2db98669bef7d808632b02ea783b4849134553c3ab2481a1caccb3f4286fd
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval
Reviewer: extraction-reviewer (agent-7, three rounds)
Verdict: APPROVED

Findings (round 1, CHANGES_REQUIRED — all fixed):
- BLOCKER reports/reviews snapshot - STATUS.md absent from the snapshot (post-snapshot edit) - disposition: fixed (snapshot regenerated with STATUS.md in the changed-file list)
- MAJOR crates/memdiver-core/src/wine.rs:38 - discovery did not extend process pinning (invariant 26): no identity captured, no verify-after-open - disposition: fixed (WineImage.start_time captured from /proc/<pid>/stat via the sys parser, unreadable identity is not a match, WineImage::open_verified verifies identity and image name against the pinned handle, DL-004 records the protocol)
- MAJOR crates/memdiver-sys/src/linux.rs:876 - "never silently moved" unverified where MAP_FIXED_NOREPLACE is ignored; Windows rounded hints - disposition: fixed (every hinted claim verifies base == hint and releases misplaced mappings, unaligned Linux hints refused; sys tests on both platforms)
- MAJOR crates/memdiver-core/src/wine.rs:91 - hand-rolled maps text splitting kept padded-column spaces and read_to_string dropped non-UTF-8 files - disposition: fixed (parser extracted to memdiver-sys/src/maps.rs, byte-exact paths, read as bounded bytes, padded/non-UTF-8 tests)
- MAJOR crates/memdiver-sys/src/linux.rs:956 - protect_local fabricated Protection::empty() when lookup failed - disposition: fixed (fallible lookup before mprotect, abort unchanged on failure)
- MINOR zeroed() blocks without SAFETY comments; free_local/protect_local caller contracts undocumented - disposition: fixed
- MINOR linux.rs doc-comment corruption (mem_io_error) - disposition: fixed
- MINOR test gaps (discovery integration, executable protection, read-only allocate, overclaiming unit-test name) - disposition: fixed (tests/discovery.rs, executable_allocations_report_their_protection, read-only refusals, renamed freed_allocations_do_not_release_twice)

Findings (round 2, CHANGES_REQUIRED — all fixed):
- BLOCKER crates/memdiver-sys/src/maps.rs:83 - unsafe from_encoded_bytes_unchecked with a knowingly false WTF-8 invariant through safe public API - disposition: fixed (lossy decoding off-unix, no unsafe; cfg(not(unix)) test pins the replacement behavior; runs under both Wine prefixes)
- MINOR open_verified skipped identity verification when start_time absent - disposition: fixed (fails closed with ProcessChanged)
- MINOR Windows mismatch-release branch untested - disposition: fixed (unaligned hint over the free range exercises the release, re-claim proves nothing left behind)
- MINOR wine.rs duplicated the sys stat parser - disposition: fixed (memdiver_sys::parse_start_time delegates to parse_stat)

Findings (round 3, APPROVED):
- MINOR DL-004 says "byte-exact paths" without the unix qualifier - disposition: waived (the parity record and all code docs are precise; the wording is amended in the P7 docs commit, which is reviewed separately)

Verification: `just ci` (fmt-check, clippy -D warnings, tests, doc tests, docs, x86_64/i686 windows-check and windows-clippy), `just wine-test` (x86_64 and i686 suites under workspace-local Wine prefixes), `cargo test --workspace --all-targets --all-features --release`, `just package` — all exit 0 on the committed tree (reports/md-p6-alloc-protect-query/verification.txt). Not run and why: native Windows (no Windows host; Wine only) and live-game validation (no game data in the library).

Ported sources and tests: SenLoom `senloom-hook/src/windows_backend.rs` `CodeAllocation::allocate_near` -> core near-window policy (`MAX_NEAR_DISTANCE`, granularity-step hints, owning `Allocation`); Grimoire `grimoire-hook/src/platform.rs` `alloc_exec`/`free_exec` -> sys `allocate_local_at`/`free_local` and `ProcessHandle::allocate`/`free` (write_exec's flush/re-protect stays with the hook engine per DL-003(6)); Grimoire injector `VirtualAllocEx`/`VirtualFreeEx` -> the same remote handle primitives; Runeforge `runeforge-wow/src/discovery.rs` + all its tests -> `memdiver-core::wine` (plus the 15-char comm test, padding/non-UTF-8 maps tests, and the identity protocol per DL-004). Intentional omissions are listed in the parity map (SenLoom `leak()`, Grimoire `write_exec`, Runeforge's Windows `discover`).

No-degradation check: pass - pure additions (the Error enum is non_exhaustive); the maps parser extraction kept linux.rs behavior and tests byte-for-byte; no lint, rule or gate weakened; no new dependencies; source repositories untouched.

Waivers: DL-004 "byte-exact paths" wording (fixed in the P7 docs commit).
