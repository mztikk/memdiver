# Review: md-p4-memory-trait

Plan sections / phase ids: extraction-plan-v2 sections 1, 2 and 5 phase 4; memdiver-extraction P4 (`md-p4-memory-trait`).
Diff: reports/reviews/md-p4-memory-trait.diff
Diff SHA-256: d717818a323630dbe4302ba4097f0d2cd527e6ef21f205741ac9595b4cba586e
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval.
Reviewer: extraction-reviewer (final fresh review after two remediation cycles)
Verdict: APPROVED

Findings:
- MAJOR crates/memdiver-core/src/testing.rs - CycleCheck was gated behind `testing` - disposition: fixed; moved to ungated `pointer.rs` and re-exported for production.
- MAJOR crates/memdiver-core/src/testing.rs - Short faults claimed a visible prefix without copying it - disposition: fixed; mapped prefixes are copied and prefix recovery is tested.
- MAJOR reports/md-p4-memory-trait/parity.md - Chain/string/P5 semantic differences were hidden - disposition: fixed; parity rows and DL-002 name every difference.
- MAJOR crates/memdiver-core/src/memory.rs - `read_c_bytes(_, 0)` documented an error that did not occur - disposition: fixed; behavior aligned.
- MINOR crates/memdiver-core/src/memory.rs - `is_readable` empty-range documentation was wrong - disposition: fixed.
- MINOR crates/memdiver-integration-tests/tests/memory_trait.rs - Typed helpers lacked unaligned coverage - disposition: fixed on both backends.
- MINOR crates/memdiver-core/src/memory.rs - Alias helpers/default pid lacked direct tests - disposition: fixed.
- MINOR crates/memdiver-core/src/memory.rs - `Process::is_readable` repeatedly re-enumerated regions - disposition: fixed with one enumeration and documented query cost.
- MAJOR crates/memdiver-core/src/memory.rs - The zero-window remedy initially lacked its mandated tests - disposition: fixed for both strict and prefix APIs.
- MINOR crates/memdiver-core/src/testing.rs - Fault-before-mapping ordering was undocumented in tests - disposition: fixed with an unmapped-range test.
- MINOR crates/memdiver-core/src/testing.rs - `map_region`/`inject_read_fault` error documentation was incomplete - disposition: fixed and tested.
- Final fresh review: no findings.

Verification: `just ci`, `just wine-test`, and `cargo test --workspace --all-targets --all-features --release` passed without warnings. This covers 215 debug and 215 release host tests, doc tests/docs, x86_64/i686 Windows check/clippy, and 203 tests on each Wine architecture. Native Windows was not run. No game-specific fake data or live game validation is included.

Ported sources and tests: SenLoom `senloom-memory/src/{lib.rs,tests.rs,windows_backend.rs}` trait/helpers/BufferMemory and tests -> `memory.rs`/`testing.rs`, with P5 backends explicitly deferred; Runeforge `runeforge-core/src/{memory.rs,testing.rs}` generic hot-path, fault and Brent `CycleCheck` behavior/tests -> the same modules. WoW address limits and fake client tables stay in Runeforge. See `reports/md-p4-memory-trait/parity.md` and `docs/extraction/DECISION_LOG.md` DL-002.

No-degradation check: pass. Existing Process behavior remains; the additions are safe-core APIs and a feature-gated deterministic double. No new dependencies or unsafe code.

Waivers: none.
