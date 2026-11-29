# Review: md-p3-signature

Plan sections / phase ids: extraction-plan-v2 sections 1, 2 and 5 phase 3; memdiver-extraction P3 (`md-p3-signature`).
Diff: reports/reviews/md-p3-signature.diff
Diff SHA-256: c963d411379eaef961b4a35f9b663431860a53c11d4e476528c92711b32408d0
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval.
Reviewer: extraction-reviewer (final fresh review after two remediation cycles)
Verdict: APPROVED

Findings:
- MINOR crates/memdiver-core/src/signature.rs - Final null resolved address was not rejected - disposition: fixed and tested.
- MINOR reports/md-p3-signature/parity.md - RVA-space relative-target residual was unnamed - disposition: fixed.
- MINOR reports/md-p3-signature/parity.md - Grimoire unavailable-section skip behavior was unnamed - disposition: fixed with fail-closed disposition.
- MINOR crates/memdiver-core/src/signature.rs - Operand/instruction offsets were not bounded by the matched pattern - disposition: fixed and documented.
- MINOR crates/memdiver-core/src/signature.rs - Exact ambiguity count was weakly asserted - disposition: fixed with exact count 3.
- MINOR reports/md-p3-signature/parity.md - Inline synthetic-builder deviation from Grimoire `testing` was unnamed - disposition: fixed; sharing deferred to P4 testing support.
- MINOR crates/memdiver-core/src/signature.rs - New fail-closed paths initially lacked direct tests - disposition: fixed with `fail_closed_validation_rejects_null_and_out_of_pattern_operands`.
- Final fresh review: no findings.

Verification: `just ci`, `just wine-test`, and `cargo test --workspace --all-targets --all-features --release` passed without warnings. This covers 197 debug and 197 release host tests, doc tests/docs, x86_64/i686 Windows check/clippy, and 185 tests on each Wine architecture. `live_module_resolution_matches_offline_file_evidence` passed on x86_64 and i686 Wine. Native Windows was not run. Consumer anchor tables were not resolved against owner-supplied binaries.

Ported sources and tests: SenLoom `senloom-game/src/resolve.rs` six `ResolveSpec` rules, section filters, evidence and malformed/missing/ambiguous tests -> `memdiver-core/src/signature.rs`; Grimoire `grimoire-pattern/src/lib.rs` unique-and-expected-RVA policy and tests -> the same module. Game-specific keys, required flags, `Anchor`/`CodePatch` tables and WoW synthetic resource data stay in consumers. See `reports/md-p3-signature/parity.md`.

No-degradation check: pass. P1/P2 behavior remains unchanged; signature resolution is purely additive and read-only. No new dependencies or unsafe code.

Waivers: none.
