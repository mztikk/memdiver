# Review: md-p1-pattern

Plan sections / phase ids: extraction-plan-v2 sections 1, 2 and 5 phase 1; memdiver-extraction P1 (`md-p1-pattern`).
Diff: reports/reviews/md-p1-pattern.diff
Diff SHA-256: 6774ac5dc869dd0e9205bca53d391d8d5772631eba92b8abf5e2ccdb71b734f0
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval.
Reviewer: extraction-reviewer (fresh review of regenerated final snapshot)
Verdict: APPROVED

Findings:
- MINOR README.md - Initial wording implied every fallible operation used `memdiver::Error` - disposition: fixed; process/OS errors and `FindError` are distinguished.
- MINOR crates/memdiver-core/src/pattern.rs - Grimoire's `?55` malformed vector was initially omitted - disposition: fixed and tested.
- MINOR reports/md-p1-pattern/verification.txt - Release evidence and explicit native-Windows/P3-live limitations were initially omitted - disposition: fixed; release tests pass and limitations are recorded.
- Final fresh review: no findings.

Verification: `just ci`, `just wine-test`, and `cargo test --workspace --all-targets --all-features --release` passed without warnings. This covers formatting, host clippy, 162 debug and 162 release host tests, doc tests, docs, x86_64/i686 Windows check/clippy, and 150 tests on each Wine architecture. Windows behavior was exercised under Wine, not native Windows. Grimoire real-client evidence remains P3 scope and is not claimed.

Ported sources and tests: SenLoom `senloom-pattern/src/lib.rs` grammar, exact constructors, overlapping searches, unique errors and deterministic optimized/naive tests -> `memdiver-core/src/pattern.rs`; Grimoire `grimoire-pattern/src/lib.rs` strict zero/many policy and malformed vectors -> the same module; PE-section/RVA and real-client tests deliberately remain P3. Process scanning and typed value scans reuse the public matcher/constructor. See `reports/md-p1-pattern/parity.md`.

No-degradation check: pass. Existing process/value scan behavior, 1 MiB bound, nibble masks, memchr acceleration, safe-crate boundaries, lints and tests remain intact. No dependencies or unsafe code were added.

Waivers: none.
