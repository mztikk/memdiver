# Review: md-p7-release-prep
Plan sections / phase ids: extraction-plan-v2 phase P7 (release preparation for 0.4.0); memdiver-extraction skill phase 7
Diff: reports/reviews/md-p7-release-prep.diff
Diff SHA-256: 1e6f0f49b66148a475fa5e78e35fd371a2ea403b05f49802804b952450f2fd0d
Attestation: the committed diff equals the reviewed snapshot; only this record, the snapshot and the P7 verification record were added after approval
Reviewer: extraction-reviewer (agent-8, two rounds; the second confirmed the enriched verification record)
Verdict: APPROVED

Findings (round 1, APPROVED with two MINORs; both fixed in the record and confirmed in round 2):
- MINOR reports/md-p7-release-prep/verification.txt (downstream summary counts only) - disposition: fixed in the record (raw per-suite `cargo test` output for all three downstream runs appended to the verification record, which is editable after approval)
- MINOR the record lacked the exact `cargo publish` commands and the downstream program order (skill P7) - disposition: fixed in the record (the five publish commands in dependency order plus the memdiver-call -> hookrys -> memdiver-inject downstream sequence are now in the verification record and the final report)

Verification: `just ci` (fmt-check, clippy -D warnings, tests, doc tests, docs, x86_64/i686 windows-check and windows-clippy), `just wine-test` (x86_64 and i686 suites), `cargo test --workspace --all-targets --all-features --release`, `just package` — all exit 0. `cargo package --list` for memdiver-sys, memdiver-image, memdiver-core, memdiver-local and memdiver: each contains LICENSE-APACHE, LICENSE-MIT, README.md and sources; no fixture/test-only code; memdiver-integration-tests is publish = false. Downstream: the memdiver-call scratch copy (target/compat/memdiver-call, gitignored, never committed) with the `memdiver = "0.3"` pin replaced by this 0.4.0 path checkout is fully green on Linux (84 tests), Wine x86_64 (77) and Wine i686 (78); raw output is in the verification record. Not run and why: native Windows (Wine only) and live games (no game data).

Ported sources and tests: no new code in P7. The release content (version 0.4.0, CHANGELOG with breaking-changes section, complete README matrix and crate docs, the DL-004 waiver discharge) is a packaging of P1-P6, whose review records name every ported source and test set.

No-degradation check: pass - no code, test, lint, skill or gate changes; the only recorded relaxation is the owner-authorized 0.4.0 publication (STATUS.md and the verification record), replacing the standing no-publish constraint per the owner's instruction.

Waivers: none (both MINORs were fixed in the post-approval verification record, which the gate permits).
