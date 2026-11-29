# Review: setup-tooling

Plan sections / phase ids: STANDARD_RULES start-of-task setup; extraction-plan-v2 sections 1–2 prerequisites; setup-tooling.
Diff: reports/reviews/setup-tooling.diff
Diff SHA-256: b7033aeb28ceb54b7180140ec4d3331f688390d57a94ffb0f78f64bc302d952f
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval.
Reviewer: extraction-reviewer (fresh review of regenerated snapshot)
Verdict: APPROVED

Findings:
- MAJOR reports/setup-tooling/verification.txt - Initial snapshot lacked i686 check/clippy evidence - disposition: fixed; both targets are in `just ci` and pass.
- MAJOR reports/setup-tooling/verification.txt - Initial snapshot lacked Windows execution evidence - disposition: fixed; `just wine-test` runs and passes x86_64 and i686 suites.
- Final fresh review: no BLOCKER, MAJOR, or MINOR findings.

Verification: `just ci` passed without warnings: formatting, host clippy, 153 host unit/integration tests, doc tests, docs, and x86_64/i686 Windows check/clippy. `just wine-test` passed without warnings: 141 tests on each Windows architecture. Wine is not native Windows validation; no native Windows run was performed or claimed.

Ported sources and tests: no extraction implementation ported in setup. Existing `c_string_prefix_at_a_mapping_boundary` now passes on Wine after the DL-001 baseline correction. The existing Windows protection test's replaced-protection assertion was corrected while retaining final restoration and byte checks.

No-degradation check: pass. The review confirmed pinned-handle use, checked arithmetic, bounded recovery, original-error preservation, SAFETY comments, unchanged safe-crate boundaries, and no ignored or weakened tests.

Waivers: none.
