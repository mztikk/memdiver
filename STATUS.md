# Extraction status

- Previous pushed commit: `f520ce7` (`test: make the hinted local claim test tolerate parallel allocation`).
- Previous review task: `md-flaky-hinted-claim-test` (APPROVED, two rounds).
- Current task: `md-nextest` (post-P7, owner-requested): run tests under cargo-nextest (`just test`, `just wine-test`, CI); doc tests stay on `cargo test --doc` (DL-006). Changes AGENTS.md's quality-gate text only; no guarantee is weakened.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review; the owner authorized publishing 0.4.0 once ready. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
