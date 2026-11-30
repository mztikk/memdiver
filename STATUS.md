# Extraction status

- Previous pushed commit: `d061d2b` (`feat: add feature-flagged profiling scopes and memdiver-local benchmarks`).
- Previous review task: `md-profiling-instrumentation` (APPROVED, seven rounds).
- Current task: `md-flaky-hinted-claim-test` (post-P7, owner-requested): make the Windows `memdiver-sys` test `a_second_hinted_local_claim_is_refused_not_moved` race-tolerant. Test-only change; no rule changes.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review; the owner authorized publishing 0.4.0 once ready. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
