# Extraction status

- Previous pushed commit: `18622d9` (`chore: prepare release 0.4.0`).
- Previous review task: `md-p7-release-prep` (APPROVED).
- Current task: `md-profiling-instrumentation` (post-P7, owner-requested): feature-flagged `profiling`/puffin scopes in the library crates (the `memdiver` facade only forwards the feature), `memdiver-local` benchmarks, MSRV 1.92 and `windows-sys` 0.61 (DL-005).
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review; the owner authorized publishing 0.4.0 once ready. DL-005 records two relaxations of AGENTS.md rules in this task: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
