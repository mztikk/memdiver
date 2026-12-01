# Extraction status

- Previous pushed commit: `475b9b4` (`chore: run tests under cargo-nextest`).
- Previous review task: `md-nextest` (see `reports/reviews/md-nextest.md`).
- Current task: `md-review-budget` (post-P7, owner-requested): cap every commit at 5 reviews and tell the reviewer the count and the cap (DL-007). Changes the review gate's process text only (`.agents/` gate and reviewer files, decision log); no code, test, lint or AGENTS.md rule is touched.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review, capped at 5 reviews per commit with the reviewer told the count and the cap (DL-007); the owner authorized publishing 0.4.0 once ready. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
