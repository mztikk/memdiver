# Extraction status

- Previous pushed commit: `44d4244` (`docs: cap every commit at 5 reviews (DL-007)`).
- Previous review task: `md-review-budget` (see `reports/reviews/md-review-budget.md`).
- Current task: `md-review-lean` (post-P7, owner-requested): drop the written-evidence layer from the review gate and tell the reviewer to report only concrete defects (DL-008). Changes the review gate's process text and one `AGENTS.md` line (Wine/i686 results go in the commit body); no code, test or lint is touched.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review, capped at 5 reviews per commit with the reviewer told the count and the cap (DL-007), with no written-evidence layer and a reviewer that reports only concrete defects (DL-008); the owner authorized publishing 0.4.0 once ready. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
