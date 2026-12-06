# Extraction status

- Previous pushed commit: `1f230dc` (`docs: drop the evidence layer from the review gate (DL-008)`).
- Previous review task: `md-review-lean` (see `reports/reviews/md-review-lean.md`).
- Current task: `md-base-relocations` (post-P7, owner-requested for Shenlong): `memdiver-image` decodes base relocations and reads RVA ranges as the loader maps them at another base (DL-009). Breaking: `PeError` becomes non-exhaustive with two new variants; the 0.5.0 release and the dependent re-releases follow as separate commits.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review, capped at 5 reviews per commit with the reviewer told the count and the cap (DL-007), with no written-evidence layer and a reviewer that reports only concrete defects (DL-008); the owner authorized publishing 0.4.0 once ready, and the 0.5.0 cascade (DL-009) once each repository's gate and review pass. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
