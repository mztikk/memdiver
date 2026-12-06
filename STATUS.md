# Extraction status

- Previous pushed commit: `05f65d1` (`feat(image): decode base relocations and read RVA ranges as the loader maps them`).
- Previous review task: `md-base-relocations` (see `reports/reviews/md-base-relocations.md`).
- Current task: `md-release-0-5-0` (DL-009): bump the workspace and all publishable crates to 0.5.0, cut the CHANGELOG section, and reword the `read_rva_relocated` overlap doc waived in md-base-relocations. Dependents were proven against this checkout in scratch copies. Publishing follows the approved, pushed commit.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review, capped at 5 reviews per commit with the reviewer told the count and the cap (DL-007), with no written-evidence layer and a reviewer that reports only concrete defects (DL-008); the owner authorized publishing 0.4.0 once ready, and the 0.5.0 cascade (DL-009) once each repository's gate and review pass. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
