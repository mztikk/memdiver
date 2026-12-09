# Extraction status

- Previous pushed commit: `092ae94` (`feat: add windows-direct-syscalls for process and memory operations`).
- Previous review task: `md-windows-direct-syscalls` (see `reports/reviews/md-windows-direct-syscalls.md`).
- Current task: `md-release-0-6-0` (DL-010): upgrade workspace dependencies to latest (`windows-sys` 0.101, `criterion` 0.8, compatible lockfile updates), bump the workspace and all five publishable crates to 0.6.0, and cut the CHANGELOG section covering `windows-direct-syscalls` and the dependency upgrades. MSRV remains 1.92. Publishing follows the approved, pushed commit.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review, capped at 5 reviews per commit with the reviewer told the count and the cap (DL-007), with no written-evidence layer and a reviewer that reports only concrete defects (DL-008); the owner authorized publishing 0.4.0 once ready, the 0.5.0 cascade (DL-009), and the 0.6.0 cascade (DL-010) once each repository's gate and review pass. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
