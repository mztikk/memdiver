# Extraction status

- Previous pushed commit: `58d4950` (`chore: prepare release 0.5.0`).
- Previous review task: `md-release-0-5-0` (see `reports/reviews/md-release-0-5-0.md`).
- Current task: `md-windows-direct-syscalls`: add the default-off `windows-direct-syscalls` feature so Windows process and memory operations use raw x64 system calls (x86_64 Windows, i686 Wine) instead of the hookable Win32/ntdll wrappers, with validated SSN resolution, a startup canary and a fail-closed `Unsupported` result (never a Win32 fallback). Native 32-bit Windows and WOW64 are unsupported.
- Completed phases: setup, P1, P2, P3, P4, P5, P6, P7.
- Active constraints: source repositories are read-only; every commit requires a blocking extraction review, capped at 5 reviews per commit with the reviewer told the count and the cap (DL-007), with no written-evidence layer and a reviewer that reports only concrete defects (DL-008); the owner authorized publishing 0.4.0 once ready, and the 0.5.0 cascade (DL-009) once each repository's gate and review pass. DL-005 (earlier task) records two relaxations of AGENTS.md rules: the MSRV raise (1.85 -> 1.92) and one exception to invariant 19 (allocation-free `read_into` does not hold while the opt-in `profile-with-puffin` feature has puffin recording).
