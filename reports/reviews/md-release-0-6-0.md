# Review: md-release-0-6-0
Diff SHA-256: fb999c9064d3bd9c288531a28ca290f3685118047d5e492ba25c6537a5eca493
Review rounds: 2 of 5
Verdict: APPROVED
Findings:
- MAJOR Cargo.toml:18 / .github/workflows/ci.yml:66-80 - upgrading criterion 0.7 -> 0.8 pulls in alloca 0.4.0 + cc 1.13.0 unconditionally for Windows GNU --all-targets cross-checks, breaking the ubuntu-latest MSRV job without MinGW-w64 - disposition: fixed (installed gcc-mingw-w64-x86-64 in ci.yml msrv job, documented MinGW-w64 requirement in AGENTS.md, CHANGELOG.md, and DL-010; verified in round 2)
