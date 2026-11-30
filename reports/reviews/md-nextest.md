# Review: md-nextest
Plan sections / phase ids: post-P7, owner-requested: run the test suite under cargo-nextest (DL-006). Changes AGENTS.md's quality-gate text only; no guarantee is weakened.
Diff: reports/reviews/md-nextest.diff
Diff SHA-256: f57ccc7673acddc82acebfc919a55d64604ef242d708a76e9976703c6d17a36d
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval (reports/md-nextest/verification.txt is part of the reviewed snapshot)
Reviewer: extraction-reviewer (two rounds; round 1 CHANGES_REQUIRED, round 2 APPROVED)
Verdict: APPROVED

Findings:
- round 1 BLOCKER .github/workflows/ci.yml (both jobs) - `taiki-e/install-action@v2` downloads a prebuilt nextest binary; new dependencies must not fetch binaries - fixed: both jobs run `cargo install cargo-nextest --locked --version 0.9.152` (built from source at a pinned version, no prebuilt binary, no new third-party action); DL-006(5) records the decision and the build-time cost; the exact command was built and installed locally with `RUSTFLAGS="-D warnings"` in 42 s (round 2 APPROVED)

Verification: see reports/md-nextest/verification.txt. Parity: 295 non-benchmark nextest tests == 295 `cargo test --all-targets` tests (313 nextest tests include 18 Criterion benchmark ids in test mode); 3 doc tests still run via `cargo test --doc`. `just ci` exit 0; `just wine-test` exit 0 (304 x86_64, 305 i686, both with nextest's "leaky" warnings, not failures); 15/15 repeated native runs and 15/15 Wine x86_64 runs green. Not run: the GitHub Actions jobs themselves (install step and `--profile ci`, Linux and Windows; no YAML linter available, checked by reading), native Windows nextest.

Ported sources and tests: none (not a migration). No Rust source changed.

No-degradation check: pass. CI keeps formatting, clippy, doc tests, docs, package checks, the Windows job and the unchanged MSRV job; no test dropped; no nextest profile enables retries and AGENTS.md now forbids them. The AGENTS.md text change is recorded in DL-006 and STATUS.md.

Waivers: none. Disclosed: CI build of nextest from source will take longer on a GitHub runner than the 42 s measured locally; developers need `cargo install cargo-nextest --locked` for `just test` (`cargo test` remains a usable fallback).
