# Review: md-p2-image

Plan sections / phase ids: extraction-plan-v2 sections 1, 2 and 5 phase 2; memdiver-extraction P2 (`md-p2-image`).
Diff: reports/reviews/md-p2-image.diff
Diff SHA-256: 48cb82240d568220723822a53dca785e0f23e2917c551e8c2e0f7dab3b01c748
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval.
Reviewer: extraction-reviewer (fresh review after remediation)
Verdict: APPROVED

Findings:
- MAJOR crates/memdiver-image/src/lib.rs - Repeated export/import references could amplify allocation and CPU - disposition: fixed with global item/string budgets, fallible reservations and bounded regression tests.
- MAJOR crates/memdiver-image/src/lib.rs - Descriptor-limit exhaustion could silently return partial imports - disposition: fixed with required descriptor/thunk termination and over-limit/unterminated tests.
- MINOR crates/memdiver-image/Cargo.toml - Package initially contained `src/tests.rs` - disposition: fixed with an explicit exclude; package list verified.
- Final fresh review: no findings.

Verification: `just ci`, `just wine-test`, `cargo test --workspace --all-targets --all-features --release`, and `just package` passed without warnings. This covers 183 debug and 183 release host tests, 20 image tests, doc tests/docs, x86_64/i686 Windows check/clippy, and 171 tests on each Wine architecture. Existing real ntdll exports pass under Wine. Native Windows was not run. `MEMDIVER_TEST_PE` was not supplied; this limitation is recorded.

Ported sources and tests: SenLoom `senloom-pe/src/{lib.rs,tests.rs}` -> `crates/memdiver-image/src/{lib.rs,tests.rs}`; Grimoire `grimoire-core/src/pe.rs` raw/loaded/writable helpers -> `Section` and checked RVA methods; Runeforge `detect.rs` PE32/PE32+ section and `scan_len` behavior -> `PeImage`/`Section`. Existing core PE export tests remain and real Linux ELF/Windows PE integration tests pass. WoW build/banner policy stays in Runeforge. See `reports/md-p2-image/parity.md`.

No-degradation check: pass. Bounded module-file reads, Windows `SizeOfImage`, forwarder/ordinal filtering, live-base bounds, ELF version preference and safe-crate boundaries remain. Goblin is ELF-only; no new external dependency or unsafe code was added.

Waivers: none.
