# Review: md-windows-direct-syscalls
Diff SHA-256: 556532e9a1bb0bf37a492b9a2c73cd32e06383bebf33c720fdaae089cea4156e
Review rounds: 3 of 5
Verdict: APPROVED
Findings:
- MAJOR Justfile, windows.rs backend selection - the default (standard Win32) Windows backend was compiled by no gate once `--all-features` selects the direct backend - disposition: fixed (round 2; `windows-default` recipe, part of `just ci`).
- MAJOR crates/memdiver-local/src/guarded_copy.rs - `VirtualProtect`, `VirtualQuery`, `VirtualAlloc` and `VirtualFree` were still called with the feature enabled - disposition: fixed (round 2; routed through `protect_local_raw`, the new `local_raw_protection`, `allocate_local_at` and `free_local`).
- MINOR direct/x86.rs - `stack_top` was computed before `Control` had its final address; the x64 stack argument slots overlap `args[2]`/`args[3]` without a note - disposition: fixed (round 2).
- MINOR memdiver-local/src/platform.rs - an out-of-range local read or write returned an OS error instead of `Error::AddressRange` - disposition: fixed (round 2).
- MINOR AGENTS.md, platform-backends skill, docs - "all Windows recipes use `--all-features`" stopped being true - disposition: fixed (round 3).
- MINOR Justfile - stray blank line - disposition: fixed (round 3).
- MINOR windows.rs `nt_path_from_wide` - `\Device\HarddiskVolume1` matched paths on `\Device\HarddiskVolume10` - disposition: fixed before round 1 (found by the implementer; separator check and unit case).
- MINOR docs/windows-direct-syscalls.md "Related rules" - still groups the Justfile and CI workflow as `--all-features` gates - disposition: waived (wording only; the "Gates and testing" section is accurate).
- MINOR windows.rs - `local_raw_protection` has no direct x86_64 unit test - disposition: waived (exercised by the i686 guarded-copy test through both backends).
- MINOR direct.rs - one image path without a drive mapping fails the whole module list - disposition: waived (documented limitation of the region-scan backend; regions are still returned without paths).
- MINOR direct.rs - no malformed-input unit tests for the `SystemProcessInformation` and UNICODE_STRING parsers - disposition: waived (bounds-checked by reading; native Windows is not available here to exercise them).
- MINOR syscall.rs - one duplicate assertion and one assertion over bytes the parser never reads; the region-kind unit test was removed with the moved mapping - disposition: waived (the integration suite covers region kinds).
- MINOR direct.rs - `STATUS_MEMORY_NOT_ALLOCATED` and `STATUS_INVALID_PAGE_PROTECTION` map to the generic failure; `module_path` does not retry on `STATUS_BUFFER_OVERFLOW` - disposition: waived (documented; unreachable on the tested paths).
- MINOR windows.rs - `local_regions` returns errors where it used to end the walk - disposition: waived (stricter, and not reachable on real Windows).
- MINOR CHANGELOG.md - `memdiver_sys::{page_size, allocation_granularity, application_range}` now return `Result` - disposition: waived (recorded under Breaking changes in the unreleased section).
