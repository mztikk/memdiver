# Review: md-flaky-hinted-claim-test
Plan sections / phase ids: post-P7, owner-requested: make the Windows `memdiver-sys` unit test `a_second_hinted_local_claim_is_refused_not_moved` race-tolerant. Test-only; no rule changes.
Diff: reports/reviews/md-flaky-hinted-claim-test.diff
Diff SHA-256: bb904b4b744e3427db0ccf6882e201e36963f815546146e7cbbb2bed649c37b5
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval (reports/md-flaky-hinted-claim-test/verification.txt is part of the reviewed snapshot)
Reviewer: extraction-reviewer (two rounds; round 1 CHANGES_REQUIRED, round 2 APPROVED)
Verdict: APPROVED

Findings:
- round 1 BLOCKER crates/memdiver-sys/src/windows.rs (free-and-reclaim step) - a retry that passed on any successful re-claim could mask a leak on a later attempt - fixed: a failed exact re-claim now fails the test at once if a committed read/write region of at most two pages starts at that base (the leak signature); otherwise the step retries with a fresh range. Mutation check on the final test (leak the moved mapping) fails 30/30 parallel Wine x86_64 runs with the same-attempt message.
- round 1 MINOR verification.txt - cause stated as established - fixed (labelled inferred / partly observed; residual false-failure risk stated)
- round 2 MINOR verification.txt - clarify that a successful re-claim does not prove the unaligned call exercised the cleanup branch, and that the region match is a leak signature, not proof of ownership - addressed here (verification.txt is part of the reviewed snapshot, so changing it would void the review): a successful re-claim can also occur when a competing allocation made the unaligned call return Ok(None) without creating a mapping and then released the range. That limitation existed in the original test. It does not mask a leak that occurred, because a leaked mapping persists at the base and is checked before any retry. The two-page read/write region at the base is a signature of the leaked mapping, not proof that it is ours.

Verification: see reports/md-flaky-hinted-claim-test/verification.txt. `just ci` exit 0; Wine x86_64 and i686 workspace suites exit 0; the whole memdiver-sys suite in parallel under Wine: 0/150 failures x86_64 and 0/100 i686 after the fix (about 19% before). Not run: native Windows. The Linux counterpart test has no free-and-reclaim step and is unchanged.

Ported sources and tests: none (not a migration). Changed: one unit test in crates/memdiver-sys/src/windows.rs.

No-degradation check: pass. Test-only change; the occupied-range assertions stay strict, the test still requires an exact re-claim, still fails on a leak (mutation-verified), and adds no `#[ignore]` or lint suppression.

Waivers: none. Residual risk (documented): a competing committed read/write region of at most two pages starting exactly at the freed base would be misread as a leak (false failure); not seen in 250 parallel suite runs.
