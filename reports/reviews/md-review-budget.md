# Review: md-review-budget
Plan sections / phase ids: post-P7, owner-requested process change (DL-007); no plan phase
Diff: reports/reviews/md-review-budget.diff
Diff SHA-256: 8220b9dd70ab06e3979ebc133962da092442fce0e93d5da2e63dcd6e9edc1223
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval
Reviewer: extraction-reviewer (delegate_task, model route code-review, model reported as gpt-6.2-sol)
Review rounds: 5 of 5 (1 CHANGES_REQUIRED, 2 CHANGES_REQUIRED, 3 CHANGES_REQUIRED, 4 CHANGES_REQUIRED, 5 APPROVED; every dispatch returned a verdict)
Final review output (review 5 of 5, verbatim):

> **Summary — Review 5 of 5.** I inspected the complete embedded diff and confirmed all 16 listed paths exist. I could not recompute the snapshot SHA-256 or verify the live Git index with read-only tools. The snapshot changes review procedure and evidence only; it does not change Rust, tests, lints, CI, the Justfile, scripts, or `AGENTS.md`.
>
> The gate skill, all five reviewer texts, and DL-007 agree on the five-review cap and per-dispatch notice. Review remains independent, read-only, and blocking. A fifth `CHANGES_REQUIRED` stops work and sends the open findings to the owner; the implementer cannot waive them. I reconciled rounds 1–4: superseded approvals now accompany later dispatches, only the approval used to commit goes in the final record, and later reviewers inspect the whole current snapshot without being asked to prove what changed between snapshots.
>
> Both retained logs show exit 0, 313 nextest passes, and 3 doctest passes. `just ci` also shows check and Clippy passing for both Windows targets. Wine and hosted CI were not run; snapshot-check remains a commit-time step.
>
> **Findings:** No BLOCKER or MAJOR findings.
>
> VERDICT: APPROVED

Verdict: APPROVED
Findings (rounds 1-4 are verbatim in reports/md-review-budget/round-1.md to round-4.md; each review ran on its own snapshot, only the last one is kept):
- MAJOR round 1, scoped re-review could miss an unresolved earlier finding - disposition: fixed (the dispatch links every earlier round file and the reviewer reconciles them; refined in rounds 2-4)
- MAJOR round 1, owner override contradicted the Never rule and the record template - disposition: fixed in round 2 with an override procedure; round 3 found the procedure itself inconsistent, so the override concept (the implementer's own addition, not the owner's rule) was removed in round 4: after a failed review 5 work stops and the owner decides (DL-007 item 5)
- MAJOR round 1, verification.txt lacked output and the literal `just ci` - disposition: fixed (raw `just check` and `just ci` logs, exit 0, kept in reports/md-review-budget/, re-run after the last edit)
- MINOR round 1, rollback wording in DL-007 - disposition: fixed
- MAJOR round 2, reviewer can not detect an omitted earlier finding from the implementer's list - disposition: fixed (round files linked in the dispatch)
- MAJOR round 2, override vs snapshot-check - disposition: superseded by removing the override procedure (see above)
- MAJOR round 2, `.claude`, `.omp`, `.kimi-code` reviewer definitions lacked the budget text - disposition: fixed (same paragraph in all four definitions; skills directories are symlinks)
- MAJOR round 2, standalone `just check` not recorded - disposition: fixed
- MAJOR round 3, approving verdict cannot be a round file inside the snapshot it approved - disposition: fixed (it goes into this record; round files only for reviews followed by another review)
- MAJOR round 3, override authorization/hash ordering and record path - disposition: removed with the override procedure
- MAJOR round 3, override sequence skipped the quality gates - disposition: removed with the override procedure
- MAJOR round 4, superseded approval has no place in the next dispatch - disposition: fixed (saved and linked like any other earlier review)
- MAJOR round 4, reviewer asked to confirm nothing else changed without the previous snapshot - disposition: fixed by removing the duty; later reviews start from the fix list and inspect the whole snapshot
Verification: reports/md-review-budget/verification.txt; raw `just check` and `just ci` output (exit 0 each, nextest 313 passed, 3 doc tests, check and clippy for x86_64 and i686 Windows) in just-check.log and just-ci.log. Not run: `just wine-test` (no Rust or runtime change), GitHub Actions CI.
Ported sources and tests: none (process documents only)
No-degradation check: pass; DL-007 and the STATUS.md note record the owner-directed cap. Gate steps, the reviewer definitions and the Never list are otherwise unchanged; the cap itself is the recorded owner decision.
Waivers: none
