---
name: extraction-review-gate
description: Use before extraction commits for blocking review.
---

# Independent review gate

No commit exists without a completed, independent review. Self-approval is not a review. This gate sits on top of the repo's own gate (memdiver: `skills/memdiver-review-gate`, Grimoire: `grimoire-code-review`): run the repo gate first, then this one.

## Procedure

1. **Repo gate green on the final tree** (fmt, clippy, tests, doc, Windows checks as the repo defines them). No evidence files: say in the commit body what was run and anything that could not be run (missing target, Wine, live client).
2. Update `STATUS.md`. It records the *previous* commit's pushed SHA and review task id (a commit cannot contain its own SHA) and the current phase/task.
3. `just snapshot <task-id>` (calls `scripts/review-snapshot.sh snapshot <task-id>`): stages every change, writes `reports/reviews/<task-id>.diff` (header with changed files, binary/lockfile hashes, dependency delta, unsafe delta, then the full diff), runs the secret scan, makes the file read-only and prints its SHA-256.
4. Invoke the `extraction-reviewer` subagent with: the task id, the plan sections and phase/task ids in scope, the snapshot path, its SHA-256, **and the review budget line** (`Review N of 5: M remaining after this one`, see "Review budget"). It has no shell and did not write the code.
5. On `CHANGES_REQUIRED`: fix every BLOCKER and MAJOR, rerun the gates, regenerate the snapshot (`just snapshot <task-id>` again; it replaces the read-only file) and request a fresh review of the new diff with the updated budget line. Repeat until `APPROVED`, the budget is spent, or the owner explicitly says to ship it (owner override, step 8).
6. MINOR findings are fixed or waived in writing.
7. Write `reports/reviews/<task-id>.md`, short:

```markdown
# Review: <task-id>
Diff SHA-256: <sha256 of the reviewed snapshot>
Review rounds: <N> of 5
Verdict: APPROVED
Findings:
- <severity> <file:line> - <issue> - disposition: fixed / waived (<reason>)
```

8. Normal (`APPROVED`) path: `git add reports/reviews/<task-id>.md`, run `just snapshot-check <task-id>` (must print `ok`), verify `git show :reports/reviews/<task-id>.diff | sha256sum` equals the SHA-256 you dispatched to the approving reviewer (if the snapshot was regenerated after approval, the approval is superseded: the next review is required and counts against the budget, and if the budget is spent, item 7 applies), commit, push to `origin main`.
   Owner-override path (budget item 7; only after the owner explicitly says to ship it): stage the final tree, including the decision-log entry and the record. Run the repo gate of step 1 (`just check` and `just ci` where the repo defines them) and the secret-scan regex from `scripts/review-snapshot.sh` over the added lines of `git diff --cached -U0` on exactly that staged tree; any failure or match blocks the commit. The record carries the last reviewer verdict and the SHA-256 you dispatched, with each waived finding marked `waived by owner`. `snapshot-check` and the reviewed-hash equality do not apply (the snapshot file may be stale or absent). Then commit and push.
9. Only the record and the snapshot may be added after approval; anything else invalidates the review.

## Review budget (DL-007)

Every commit gets at most **5 reviews**. Loops of 10-30 rounds are not allowed.

1. A review is one reviewer dispatch that returned a verdict and passed the transcript audit (no write or shell tool used). A dispatch that returned no verdict (quota, outage, stall, content-policy refusal) or failed the transcript audit is redispatched on the same snapshot and does not count. A completed review always counts, even if a later change supersedes its approval; if review 5 is superseded, stop (item 7).
2. Every dispatch tells the reviewer the count and the maximum, e.g. `Review 2 of 5 (3 remaining after this one)`. On round 5 add: `This is your last review: report every BLOCKER and MAJOR you can find now; there is no later round.` On round 4 say one remains after it.
3. The reviewer is told what counts: BLOCKER/MAJOR only for a concrete defect in shipped behaviour, a safety invariant or a check that passes wrongly; wording, evidence files, `STATUS.md`, records and host noise (e.g. the Wine/Mesa RADV notice) are not reviewed. It is also told to put everything important into the review it is on: report every BLOCKER and MAJOR as soon as it is noticed, never hold one back for a later round, and give a verdict on every round.
4. Round 1 is a full review. Rounds 2-5 list each fix since the previous round (finding -> what changed where) and carry forward every earlier BLOCKER and MAJOR with its disposition; the reviewer verifies those fixes and regressions they cause. No snapshot archives or evidence files are kept for this.
5. To spend rounds well, before round 1 self-check the diff against the reviewer's seven categories, and when a finding names a hazard class sweep the whole diff for siblings before re-snapshotting.
6. The counter follows the pending change: renaming the task id, splitting the diff, re-snapshotting under a new id or restarting the loop does not reset it, and a fix-only revision of the same pending change counts against the same budget. A genuinely separate later commit (after the earlier one has shipped) gets its own budget and its own independent review.
7. If round 5 is not `APPROVED`, stop. Do not run a sixth review and do not commit. Report to the owner: the open findings, the dispositions of every earlier round, and a recommendation. Only an explicit owner override ships the commit, via the owner override in step 8 above (decision-log entry first). Never waive a BLOCKER or MAJOR yourself.

## The very first commit of a repo

The recipes do not exist yet. Create `scripts/review-snapshot.sh`, the `Justfile` recipes (`snapshot id` and `snapshot-check id`; for a `justfile`/`Justfile` already present append to it) and the agent/skills files, then review that commit by hand with the same steps: `bash scripts/review-snapshot.sh snapshot setup-tooling` works without the recipes.

## Never

- Commit with an open BLOCKER or MAJOR, or reuse a review for a different diff. The only exception is the explicit owner override of step 8; the normal path requires `APPROVED`.
- Give the reviewer a shell or write tools.
- Run more than 5 reviews for one commit, or dispatch a review without the count and maximum.
- Weaken this gate, the reviewer definition, the repo's AGENTS.md rules or its lints without a decision-log entry and a note in `STATUS.md`.
- Put ignored or generated files (`target/`, Wine prefixes, `.dsh/state`) into a snapshot; check `.gitignore` first.