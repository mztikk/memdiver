---
name: extraction-review-gate
description: Use before extraction commits for blocking review.
---

# Independent review gate

No commit exists without a completed, independent review. Self-approval is not a review. This gate sits on top of the repo's own gate (memdiver: `skills/memdiver-review-gate`, Grimoire: `grimoire-code-review`): run the repo gate first, then this one.

## Procedure

1. **Repo gate green on the final tree** (fmt, clippy, tests, doc, Windows checks as the repo defines them). Save the command output summary to `reports/<task-id>/verification.txt`.
2. Update `STATUS.md`. It records the *previous* commit's pushed SHA and review task id (a commit cannot contain its own SHA) and the current phase/task.
3. `just snapshot <task-id>` (calls `scripts/review-snapshot.sh snapshot <task-id>`): stages every change, writes `reports/reviews/<task-id>.diff` (header with changed files, binary/lockfile hashes, dependency delta, unsafe delta, then the full diff), runs the secret scan, makes the file read-only and prints its SHA-256.
4. Invoke the `extraction-reviewer` subagent with: the task id, the plan sections and phase/task ids in scope, the snapshot path, its SHA-256, the path of `reports/<task-id>/verification.txt`, and the review budget line (see "Review budget"). It has no shell and did not write the code.
5. On `CHANGES_REQUIRED`: save the verbatim output as `reports/<task-id>/round-<n>.md`, fix every BLOCKER and MAJOR, rerun the gates, regenerate the snapshot (`just snapshot <task-id>` again; it replaces the read-only file) and request a fresh review of the new diff, within the review budget. Repeat until `APPROVED` or the budget is spent.
6. MINOR findings are fixed or waived in writing.
7. Write `reports/reviews/<task-id>.md`:

```markdown
# Review: <task-id>
Plan sections / phase ids: <...>
Diff: reports/reviews/<task-id>.diff
Diff SHA-256: <sha256 of the reviewed snapshot>
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval
Reviewer: extraction-reviewer
Review rounds: <n> of 5 (<verdict per round; dispatches that returned no verdict>)
Final review output: <the approving review's verbatim summary, findings and verdict; earlier rounds are in reports/<task-id>/round-<n>.md>
Verdict: APPROVED
Findings:
- <severity> <file:line> - <issue> - disposition: fixed / waived (<reason>)
Verification: <commands and results; what could not be run and why>
Ported sources and tests: <source file -> destination, test sets>
No-degradation check: pass / <regression described>
Waivers: <none or list>
```

8. `git add reports/reviews/<task-id>.md` (the snapshot is already staged by the recipe), run `just snapshot-check <task-id>` (must print `ok`), verify `git show :reports/reviews/<task-id>.diff | sha256sum` equals the reviewed SHA, commit, push to `origin main`.
9. Only the record, the snapshot and `reports/<task-id>/verification.txt` may be added after approval; anything else invalidates the review.

## Review budget (DL-007)

Every commit gets at most **5 reviews** (`MAX_REVIEWS = 5`). Owner rule, set because earlier commits ran 10-30 rounds.

- One review = one reviewer dispatch that returns a verdict, whether the first full review or a re-review that starts from the fix list. A dispatch that returns no verdict (quota/429, provider stall, refusal re-dispatched on another route) does not count, but record it in the review record.
- Every dispatch states the count and the cap, e.g. `Review 2 of 5 (3 left after this one)`. On the last one say so plainly: `This is review 5 of 5, your last. Report everything that matters now; there is no further round.`
- The reviewer is told to front-load: review 1 is a full review and must surface every BLOCKER and MAJOR it can find, not a sample. After EVERY review that is followed by another review (a `CHANGES_REQUIRED` verdict, or an `APPROVED` one you then change the diff after, for example to fix a MINOR), before fixing anything, save the reviewer's verbatim output to `reports/<task-id>/round-<n>.md` (it is staged with the next snapshot). Only the approval you commit on cannot be in the snapshot it approved, so its output goes verbatim into the review record instead (see the template). A later review starts from the fix list but inspects the whole current snapshot: the dispatch links every earlier `round-<n>.md` and lists the fix for each finding, and the reviewer reconciles those files itself, so an omission from the implementer's list cannot hide an open BLOCKER or MAJOR. An earlier BLOCKER/MAJOR the reviewer cannot confirm closed, or that is missing from the fix list, blocks approval; the reviewer reports any genuine BLOCKER or MAJOR it finds anywhere in the snapshot. As the budget shrinks, it spends remaining reviews on genuine defects (shipped behaviour, evidence the gate produces) and does not raise speculative hardening or new MINORs.
- Before review 1, the implementer sweeps its own diff for hazard classes (see the gate-operations skill) and checks every claim in the record, so the first review is not spent on mechanical misses.
- Prefer waiving MINORs (with the written waiver) over spending a review on them; reviews 4 and 5 are for BLOCKER/MAJOR only.
- If review 5 still returns `CHANGES_REQUIRED`, **stop**. Do not start a sixth review, do not commit, and do not waive a BLOCKER or MAJOR yourself. Report the open findings, the rounds used and a recommendation to the owner. The owner decides what happens next; any decision that lets this commit ship with an open BLOCKER or MAJOR, or beyond 5 reviews, changes this gate and needs its own decision-log entry and `STATUS.md` note before the next snapshot (see "Never").
- The review record states `Review rounds: <n> of 5` and lists each round's verdict.

## The very first commit of a repo

The recipes do not exist yet. Create `scripts/review-snapshot.sh`, the `Justfile` recipes (`snapshot id` and `snapshot-check id`; for a `justfile`/`Justfile` already present append to it) and the agent/skills files, then review that commit by hand with the same steps: `bash scripts/review-snapshot.sh snapshot setup-tooling` works without the recipes.

## Never

- Commit with an open BLOCKER or MAJOR, or reuse a review for a different diff.
- Give the reviewer a shell or write tools.
- Weaken this gate, the reviewer definition, the repo's AGENTS.md rules or its lints without a decision-log entry and a note in `STATUS.md`.
- Put ignored or generated files (`target/`, Wine prefixes, `.dsh/state`) into a snapshot; check `.gitignore` first.