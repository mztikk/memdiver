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
4. Invoke the `extraction-reviewer` subagent with: the task id, the plan sections and phase/task ids in scope, the snapshot path, its SHA-256, and the path of `reports/<task-id>/verification.txt`. It has no shell and did not write the code.
5. On `CHANGES_REQUIRED`: fix every BLOCKER and MAJOR, rerun the gates, regenerate the snapshot (`just snapshot <task-id>` again; it replaces the read-only file) and request a fresh review of the new diff. Repeat until `APPROVED`.
6. MINOR findings are fixed or waived in writing.
7. Write `reports/reviews/<task-id>.md`:

```markdown
# Review: <task-id>
Plan sections / phase ids: <...>
Diff: reports/reviews/<task-id>.diff
Diff SHA-256: <sha256 of the reviewed snapshot>
Attestation: the committed diff equals the reviewed snapshot; only this record and the snapshot were added after approval
Reviewer: extraction-reviewer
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

## The very first commit of a repo

The recipes do not exist yet. Create `scripts/review-snapshot.sh`, the `Justfile` recipes (`snapshot id` and `snapshot-check id`; for a `justfile`/`Justfile` already present append to it) and the agent/skills files, then review that commit by hand with the same steps: `bash scripts/review-snapshot.sh snapshot setup-tooling` works without the recipes.

## Never

- Commit with an open BLOCKER or MAJOR, or reuse a review for a different diff.
- Give the reviewer a shell or write tools.
- Weaken this gate, the reviewer definition, the repo's AGENTS.md rules or its lints without a decision-log entry and a note in `STATUS.md`.
- Put ignored or generated files (`target/`, Wine prefixes, `.dsh/state`) into a snapshot; check `.gitignore` first.