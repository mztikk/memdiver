---
name: extraction-migration
description: Use when migrating code to memdiver or hookrys.
---

# Extraction and migration rules

Two kinds of tasks: **porting** code into a library (memdiver, hookrys, memdiver-inject) and **migrating** a project (SenLoom, Runeforge, Grimoire) onto the libraries. Contract: `docs/extraction/extraction-plan-v2.md`, section 1 (ownership table) says what moves and what stays.

## Porting into a library

1. Read the source implementation and its tests completely before designing the API. Source comments often hold hard-won facts (Wine syscall cost, thread hazards, why a check exists): carry them into docs or code comments.
2. Make a parity list first: every public function, error case, invariant and test in the source. Write it to `reports/<task-id>/parity.md` as `source item -> library item` (or `intentionally dropped: reason`). The reviewer checks it.
3. Port the tests with the code and adapt them; add tests for the generalisation (other architectures, error paths, concurrency). A ported test is never weakened to pass.
4. Design for all consumers, not the first one: check the other projects' use of the same capability (the plan's inventory tables name them) so the API does not need a second breaking change.
5. Keep hot paths allocation-free (caller-buffer variants); library code never logs or prints.

## Migrating a project

Order inside one project, as separate reviewed commits:

1. **Baseline.** Run the project's full gate and record counts (tests, lints) and the live-validation state in `reports/baseline/`. A migration that starts from a red baseline stops and reports.
2. **Dependency.** Add the library by its published crates.io version (temporary local path override only until published). Build.
3. **Adapt, crate by crate.** Replace one internal crate or module at a time with a thin shim over the library, keep the project's public/internal interface unchanged for the first swap where possible, run the full gate after each. Where the library lacks something the old code did, append it to `docs/extraction/LIBRARY_GAPS.md` (what, where used, proposed API) and leave that item on the old code. Do not edit the library repo.
4. **Parity tests.** For each swapped piece, show the old behaviour's tests pass on the new implementation (move tests, do not delete them). For memory/hook code that has a live validation story, run it (see the repo's live-validation skill) and record the result in `reports/live/`.
5. **Delete old code in its own commit**, only after step 4 evidence for that piece is recorded. If live validation could not be run, do not delete; list the piece as "swap done, delete pending owner validation" in `STATUS.md` and the final report.
6. **Docs and skills.** Update `AGENTS.md`, skills, architecture docs and READMEs that name the removed crates or APIs. Search for stale names (`grep -rn senloom_memory` etc.).

## Always

- The project keeps game knowledge only (see the plan's ownership table). If you find memory or hooking logic the table does not mention, apply the same rule and record a decision-log entry.
- No behaviour changes mixed into a migration commit. Fixes you discover go into the decision log and a separate commit.
- Preserve the project's lint stance (for example Runeforge `unsafe_code = forbid`; all unsafe stays inside the libraries).
- Preserve feature gating (Grimoire `dev`, `stealth`) exactly.