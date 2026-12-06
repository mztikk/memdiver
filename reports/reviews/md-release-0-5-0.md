# Review: md-release-0-5-0
Diff SHA-256: 89f046f53a24426ddba5ff58d64de5533c678c0611a0e9ccc97be5fe0afea01e
Review rounds: 2 of 5
Verdict: APPROVED
Reviewer: Claude Code read-only reviewer agent (Read, Grep, Glob only), dispatched with `.claude/agents/extraction-reviewer.md` as its definition because the session ran from the Shenlong checkout.
Findings:
- MAJOR README.md Installation and Optional profiling - the README shipped in all five packages pinned `memdiver = "0.3.0"`, sent profiling users to a git dependency as unreleased, and left memdiver-local out of the published crates - disposition: fixed (install snippet `0.5`, profiling shown as a 0.5 dependency, memdiver-local listed, facade sentence names all three re-exported crates; packaged READMEs checked after the publish dry run)
- MINOR README.md:113 - "the later in-process `memdiver-local` crate" reads as unreleased - disposition: waived (wording only and not incorrect: the crate was added after memdiver-sys and does hold platform code; reword with the next README change)
