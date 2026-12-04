---
name: ferrolith-handoff
description: End a Ferrolith work block so another session or the other Claude account can resume cleanly - update memory and STATUS, report what is verified and what is not, give the merge order. Use at the end of every work block, before a usage limit, or before switching accounts.
---

# Hand off a work block

Two Claude accounts share this project. Locally, the builder runs on the owner's PC. The auditor runs in Claude Code cloud sessions. Whoever comes next starts cold, so leave the state written down, not in your head (R23, lesson M18).

## Steps

1. **Leave the tree clean:**
   - `git status` shows nothing unintended;
   - no temporary probes in tracked files;
   - no stray `proptest-regressions/` from deliberate mutations;
   - every finished branch is pushed.
2. **Memory (local sessions on the owner's PC only):**
   - update `ferrolith-resume` in the Ferrolith project memory: open PRs and their merge order, branches and stacks, what is done and verified, what is not, the next step, and anything blocked on the owner;
   - fix or delete any memory that is now wrong.

   Ferrolith memory loads only for sessions opened in `C:\Projects\ferrolith`.
3. **STATUS.md:** refresh your track's section through a PR when an item finishes. Do not open a PR only for STATUS mid-item.
4. **Report to the owner, short:**
   - what changed, with PR links;
   - what was verified, with numbers given once and with their denominators;
   - what was not verified, and why;
   - the merge order, for example "merge #12, then retarget #13 to main and merge it";
   - the one decision you need from the owner, if any.
5. **Never leave work only in a session folder or the scratchpad.**
   - Durable machine tools go in `C:\Projects\ferrolith-workbench`.
   - Product work goes in the repository.

## Before switching accounts

- Stop the current session first. Never run two writing sessions on one checkout or branch.
- The next local session opens in `C:\Projects\ferrolith` and starts from memory, then `git fetch`.
- A cloud auditor starts from the repository only, so anything it must know has to be in the repo, in `docs/audits/README.md`, or in the prompt the owner pastes.
