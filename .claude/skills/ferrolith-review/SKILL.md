---
name: ferrolith-review
description: Review a Ferrolith PR or your own diff before pushing - recompute its numbers, prove its tests can fail, check claim-rule scope, determinism, safety and docs truth. Use for self-review (required in every PR) and for auditor PR reviews.
---

# Review a Ferrolith PR

The checklist and severity levels (Blocker, Major, Minor, Nit) are in `docs/PR-REVIEW.md` §3-4. Go through it, and add the checks below. They catch what slipped through before.

## Get the facts yourself

1. `gh pr view N --json body,files,reviews,comments,baseRefName,headRefName`. Read the reviews and comments that exist; never assume there are none.
2. Check out the head and run the local gate (`ferrolith-item` §4). Record the pass and fail counts.
3. **Recompute every number in the body.** A number you cannot reproduce is a finding (R4, R6).

## Checks that found real defects before

- **Claim rule (R27):** the branch matches its QUEUE row, the diff touches only the row's paths, and the row says `done #N` with the PR's real number.
- **Stacks and conflicts:** does the PR insert QUEUE rows where another open PR does? Is its base right? Does it need a retarget after a merge?
- **Tests can fail:** pick the riskiest changed line, mutate it, run the tests, and revert. If nothing fails, that is a Major finding.
- **Contracts:** ids, schemas, golden ids (`crates/fx-core/tests/determinism.rs`) and pinned pack digests (`crates/fx-packs/tests/pinned.rs`) must not move unless the PR is a contract change. Then the owner, and the partner once they have joined, must review it (R25).
- **Determinism:** new maps or sets in outputs, iteration order, clocks, environment reads, path separators, CRLF, thread count.
- **Safety:** new file, process or network code in engine crates, path joins, unbounded recursion or allocation, `unwrap` or indexing on input-derived data.
- **Docs truth:** do README, crate READMEs, PLAN, STATUS and the QUEUE statuses still match the code? Look for typed numbers (R6), and for citations of a rule id that means something else (D-numbers, M-numbers, R-numbers).
- **Cryptography:** algorithm ids, OIDs, security levels and deadlines checked against the primary source (`ferrolith-crypto-facts`).

## Write it up

- **Self-review:** a numbered list in the PR's "Review" section. Give each finding, its severity, and what you did ("fixed in <sha>", or "accepted because …").
- **Auditor review:** follow `docs/audits/README.md`. PR comments start with `[auditor]`. Never approve: both accounts are the same GitHub user (lesson M6).
