---
name: ferrolith-item
description: Work one Ferrolith queue item end to end - claim, research, smallest design, tests that can fail, full local gate, PR with self-review, done #N. Use when building or changing anything in the Ferrolith engine or its docs.
---

# Work one queue item

The rules live in `AGENTS.md` (R1-R28), `docs/AGENT-LOOP.md` and `docs/QUEUE.md` §1. This is the order to apply them in, plus the traps that cost time before.

## 1. Sync and pick

1. Run `git fetch` and `git status`, then `gh pr list`. Check each open PR's checks once; never poll.
2. If an `audit/*` PR is open, triage it first (step 7).
3. Take the first `ready` row of your track whose **Needs** are all `done`. Track A is the builder's track. Take a Track B item only if the owner says so.
4. Check that it is free: `git ls-remote --heads origin "*/<ID>-*"` must print nothing.
5. **Claim it before writing code:**
   - branch `<track>/<ID>-<slug>`;
   - set the row to `claimed`;
   - commit and push.
6. **Stacking:** if another open PR inserts QUEUE rows at the same place, start your branch from that PR's branch instead of `main`, and open your PR against it. Adjacent new rows always conflict. Never force-push; to restack, merge the base in.

## 2. Research before design

- Read what the item's row and the router (`AGENTS.md` §1) point to.
- Check how leading tools and the standards handle it: CBOMkit/sonar-cryptography, IBM Quantum Safe, Semgrep, the RFCs and NIST texts. Cite links and dates in the PR.
- Never copy proprietary code or text: ideas only.
- Design the smallest thing that meets "done when" (R28). Use no new crate unless it is already in `Cargo.lock`, or the owner approved the download (name, source, size).

## 3. Tests first, and prove they can fail

- Write the test that shows the behaviour. Watch it fail on the old code, or make one deliberate mutation and watch it fail. Then revert.
- Note the mutation and the tests that caught it in the PR. A test that cannot fail is not evidence.
- Close the class: after one bug, search for the same defect elsewhere.
- No clocks, environment reads, hash-map order or randomness in outputs (ADR-0003). A manual measurement that needs them carries `#[expect(clippy::disallowed_methods, reason = "...")]` and never feeds an output.
- Delete the `proptest-regressions/` files that a deliberate mutation creates. Keep any from a real bug.

## 4. The local gate (before every push)

On the owner's Windows PC, first run `source C:/Projects/ferrolith-workbench/env/fxenv.sh`. It is needed for linking, and it keeps cargo offline. Cloud and Linux sessions skip that step.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo test --workspace --locked
cargo deny --offline check licenses bans sources   # CI runs advisories too
```

Strict lints (W0-10) reject lossy `as` casts, catch-all arms and `unwrap`. Write code that passes; never silence a lint without a reason.

## 5. PR

- Write commits and PR bodies as files, never inline (R24). Commit with the owner's identity and the `Co-Authored-By` line the session gives you.
- Body sections: Why · What changed · Evidence (numbers with denominators; mutation proof; gate result) · Review (required, R20: what you found in your own diff and what you did) · Not in this PR · Hand-off. Use `ferrolith-review` on your own diff first.
- Run `gh pr create`. Then, and only then, set the row to `done #<number>` and push. Dependabot shares PR numbers, so never guess.
- **The owner merges.** Give the merge order when PRs are stacked. After a base merges, retarget the next PR with `gh pr edit N --base main`.

## 6. Finish

Update the hand-off with `ferrolith-handoff`. Report what changed, what was verified, what was not, and the merge order.

## 7. Triage an audit PR

For each `AUD-…` finding:
1. Reproduce it.
2. Accept it, with a QUEUE row or a fix inside the owning item, or reject it with a reason.
3. The auditor never edits the queue; you do.
