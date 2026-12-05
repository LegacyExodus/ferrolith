# PR review

Every PR is reviewed. Who reviews depends on what it touches. Reviews look for defects, not style; `rustfmt` and Clippy handle style.

---

## 1. Who reviews

| PR touches | Required review | Merge by |
|---|---|---|
| `fx-core`, schemas, `Extractor` trait, pack schema | **Both people** (CODEOWNERS) | Owner |
| `fx-assess`, packs, `fx-intake`, CI, release | The other track's person | Owner |
| A track's own extractor or output crate | Self-review recorded; the other person samples weekly | Owner, or the partner if the owner delegates |
| Docs only | Self-review | Either |

Required checks must be green. The merge uses the reviewed head SHA (`--match-head-commit`). After merge, confirm that `main`'s tree equals the reviewed head's tree.

---

## 2. The author's self-review (required in the PR body)

Run a high-effort code review of the diff (the `code-review` skill or equivalent). Paste each finding and what you did about it. **Check that the review actually ran.** LegacyExodus's automated reviewer failed silently on quota for 15+ PRs.

---

## 3. Checklist by area

**Truth (ADR-0001):**
- [ ] Can this change produce a `proven` finding that is false? Which negative probe shows it cannot?
- [ ] Is anything dropped that should be labelled instead (dead code, tests, vendor)?
- [ ] Are unknowns `unresolved` with a reason, never guessed or called "external"?
- [ ] Do derivations stay complete?

**Determinism (ADR-0003):**
- [ ] Any new map or set in an output path? Any new ordering, id, path or time field?
- [ ] Does `--threads 1` equal `--threads N`? Is the CRLF checkout still equal?

**Memory and speed (ADR-0002):**
- [ ] Does anything hold whole-repository data in memory?
- [ ] Are new limits byte, depth or node budgets (never wall-clock)?
- [ ] Is the scale-gate delta explained?

**Security (ADR-0004):**
- [ ] Any new process, network, file-write or path-join code? Can a target path escape?
- [ ] Is parser recursion bounded? Is there a fuzz target for a new parser?
- [ ] Could secrets reach output or logs?

**Evidence and tests (HARNESS.md):**
- [ ] Probe pairs added; the probe failed before the fix.
- [ ] Finding-diff losses explained one by one; gains sampled.
- [ ] No test, threshold or gate weakened.

**Scope and docs:**
- [ ] One scope; no drive-by changes.
- [ ] Docs updated; numbers from CI only; `STATUS.md` updated.
- [ ] If the PR changes what the engine can do, or where it has run (a new crate, rule, output, or a first run on real repositories), README's "What works today" says so. CI checks only that every crate has a row; the reviewer checks the words.

---

## 4. Severity of review findings

| Level | Meaning | Merge? |
|---|---|---|
| **Blocker** | A false `proven`, nondeterminism, a security hole, a lost finding without explanation, a weakened gate | No |
| **Major** | Wrong `unresolved` reason, missing probe, memory or speed regression beyond budget, missing docs for a contract change | Fix first |
| **Minor** | Clarity, naming, small inefficiency | Fix or record why not |
| **Nit** | Taste | Optional |

---

## 5. Labels

| Label | Meaning | Who applies |
|---|---|---|
| `findings-lost-explained` | The owner has read every explanation of lost findings | **Owner only**, never an agent |
| `contract-change` | Touches shared contracts; needs both reviewers | Author |
| `needs-advisor` | Cryptographic semantics need the advisor | Anyone |
| `perf` | Scale-gate delta to examine | Author |

---

## 6. Replying to review comments

- Answer each comment with what changed (commit SHA) or why not.
- Resolve only your own threads after the fix is pushed. The reviewer resolves theirs.
- Read all reviews and comments, including bots' (`gh api repos/<owner>/<repo>/pulls/<n>/reviews`). Never assume there are none.
