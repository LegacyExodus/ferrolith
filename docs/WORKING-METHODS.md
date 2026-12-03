# How we work

For people and agents. Short on purpose; the rules live in [../AGENTS.md](../AGENTS.md).

---

## 1. Roles

| Role | Who | Owns |
|---|---|---|
| Owner | Taskeen | Scope (PLAN.md), merges to `main`, loss-approval labels, releases, anything public |
| Partner | Second engineer | Track B; reviews Track A's core PRs |
| Agent A, agent B | One Claude Code session per person and machine | Implementation inside its track, probes, self-review, `STATUS.md` updates |
| Other LLMs | Any model | Cross-model review and adversarial probes; advice only |
| Cryptography advisor | To recruit | Pack reviews; answers in `QUESTIONS.md` |
| Design partners | To recruit | Real repositories, feedback, pilots |

---

## 2. Tracks

| Track | Crates and areas | Person and machine |
|---|---|---|
| **A: engine and outputs** | `fx-core` (shared), `fx-intake`, `fx-vocab`, `fx-link`, `fx-packs`, `fx-assess`, `fx-report`, `fx-cli`, `fx-mcp`, `fx-bench`, `.github/`, `xtask/` | Owner, machine 1, agent A |
| **B: extractors and evidence** | `fx-x509`, `fx-config`, `fx-deps`, `fx-lang-*`, `fx-oracle`, `probes/` for B's rules, `corpus/` | Partner, machine 2, agent B |

**Rules:**
- One writer per crate. To change another track's crate, open an issue or ask; that track makes the change.
- **Shared contracts** (`fx-core`, schemas, the `Extractor` trait, pack schema): change only in their own PR, reviewed by both people.
- Never two sessions writing on the same branch or worktree, including your two Claude accounts on one machine.

---

## 3. The daily loop

**Start (5 minutes):**
1. `git fetch`; rebase your branch on `main`.
2. Read `STATUS.md` (your track's section and "Blocked").
3. Claim the next item of your track in [QUEUE.md](QUEUE.md) (R27): check that its branch does not exist, then push the branch.

**Work (probe first):**
1. Write or extend a **failing probe** (positive or negative) that shows the need.
2. Implement the smallest change that makes it pass.
3. Run `cargo xtask probes` and `cargo xtask corpus small`, and read the finding-diff.
4. Run `cargo xtask determinism` if you touched outputs, ordering or ids.
5. Self-review with a high-effort code review and fix what it finds.
6. Open a PR of 400 changed lines or fewer, using the template.

**End of work block (10 minutes):**
1. Update your track's section in `STATUS.md`: what merged, what is open, what is verified and what is not, what is next.
2. Record new open questions in `docs/QUESTIONS.md` with an owner.
3. When switching Claude accounts, push the branch first; the other account starts from `STATUS.md`.

**Daily sync:** 15 minutes between the two people. Contract questions are settled here, before they become conflicts.

---

## 4. What an agent reads, by task

| Task | Read first | Then |
|---|---|---|
| Any task | `AGENTS.md`, `STATUS.md` | — |
| New rule or extractor work | `docs/ARCHITECTURE.md` §2-4, `docs/HARNESS.md` §2 | The crate's own `README.md` |
| Pack or standards work | `docs/adr/0005-requirement-packs.md`, `docs/standards/` notes | The source document itself |
| Output or report work | `docs/ARCHITECTURE.md` §4 and §7, `docs/adr/0003-determinism.md` | Schemas via `fx schema` |
| Performance or memory | `docs/adr/0002-concurrency-and-memory.md`, `docs/HARNESS.md` L7 | Scale reports |
| CI or release | `docs/CI-CD.md` | Workflow files |
| Reviewing a PR | `docs/PR-REVIEW.md` | The diff and its finding-diff |
| Planning | `docs/PLAN.md`, `docs/QUESTIONS.md` | — |

Load only what the task needs. Docs are written so each answers one kind of question.

---

## 5. Using other LLMs

| Use | How | Rule |
|---|---|---|
| Cross-model review | Paste the diff and `AGENTS.md`; ask for defects only | Findings are triaged by the author; no merge because a model said so |
| Adversarial probes | Ask for code that hides crypto from a scanner | Every probe is run; confirmed misses become probe pairs |
| Standards cross-reading | Ask another model to list clauses from a document | Disagreements are settled by reading the document |
| Drafting docs | Allowed | Numbers come from CI (`docs/numbers.json`), never from a model |

Never paste secrets or design-partner code into any model without the owner's and partner's agreement.

---

## 6. Hygiene that saves days

- **Scripts go in files**, never inline in a shell (inline scripts lose backslashes and break on apostrophes).
- **Line endings:** `.gitattributes` decides. Never normalize a whole file; diffs touch only intended lines.
- **No clocks in unit tests.** Performance lives in the scale job.
- **Branch names:** `a/<topic>` or `b/<topic>`. One scope per branch.
- **Worktrees:** at most two per person. Remove merged ones weekly, with the owner's OK for branch deletion.
- **Never edit engine code while a long test run is using it.**

---

## 7. When blocked

1. Write the question in `docs/QUESTIONS.md`: id, question, why it blocks, who resolves, needed by.
2. Mark it in `STATUS.md` → "Blocked".
3. Switch to the next unblocked item in your track. Never guess past a blocker on cryptographic semantics. Use `unresolved` and move on.

---

## 8. Definition of done (any change)

- [ ] Probe pairs for every rule touched.
- [ ] Probes, corpus, determinism and scale checks green locally where relevant, and in CI.
- [ ] Finding-diff explained; no unexplained losses.
- [ ] Self-review recorded in the PR.
- [ ] Docs updated, with numbers regenerated, not typed.
- [ ] `STATUS.md` updated.
