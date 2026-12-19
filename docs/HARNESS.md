# Ferrolith harness and audits

How we know the tool is right, and how we find out when it is not. Every layer runs in CI. A claim about accuracy, speed or determinism is valid only if a layer here measured it, and it is published with its denominator.

---

## 1. The layers

| # | Layer | Proves | Runs | Required? |
|---|---|---|---|---|
| L1 | Unit and snapshot tests (`insta`) | Functions and output formats behave as written | Every PR, 3 OSes | Yes |
| L2 | **Probe pairs** | Each rule fires on its positive probe and stays silent on its negative probe | Every PR | Yes, plus `probe-coverage`: no rule without at least one of each |
| L3 | **Corpus** | Real repositories, pinned by commit, produce the expected findings | Every PR (small tier), nightly (full) | Yes (small tier) |
| L4 | **Held-out set** | Rules generalize beyond what their author wrote | Every PR, scored separately | Report only; any contradicted `proven` blocks the release |
| L5 | **Finding-diff** | No finding is lost or gained without explanation | Every PR, base versus head on the corpus | Yes: fails on loss, lists gains |
| L6 | **Determinism matrix** | Byte-identical outputs (ADR-0003) | Every PR | Yes |
| L7 | **Scale gate** | Time and peak RSS within budget; memory slope flat | Every PR (synthetic 10k), nightly (50k plus a real large repo) | Yes (PR tier) |
| L8 | **Fuzzing** (`cargo-fuzz`) | Parsers survive hostile input | Nightly, 10 minutes per target; crash inputs become regression tests | Crashes open issues; regressions run in L1 |
| L9 | **Hostile-repo suite** | Intake and confinement hold (ADR-0004) | Every PR | Yes |
| L10 | **Mutation testing** (`cargo-mutants` **[K]**) | Tests actually catch bugs in `fx-assess` and the extractors | Weekly | Report; surviving mutants become tests |
| L11 | **Schema and interop** | CBOM, SARIF and our own JSON validate against official schemas; Dependency-Track import works (v0.2) | Every PR | Yes |
| L12 | **Runtime oracle** (v0.2) | `proven` source findings agree with calls observed while the corpus's own test suites run | Nightly | Release-blocking on contradictions |
| L13 | **Derivation checker** (v0.2) | An independent checker re-verifies every `proven` derivation | Every PR | Yes, from v0.2 |
| L14 | **Docs-numbers check** | Every number in README and the docs comes from `docs/numbers.json`, which CI generates | Every PR | Yes |

---

## 2. Probes

```text
probes/
  QV-SIG-RSA/
    pos/jwt-rs256.ts          expect.toml: findings = [{ rule = "QV-SIG-RSA", confidence = "proven", line = 3 }]
    neg/sha1-cache-key.ts     expect.toml: findings = []
```

- **Write the probe first.** A new rule or fix starts with a failing probe (red), then the code (green).
- **Probes are tiny:** fewer than 30 lines, one idea each.
- **Negative probes matter as much as positive ones.** For example: a SHA-1 cache key, a test fixture, a comment that mentions RSA, a variable named `rsaKey` holding a string.
- **Runtime-checkable probes:** for source languages, a probe that runs (Node, later the JVM and Python) records what it really calls. That is how "proven" stays honest (lesson AUD-05).

---

## 3. Corpus

- `corpus/manifest.toml` lists each repository: URL, commit, licence, tier (`small`, `full`, `scale`) and why it is included.
- **Tiers:**
  - `small`: about 8 repositories, under 2 minutes in CI;
  - `full`: about 15, nightly;
  - `scale`: Ghost and a synthetic generator.
- Repositories are fetched once by a separate, network-enabled setup step into a cache, never by the engine (ADR-0004).
- **Planted cases:** small files injected into copies of corpus repositories to test recall in realistic surroundings.
- **Triage log:** every finding on a corpus repository is judged by a person (TP, FP, or unclear with a note) in `corpus/triage/*.toml`. Precision is computed only over triaged findings, and the triaged share is printed.

---

## 4. Held-out set (independence)

- **Each track writes held-out cases for the other track's code** (WORKING-METHODS.md). The authoring track's agent never reads them.
- Location: a private repository (`ferrolith-heldout`) checked out only in CI, so it is never in the working tree.
- Each case states its expected findings. CI prints `held-out: N cases, M pass, K contradicted proven`.
- New held-out cases are added every week. Old ones never change; if one turns out wrong, it is retired with a note.

---

## 5. Finding-diff

- CI runs base (`main`) and head on the `small` corpus, and nightly on `full`.
- **Lost findings fail the job.** Each must be explained in the PR (why it was wrong, or why the rule changed). The owner applies `findings-lost-explained` after reading the explanations; never self-applied.
- **Gained findings are listed, never silently passed** (lesson AUD-07). The reviewer checks a sample, and a gain that is a false positive becomes a negative probe.
- **State changes** (for example `candidate` → `proven`) are listed apart as upgrades or downgrades.

---

## 6. Metrics (always with denominators)

| Metric | Definition | Printed as |
|---|---|---|
| Precision | TP ÷ (TP + FP) over triaged findings | `precision 97.1% (134/138 triaged; 412 untriaged)` |
| Recall | Found ÷ expected, over planted cases plus oracle-observed calls | `recall 91.4% (117/128; oracle-observed 61 of 128)` |
| Checked share | `proven` findings the oracle or held-out set could check ÷ all `proven` | `checked 78% (510/654)` |
| Contradicted proven | `proven` findings the oracle or held-out set disproves | Must be 0 for a release |
| Skipped | Files skipped, by reason | Known-gaps ledger |

No metric appears anywhere without its denominator. No self-scored "x/100".

---

## 7. Audits

| Audit | Who | When | Output |
|---|---|---|---|
| **Self-review** | The PR author, with a high-effort code review recorded in the PR | Every PR | Review section in the PR (PR-REVIEW.md) |
| **Cross-track review** | The other person and their agent | Every core PR (`fx-core`, `fx-assess`, packs, intake, CI) | Approval through CODEOWNERS |
| **Cross-model review** | Another LLM reviews the diff against `AGENTS.md` | Core PRs, optional elsewhere | Advice, triaged by the author |
| **Red team** | Other LLMs and people write evasive code (wrappers, aliases, reflection, config indirection) | Every milestone | Confirmed misses become probes |
| **Milestone audit** | Both people, against PLAN.md's definition of done | End of v0.1, v0.2, v0.3 | `audits/<date>/REPORT.md` with an honest scorecard |
| **Pack review** | The cryptography advisor | Before packs lose the "unreviewed" label | Signed review record |
| **Blind external audit** | An outside cryptographer or security firm, with planted cases we do not see | Before v1.0 | Report; findings queued one PR each |
| **Pen test** | An external firm | Before v1.0 | Report |

**Audit rules:**
- Never write "all fixed". Query the issue tracker and list what is open.
- A finding that is not scheduled is either accepted as a documented limit or queued, never forgotten (lesson BA-19/BA-25).

---

## 8. Local commands

```text
cargo xtask probes          # L2, with coverage check
cargo xtask corpus small    # L3 and L5 against main
node .github/scripts/determinism.mjs run target/debug/fx out.json   # L6 locally (threads, CRLF, environment; the OS matrix in CI)
cargo xtask scale 10k       # L7 locally (A/B only; budgets judged in CI)
cargo xtask heldout         # CI only; prints a reminder locally
```

`xtask` is the single entry point, so agents and people run the same commands.
