# Ferrolith

**Find every piece of cryptography in your software, prove where it is, and plan its move to post-quantum algorithms.**

Ferrolith is being built as a single offline binary, written in Rust. It will read source code, configs, certificates and lockfiles, never run them, and produce:

- an inventory of cryptographic use, with evidence and a confidence state for each item;
- findings against versioned requirement packs (NSA PP-26-4956, CNSA 2.0 and 1.0, NIST IR 8547 dates);
- a CycloneDX CBOM, SARIF, CSV, JSON and an HTML report for engineers, auditors and CISOs;
- a read-only MCP server so AI agents can query the results.

Same input, same bytes: every report will be reproducible and carry a digest.

> **Status:** pre-alpha. Nothing here is released, and there is no command to run yet. Measured numbers will appear only from CI (`docs/numbers.json`).

## What works today

Last updated 2026-12-05. Every PR that changes what the engine can do, or where it has run, updates this section ([PR-REVIEW](docs/PR-REVIEW.md) checklist). The `queue` CI job checks that every crate in the workspace has exactly one row here, marked as on `main`.

**No rule has run on a real repository yet.** Eight of the NSA pack's ten rules work, but only on hand-made test facts. The first run on real repositories is QUEUE A-32, next after A-08.

| Part | Crate | On `main` | Run on real repositories |
|---|---|---|---|
| The shared contract: ids, facts, findings, schemas | `fx-core` | Yes, schema 1.1 | Does not apply |
| Intake: walk, path classes, budgets, skip ledger | `fx-intake` | Yes | Yes: the 26-repository corpus, a local run ([fx-pipeline README](crates/fx-pipeline/README.md#measurements-2026-12-04)) |
| Pipeline: workers, sorted runs, merge; the same bytes for any thread count | `fx-pipeline` | Yes | Yes, in the same run, with the lockfile extractors only |
| Lockfiles: npm, Cargo, Go, Poetry, uv, pylock, Pipfile, requirements | `fx-deps` | Yes | Yes, in the same run |
| TLS settings of nginx, Apache and HAProxy | `fx-config` | Yes | Its own census only, not through the pipeline; the corpus holds no Apache `mod_ssl` file ([fx-config README](crates/fx-config/README.md)) |
| Prefilter: API names, OIDs, PEM headers | `fx-vocab` | Yes | No: no stage calls it yet |
| Requirement packs and the NSA PP-26-4956 pack | `fx-packs` | Yes | Does not apply |
| Assessment: 8 of the NSA pack's 10 rules, dated compliance, scores | `fx-assess` | Yes | **No: hand-made test facts only** |
| Reports: `findings.ndjson` and the Action 1 `inventory.csv`; `findings.json` is A-08b | `fx-report` | Yes | No: hand-made test facts only, until A-32 |
| Certificates | `fx-x509` | No: B-01a, being built | No |
| The `fx` command; CBOM, SARIF and HTML; MCP; JS/TS code | — | Not built (A-09 to A-14, B-07) | No |

**The road to real repositories:**
1. **A-32**, after A-08: intake, the pipeline with every merged extractor, the NSA rules and the reports, over the 26-repository corpus. Per rule: the facts judged and the findings by verdict, each with its denominator. The corpus holds few TLS configurations ([fx-config README](crates/fx-config/README.md)), so the first TLS numbers rest on few files.
2. When B-01a merges, the three certificate rules join that run.
3. **B-06:** every finding triaged by hand, which gives the first precision numbers.
4. **A-11:** the `fx` command, so any repository can be scanned. Then B-08 (the held-out cases) and A-29 (the corpus in CI).

## For contributors and agents

Start with [AGENTS.md](AGENTS.md). It routes each task to the few docs it needs:

| Doc | Answers |
|---|---|
| [docs/PLAN.md](docs/PLAN.md) | What we build, in what order, and what "done" means |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the pieces fit: pipeline, crates, data model, concurrency, memory |
| [docs/adr/](docs/adr/) | Why each core decision was made |
| [docs/HARNESS.md](docs/HARNESS.md) | How we know it is right: probes, corpus, held-out set, gates, audits |
| [docs/WORKING-METHODS.md](docs/WORKING-METHODS.md) | Roles, tracks, the daily loop, hand-off |
| [docs/PR-REVIEW.md](docs/PR-REVIEW.md) | Who reviews what, and the checklist |
| [docs/CI-CD.md](docs/CI-CD.md) | Workflows, required checks, release |
| [docs/LESSONS.md](docs/LESSONS.md) | Mistakes from a previous project, and the gate that prevents each |
| [docs/QUESTIONS.md](docs/QUESTIONS.md) | Open questions and who resolves them |
| [STATUS.md](STATUS.md) | Where the work stands right now |

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
