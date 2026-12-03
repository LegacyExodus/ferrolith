# Ferrolith

**Find every piece of cryptography in your software, prove where it is, and plan its move to post-quantum algorithms.**

Ferrolith is a single offline binary, written in Rust. It reads source code, configs, certificates and lockfiles, never runs them, and produces:

- an inventory of cryptographic use, with evidence and a confidence state for each item;
- findings against versioned requirement packs (NSA PP-26-4956, CNSA 2.0 and 1.0, NIST IR 8547 dates);
- a CycloneDX CBOM, SARIF, CSV, JSON and an HTML report for engineers, auditors and CISOs;
- a read-only MCP server so AI agents can query the results.

Same input, same bytes: every report is reproducible and carries a digest.

> **Status:** pre-alpha. Nothing here is released. Measured numbers will appear only from CI (`docs/numbers.json`).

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
