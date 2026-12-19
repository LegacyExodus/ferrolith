# Ferrolith

**Find every piece of cryptography in your software, prove where it is, and plan its move to post-quantum algorithms.**

Ferrolith is being built as a single offline binary, written in Rust. It will read source code, configs, certificates and lockfiles, never run them, and produce:

- an inventory of cryptographic use, with evidence and a confidence state for each item;
- findings against versioned requirement packs (NSA PP-26-4956, CNSA 2.0 and 1.0, NIST IR 8547 dates);
- a CycloneDX CBOM, SARIF, CSV and JSON. The HTML report for engineers, auditors and CISOs is part of the paid edition, not this repository;
- a read-only MCP server so AI agents can query the results.

Same input, same bytes: every report will be reproducible and carry a digest.

> **Status:** pre-alpha. Nothing here is released. `fx scan` runs from a source build ([below](#try-it)). Numbers in these docs are measured by hand on the date each one gives; CI does not produce them yet (the `docs-numbers` job is not built).

## What works today

Last updated 2026-12-13. Every PR that changes what the engine can do, or where it has run, updates this section ([PR-REVIEW](docs/PR-REVIEW.md) checklist). The `queue` CI job checks that every crate in the workspace has exactly one row here, marked as on `main`.

**On real repositories: the corpus run of 2026-12-12 (A-58).** The 26-repository corpus (252,344 files read; 14 UTF-16 files are listed as not read, A-54) gives 27,019 facts, 2,432 of them certificates, and 4,946 findings with the NSA pack 0.2.0: 1,279 in production paths, 442 vendored, 3,185 test, 15 example, 25 docs. The independent OpenSSL check ran on the 2026-12-11 run (A-38) and agreed with all 3,178 certificate verdicts it could judge; it was not rerun. Two limits: recall outside certificates is not measured, and production counts include test-fixture folders intake does not yet know (Q-E36). The first run (A-32, 2026-12-05), before certificates, gave 10 TLS findings, all correct on a hand check ([fx-report README](crates/fx-report/README.md)).

| Part | Crate | On `main` | Run on real repositories |
|---|---|---|---|
| The shared contract: ids, facts, findings, schemas | `fx-core` | Yes, schema 1.4 | Does not apply |
| Windows file IDs from the folder listing: the one audited `unsafe` call ([ADR-0011](docs/adr/0011-one-audited-unsafe-call.md), A-65) | `fx-winfs` | Yes | Through `fx-intake`, in the A-65 Node.js run |
| Intake: walk, path classes, budgets, skip ledger | `fx-intake` | Yes | Yes: the 26-repository corpus, a local run ([fx-pipeline README](crates/fx-pipeline/README.md#measurements-2026-12-04)). Test-fixture folders such as `vectors/` and `test-ca/` are classed as production (Q-E36) |
| Pipeline: workers, sorted runs, merge; the same bytes for any thread count | `fx-pipeline` | Yes | Yes: with the lockfile extractors (A-06), then with every merged extractor (A-32 and A-38) |
| Lockfiles: npm, pnpm, yarn, Cargo, Go, Poetry, uv, pylock, Pipfile, requirements | `fx-deps` | Yes | Yes, in the same run; pnpm and yarn: 22,491 dependencies in 28 real lockfiles (one of them yarn Berry), the same as an independent reader ([fx-deps README](crates/fx-deps/README.md#pnpm-and-yarn-b-04b-2026-12-14)) |
| TLS settings of nginx, Apache and HAProxy | `fx-config` | Yes | Yes: its own census, then through the pipeline in A-32 (22 facts from 6 files). The corpus holds no Apache `mod_ssl` file ([fx-config README](crates/fx-config/README.md)). A-32 found a miss: HAProxy's `tune.ssl.default-dh-param` is recorded as unresolved |
| Prefilter: API names, OIDs, PEM headers | `fx-vocab` | Yes | No: no stage calls it yet |
| Requirement packs and the NSA PP-26-4956 pack | `fx-packs` | Yes | Does not apply |
| Assessment: 8 of the NSA pack's 10 rules, dated compliance, scores | `fx-assess` | Yes | Yes: A-58, 2026-12-12. 4,946 findings from 7 rules; in the A-38 run every certificate verdict the OpenSSL check could judge agreed; recall outside certificates not measured |
| Reports: `findings.ndjson`, `findings.json` with each rule's denominator (A-08b, ADR-0010), the Action 1 `inventory.csv`, a CycloneDX 1.7 CBOM and SARIF 2.1.0 (A-09) | `fx-report` | Yes | Yes: A-32 and A-38 wrote `findings.ndjson` and `inventory.csv` for each of the 26 repositories; A-08b's corpus run (2026-12-12) wrote and re-read `findings.json` for each |
| Certificates in PEM and DER, alone or inside PKCS #7 and CMS bundles: one `certificate` fact each and one `crypto-use` per algorithm (B-01a, B-01c) | `fx-x509` | Yes | Yes: a recall census against Node and OpenSSL (1,599 of 1,602 certificates agree, 0 disagreements), and 2,416 certificates in the 26-repository corpus, where an OpenSSL check agrees with all 3,178 verdicts it can judge; all 39 bundles in the corpus, where OpenSSL 3.5.9 finds the same 28 certificates ([fx-x509 README](crates/fx-x509/README.md#measurements)) |
| Keys (SPKI, PKCS #1, PKCS #8 and encrypted PKCS #8, SEC 1, OpenSSL DSA, OpenSSH), certification requests, and ML-DSA and ML-KEM private-key encodings (B-01b) | `fx-x509` (`x509-key`) | Yes | Yes: 50 probes, and 3,916 keys and requests in the 26-repository corpus, where OpenSSL 3.5.9 and `ssh-keygen` agree with all 3,729 they can compare, 0 disagreements ([fx-x509 README](crates/fx-x509/README.md#keys-and-requests-x509-key)) |
| The `fx` command: `scan` with a manifest, report and inputs digests and a policy exit code; `verify`, `explain`, `rules`, `packs`, `schema`; JSON output for agents | `fx-cli` | Yes | Yes: a local run on Node.js's 57,248 files, 5.4 s warm at 16 threads (twice the time before A-57; A-62), the same report digest on three runs ([fx-cli README](crates/fx-cli/README.md)) |
| JS/TS source: `node:crypto` and WebCrypto calls, on oxc behind the ADR-0012 guard with a tree-sitter fallback (B-07, beta) | `fx-lang-js` | Yes | Partly: 14 probes, a 56-shape hostile suite on Windows, Node.js scanned with 0 contract violations; findings not yet checked by hand ([fx-lang-js README](crates/fx-lang-js/README.md)) |
| Source on tree-sitter, beta. Java: the JCA's `getInstance` calls and key sizes (B-07b); TLS settings, key stores, Bouncy Castle and JWT names (B-07e). Python: `hashlib`, `hmac`, `ssl`, pyca/cryptography and PyCryptodome (B-07c). Go: `crypto/...`, `golang.org/x/crypto` and CIRCL (B-07d) | `fx-lang-tree` | Yes | Yes. Java: 17,618 files of 3 repositories, where independent oracles find the same 196 JCA calls and the same 101 other places. Python: 22,591 files of 7, where CPython's own parser finds the same 2,237 uses; PyCryptodome on probes only. Go: 31,140 files of 5, 2,003 facts, where Go's own type checker agrees. Findings checked by hand only for Go, 33 of 33 right in two repositories ([fx-lang-tree README](crates/fx-lang-tree/README.md)) |
| MCP | — | Not built (A-14) | No |

**The road from here:**
1. **A-39:** intake classes test-fixture folders as tests (Q-E36), so the production count means production.
2. **B-06:** every finding triaged by hand, and the misses A-32 found (HAProxy's DH parameter size) fixed in the readers.
3. **B-08:** the held-out cases, the first recall numbers. Then A-29 (the corpus in CI).

## Try it

From a clone, with the Rust toolchain that `rust-toolchain.toml` names:

```sh
cargo build --release -p fx-cli
./target/release/fx scan path/to/repo --out path/to/report --as-of 2026-12-11 --fail-on non-compliant
```

`--as-of` is the day the packs' dates are judged on; it is never taken from the clock, so the same tree gives the same report digest on any day. The output folder must lie outside the scanned tree and is never overwritten. Exit codes: 0 done, 1 error, 2 a non-compliant finding in production code (with `--fail-on non-compliant`). `fx verify <out> --expect <digest>` proves a report folder is the one a scan wrote. `fx rules` shows which rules this build runs; `fx explain tls-pq-off` prints the pack clauses behind a rule. Every command takes `--format json` for agents and CI ([fx-cli README](crates/fx-cli/README.md)).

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
