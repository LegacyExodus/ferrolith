# Ferrolith plan

**Status:** refined on 3 December 2026 after the critique in the planning repo (`reports/CRITIQUE-AND-HARD-QUESTIONS-2026-12-03.md`). This file is the single source of truth for scope and order; change it by PR.

**Labels:**
- **[E]** an estimate. Durations become commitments only after week-2 measurements.
- **[K]** a technical fact to verify before relying on it.

---

## 1. What we are building

Ferrolith is a local, deterministic Rust tool. It finds cryptography in configuration, certificates, dependencies and source code, and judges every use against named requirements: NSA PP-26-4956, CNSA 2.0 and 1.0, and NIST IR 8547. Each finding comes with evidence, a confidence state and a derivation chain.

It produces the reports an engineer, an auditor and a CISO each need, and it exposes everything to AI agents through JSON and a read-only MCP server.

**What makes it different, in order of proof:**
1. **Measured accuracy:** published precision, recall and unchecked shares, never a bare score.
2. **Traceability:** every finding names its clause, its evidence and its derivation.
3. **Determinism:** byte-identical outputs everywhere.
4. **Safety:** the scanner never runs target code and sandboxes itself.
5. **Agent-native, offline, single binary.**

**Position against AI discovery.** Free LLM prompts now give anyone a first pass at finding cryptography; Cloudflare published theirs (Apache-2.0) and states they have no ground truth and no reproducible comparison. Ferrolith is the **evidence layer** those pipelines lack: proven facts, a public ground truth (X23), and an MCP interface so agents do the analysis on top of facts that replay byte for byte.

---

## 2. Milestones

| Milestone | When [E] | Scope | Exit criteria |
|---|---|---|---|
| **Week 0** | 3 days | Repo, CI skeleton, contract freeze, reading list, interviews and advisor outreach start, IBM and CBOMkit trials | Contracts merged; CI green on 3 OSes; 3 interviews booked |
| **v0.1 alpha** | Weeks 1-3 (15 working days) | Configs, certificates, lockfiles, JS/TS source (T1, beta), packs (NSA, CNSA, IR 8547 dates), HTML report, NSA checklist, CBOM, SARIF, CSV, evidence manifest, read-only MCP, Linux self-sandbox | Definition of done (section 5) |
| **v0.2** | Weeks 4-7 | Java JCA (T1); runtime oracle (Node); waivers with expiry; baseline and `--new-since`; rule changelog; incident mode; derivation checker; "will it fit" (X10); hybrid-construction checker (X5); CBOM interop tests; hybrid-signed evidence (X13); prerequisites (X18); upgrade hazards (X19); compensating controls (X22); downgrade surface (X11, moved up) | Benchmark v1 published with denominators; 3 design partners using it |
| **v0.3** | Weeks 8-12 | Python and Go; config-to-call tracing (X2); data-lifetime exposure (X6); key blast radius (X7); org-wide coupling map (X9); hard cases beyond size limits (X10); assumption watch (X15); open ground-truth benchmark (X23) | First paid pilots delivered; advisor has signed packs |
| **v1.0** | About month 6 | Rust, C#, C/C++ (beta), binaries (beta), Windows sandbox, external pen test, blind audit by a cryptographer, SLSA provenance | Public release decision by the owner |

**The 14-day stretch:** if the contract freeze lands on day 1 and Track B ramps fast, v0.1 can close on day 14. Do not cut the gates to make it.

---

## 3. Week 0 (3 days, both people)

| Who | Task |
|---|---|
| Owner | Create the private repo; branch ruleset; copy this seed; 10 interview requests (design-partner list from Ed3 §14.5); advisor outreach (3 candidates) |
| Owner + partner | **Contract freeze:** `fx-core` types (Fact, Finding, Evidence, Derivation, Confidence, PathClass, UsageContext per ADR-0006), the `Extractor` trait, the JSON schemas, the pack record schema (ADR-0001, ADR-0005) |
| Partner | Corpus manifest: 15 public repos pinned by commit, licences recorded; the synthetic repo generator spec; first 10 held-out cases for Track A's code (configs and reports) |
| Owner | Reading list, each with notes in `docs/standards/`: IR 8547 tables; CNSA 2.0 tables against the rendered PDF; RFC 10024; the CNSA 2.0 FAQ |
| Either | Trial IBM Quantum Safe Explorer (if the licence permits benchmarking) and CBOMkit on 3 public repos; record real strengths and gaps in `docs/competitors.md` |

---

## 4. v0.1 alpha: two tracks, 15 working days

Ownership is in [WORKING-METHODS.md](WORKING-METHODS.md#2-tracks). Track B is planned at about 60% effective capacity in week 1 (Rust ramp-up) and 90% after **[E]**.

### Track A: engine, packs, outputs, CI (owner + agent A)

| Day | Work | Done when |
|---|---|---|
| 1 | Workspace and crates per ADR-0002; CI jobs from [CI-CD.md](CI-CD.md) (fmt, clippy, tests, deny, audit) | CI green on Linux, Windows and macOS |
| 2 | `fx-intake`: sorted walk, path classes, deterministic budgets, skip ledger, symlink and case-collision rules (D13-D15) | Hostile-repo suite passes |
| 3 | `fx-packs`: pack schema, loader, digest, NSA PP-26-4956 records (about 25) | Every record cites its section |
| 4 | CNSA 2.0 and 1.0 records; IR 8547 date records (only clauses read) | Records reviewed by the partner |
| 5 | `fx-assess`: rule evaluation, three-state compliance, integer scores, both views | Snapshot tests over hand-made facts |
| 6 | Determinism matrix job (runs, threads, OSes, CRLF and LF checkouts) | Required and green |
| 7 | `fx-report`: findings JSON and NDJSON, CSV inventory with NSA action-1 fields | Schema-validated |
| 8 | CycloneDX 1.7 CBOM and SARIF 2.1.0 | Validated against official schemas |
| 9 | HTML report: executive summary, NSA checklist, findings with evidence and derivations, production versus test split, known-gaps ledger, denominators | Snapshot of the sample report reviewed by both |
| 10 | Evidence manifest and report digest; `fx explain`, `fx schema` | Digest reproducible across the matrix |
| 11 | `finding-diff` job (fails on loss, lists gains) | Required |
| 12 | Scale gate (release binary, peak RSS, slope) | Required |
| 13 | `fx-mcp` read-only (`list_findings`, `get_finding`, `get_evidence`, `get_cbom`, `coverage`) | Driven end to end by Claude Code |
| 14 | Linux self-sandbox (Landlock, seccomp) **[K]**; network-deny test | Sandbox test green |
| 15 | Buffer; scorecard; tag `v0.1.0-alpha.1` | Section 5 all green |

### Track B: extractors, corpus, evidence (partner + agent B)

| Day | Work | Done when |
|---|---|---|
| 1-2 | Rust ramp-up through `fx-x509`: PEM and DER certificates, keys and CSRs: algorithm, size, curve, validity, chain role; ML-DSA key encodings (seed-only, expanded); MTC signature algorithm recognized (X21) | Probes per rule |
| 3-4 | `fx-config`: nginx, Apache, HAProxy, `openssl.cnf`, `sshd_config`, strongSwan (IKEv2 ML-KEM per draft-ietf-ipsecme-ikev2-mlkem); PQ group order, preferred versus advertised (X20) | Unknown directives listed, not ignored |
| 5 | `fx-config`: Kubernetes ingress TLS, `java.security`, Spring TLS properties | Probes pass |
| 6-7 | `fx-deps`: npm, pnpm, yarn, Cargo, Go, pip and Poetry, Maven lockfiles | Exact versions, no network |
| 8 | Readiness DB v0: 30 libraries, each claim with a changelog URL and a checked date. Seed the list from Cloudflare's PQC support matrix, then re-check every line against the maintainer's own notes | Schema-checked |
| 9 | Corpus run, hand triage of every finding; false positives become negative probes | Triage log committed |
| 10-12 | `fx-lang-js` on `oxc` **[K]**: imports and calls for Node `crypto`, WebCrypto, `tls`, `jose`, `jsonwebtoken`, `node-forge`; literals and same-file constants; one-hop wrappers; aliases unresolved (AUD-01 lesson) | Probe pairs per API; marked `beta` |
| 13 | Held-out run for Track A's code (written by the partner); triage | Results recorded separately |
| 14 | JS/TS precision on the triaged corpus, with denominators | Published in the scorecard |
| 15 | Buffer | — |

**Cut order if behind** (never cut gates): MCP (day 13) → HTML polish → JS/TS wrappers → JS/TS entirely (v0.1 ships as config, certificate and dependency only, which is still sellable for service-led assessments).

---

## 5. Definition of done for v0.1

- [ ] One binary runs offline on Windows, macOS and Linux.
- [ ] The determinism matrix is green: byte-identical across runs, thread counts, OSes and CRLF/LF checkouts.
- [ ] 0 contradicted `proven` findings on the held-out set; unchecked shares printed.
- [ ] Every finding has a rule, a requirement clause, evidence, confidence and a derivation chain.
- [ ] Packs are marked "unreviewed" until the advisor signs them.
- [ ] The hostile-repo suite and fuzz smoke tests pass; every skip is listed with its reason.
- [ ] The scale slope is within budget on 50k synthetic files; Ghost runs nightly.
- [ ] Supply-chain checks are green; no placeholder code exists.
- [ ] README numbers are generated from CI; `STATUS.md` is current.
- [ ] The scorecard is honest per area, saying what holds each score back.

---

## 6. Language order

v0.1 covers every ecosystem through configs, certificates and lockfiles.

Source languages:
1. JavaScript/TypeScript (v0.1, beta);
2. Java and Kotlin (v0.2);
3. Python and Go (v0.3);
4. Rust and C# (v0.4);
5. C/C++ (v0.5-0.6, beta first);
6. Swift, Android Kotlin, PHP and Ruby on demand.

A language adds facts, never rules. Each starts `beta` until its held-out set and runtime oracle exist.

---

## 7. Features beyond the baseline (phased)

| Id | Feature | Phase |
|---|---|---|
| X1 | Proof-carrying findings: derivations in v0.1; independent checker in v0.2 | v0.1-v0.2 |
| X2 | Config-to-call tracing | v0.3 |
| X3 | Shadow-crypto detection (hand-written primitives) | v0.2 source, v0.4 binaries |
| X4 | Randomness provenance | v0.3 |
| X5 | Hybrid construction checker (RFC 10024, X-Wing style) | v0.2 |
| X6 | Data-lifetime exposure from IaC | v0.3 |
| X7 | Key blast radius | v0.3 |
| X8 | Ciphertext archaeology | v0.4 |
| X9 | Org-wide coupling map | v0.3 |
| X10 | Hard cases (ADR-0006): "will it fit" size simulation first, then hardware-bound, specialized, custom-protocol, no-standard and external-party obstacles | v0.2 (size); v0.3 (others) |
| X11 | Downgrade surface: verifiers and trust stores that still accept classical credentials; fallback certificate pairs | **v0.2** (moved up: authentication is now urgent) |
| X12 | Self-sandboxing scanner | v0.1 Linux; later Windows and macOS |
| X13 | Hybrid ML-DSA + Ed25519 signed evidence **[K: aws-lc-rs API status]** | v0.2 |
| X14 | Reproducible verdicts | v0.1 |
| X15 | Assumption watch | v0.3 |
| X16 | Key-leak paths (taint) | v0.4 |
| X17 | Usage context on every fact (TLS, SSH, JOSE, SAML, IPsec, X.509, code signing, HPKE, custom) (ADR-0006) | v0.1 schema |
| X18 | Prerequisite graph: findings grouped by shared blocker; "actionable now" versus "blocked" | v0.2 |
| X19 | Upgrade-hazard predictor: KeyUsage strictness, ClientHello over one packet, key encodings, fixed buffers | v0.2 |
| X20 | PQ key exchange preferred versus merely advertised (config group order) | v0.1 |
| X21 | Merkle Tree Certificate awareness (`id-alg-mtcProof`, draft-09) | v0.1 |
| X22 | Compensating controls: declared PQ proxies, tunnels or SASE; findings stay, marked `compensated` | v0.2 |
| X23 | Open ground-truth benchmark for cryptography discovery (public labelled corpus plus scorer; held-out part stays private) | v0.3 |
| W1 | Waivers with owner and expiry | v0.2 |
| W2 | Baseline and `--new-since` | v0.2 |

Route analysis (`N`, `S`, `P`, `H`): `S` and `P` when proven, `N` only with IaC proof, otherwise `unknown`.

---

## 8. Targets (measured, published with denominators)

| Area | v0.1 target [E] |
|---|---|
| Cold scan | 10k files in under 60 s on a CI runner (judged on CI, not local machines) |
| Incremental | Under 5 s after a typical commit |
| MCP query | p95 under 100 ms |
| Memory | 50k files within 2× the 10k peak; default budget 2 GiB |
| `proven` accuracy | 0 contradicted on the held-out set |
| Precision | At least 95% on the triaged corpus (configs, certificates, lockfiles) |
| Determinism | Byte-identical across the full matrix |

---

## 9. Risks

| Risk | Mitigation |
|---|---|
| No customer validation yet | Interviews from week 0; 3 design partners by v0.2; prices published only after paid pilots |
| No cryptographer yet | Packs marked "unreviewed"; advisor recruitment from week 0; no CNSA claims in marketing until signed |
| Track B ramp-up | Extractors are small, probe-driven units; pair on the first two days |
| Review bottleneck | PRs of 400 lines or fewer; one review window per day per person |
| Standards change | Packs are data; rule changelog; assumption watch |
| Discovery commoditized by free AI prompts | Sell evidence, not discovery: proofs, ground truth (X23), clause traceability, offline replay; let agents build on Ferrolith through MCP |
| Legal (export control, endorsement, trademark, liability) | Counsel before public alpha (QUESTIONS.md Q-L1-Q-L4) |
