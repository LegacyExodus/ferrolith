# Work queue

The one list of work that people and agents claim. [PLAN.md](PLAN.md) says what and why; this file says who is doing what, now. Any number of agents can work in parallel if each follows the claim rule (R27).

---

## 1. Claiming an item

1. `git fetch`. Take the first item of your track that is `ready` and whose **Needs** are all `done`.
2. **Check that it is free:** `git ls-remote --heads origin "*/<ID>-*"` prints nothing.
3. **Claim it at once.**
   - Create the branch `<track>/<ID>-<slug>`, for example `a/A-01-intake`.
   - Set the row to `claimed`, commit and push.
   - The pushed branch is the claim, and the first push wins. If the push fails because the branch exists, take another item.
4. **Stay inside the item's Paths.** Touch only the paths in its row. If you need another path, stop: add a question or a new item. Never edit inside another item's paths (R25).
5. **Open the PR early.** A draft is fine. Set the row to `in review #N`.
6. **Mark it done in the PR itself.** Before merge, set the row to `done #N`. The owner merges (R22).
7. **Stale claims:** if a claim has had no push for 2 working days, the owner may release it back to `ready`.

**Status values:**
- `ready`
- `blocked: <Id or Q-id>`
- `claimed`
- `in review #N`
- `done #N`

Rows sit on separate lines, so two PRs that change two different rows merge cleanly.

**A PR that finishes an item or decides a question also updates the rows that wait on it.** A row is `blocked:` exactly the open items and questions it needs, and becomes `ready` when the last is done. CI's `queue` job (`node .github/scripts/queue-check.mjs`) refuses a row blocked on a done item or a decided question, a `ready` row that needs open work, and a blocked row that leaves out an open need (audit AB-05).

---

## 2. Week 0

| Id | Track | Item | Needs | Paths | Done when | Status |
|---|---|---|---|---|---|---|
| W0-1 | A+B | Contract freeze: `fx-core`, schema bundle, ADR-0007 | — | `crates/fx-core`, `docs/adr/0007-*` | Both people approve; merged | done #1 |
| W0-2 | A | This queue and the claim rule (R27, R28) | — | `docs/QUEUE.md`, `AGENTS.md`, `docs/WORKING-METHODS.md`, `docs/AGENT-LOOP.md`, `STATUS.md` | Merged | done #2 |
| W0-3 | A | CI skeleton: fmt, clippy, tests on 3 OSes, deny, audit, osv-scanner, golden ids | W0-1 | `.github/`, `deny.toml`, `docs/CI-CD.md` | Green on Linux, Windows and macOS | done #3 |
| W0-4 | O | `main` ruleset with the required checks (CI-CD §2). Set it after W0-10: that PR renames `clippy` to `clippy (ubuntu-latest)` and `clippy (windows-latest)`, so a ruleset set earlier would block it | W0-3, W0-10 | GitHub settings | Checks enforced on `main` | done #10 |
| W0-5 | B | Corpus manifest: public repositories pinned by commit, licences recorded (26: 8 `small`, 11 more in `full`, 7 `scale`), with `fetch.sh` and the encoding census | — | `corpus/` | Manifest merged | done #22 |
| W0-6 | B | First 10 held-out cases for Track A's code, in the private held-out repository | — | `ferrolith-heldout` | Cases exist; Track A never reads them (R8) | done #36 |
| W0-7 | O | Standards notes: IR 8547 and RFC 10024 (the CNSA 2.0 notes moved to W0-7b) | — | `docs/standards/` | Every note cites its section | done #21 |
| W0-7b | O, then A | CNSA 2.0 notes: CNSS Policy 15 (4 March 2025) tables and NSA's CNSA 2.0 FAQ v2.2. Neither can be fetched on the build PC (cnss.gov's certificate chain is not trusted there; the FAQ is download-only), so the owner saves both into `ferrolith-workbench/sources/`; then they are noted like W0-7 | W0-7 | `docs/standards/` | Every note cites its section | ready |
| W0-8 | Any | Competitor trials: CBOMkit, IBM Quantum Safe Explorer (if its licence allows), Cloudflare's prompts (public code or a local model only) | — | `docs/competitors.md` | Strengths and misses recorded | ready |
| W0-9 | O | 10 interview requests; 3 advisor candidates | — | Outside the repo | Sent | ready |
| W0-10 | A | Stricter lints: lossy casts, catch-all enum arms, `unwrap`, printing in libraries, `#[expect]` with reasons; clippy on Linux and Windows; overflow checks in release | W0-3 | `Cargo.toml`, `clippy.toml`, `.github/workflows/ci.yml`, lint-only fixes | Clippy clean on both OSes; golden ids unchanged | done #5 |
| W0-11 | A+B | Algorithm registry (ADR-0008): registered ids only, role check, schema enum generated from it | W0-1 | `crates/fx-core`, `docs/adr/0008-*` | Both people approve; schema and registry equal | done #6 |
| W0-12 | A | Delivery modes (CLI, binary, GitHub Action, subscription) and the stack profile in the plan; the independent-audit rules for the second account; at the owner's request | — | `docs/PLAN.md`, `docs/QUEUE.md`, `docs/QUESTIONS.md`, `docs/ARCHITECTURE.md`, `docs/audits/README.md`, `AGENTS.md` | Owner merges | done #12 |
| W0-13 | A | Project skills for every agent and account (local and cloud): work an item, review a PR, audit, measure, verify crypto facts, hand off. Thin procedures that point to the canonical docs | W0-12 | `.claude/skills/`, `AGENTS.md` | Each skill names only rules that exist; owner merges | done #15 |

## 3. Track A: engine, packs, outputs, CI

| Id | Item | Needs | Paths | Done when | Status |
|---|---|---|---|---|---|
| A-01 | `fx-intake`: byte-sorted walk, path classes, byte budget, skip ledger, symlinks, case and normalization collisions (D3, D13-D15) | W0-1; Q-E5, Q-E6 (defaults proposed in the PR) | `crates/fx-intake` | Hostile-repo tests pass on 3 OSes | done #4 |
| A-02 | `fx-vocab`: Aho-Corasick prefilter over API names, OIDs, PEM headers and algorithm strings | W0-1 | `crates/fx-vocab` | No probe's file is ever filtered out | done #11 |
| A-03 | `fx-packs`: loader, digest, NSA PP-26-4956 records | W0-1, W0-11; Q-E7 (TOML) | `crates/fx-packs`, `packs/nsa/` | Every record cites its section | done #7 |
| A-04 | IR 8547 records with dates, from [docs/standards/nist-ir-8547.md](standards/nist-ir-8547.md) (only clauses read; each "Reading" there confirmed first) | A-03, W0-7 | `packs/` | Reviewed by the partner | ready |
| A-04b | CNSA 2.0 and 1.0 records | A-03, W0-7b | `packs/` | Reviewed by the partner | blocked: W0-7b |
| A-05 | `fx-assess`: rules, three-state compliance, integer scores, both views. Joins a certificate's `crypto-use` facts to its `certificate` fact on `cert-sha256` (Q-E8), so root-only rules (NSA `a3-root-*`) match roots, not every `x509-pki` key; a cipher selector (Q-E30) is unknown to algorithm rules, never compliant. Design: [ADR-0009](adr/0009-assessment.md) | A-03 | `crates/fx-assess` | A positive and a negative probe per rule over hand-made facts; a test fails if any built-in pack names a rule id that is neither implemented nor waiting; every mutant of the workbench script fails the suite | done #31 |
| A-05b | `fx-assess`: `sup-pqc-unknown` and `pq-capable-but-classic-default`, from the readiness database: a dependency whose library has no post-quantum claim, and a library that supports post-quantum key establishment while the configuration keeps the classical default. Until then every assessment lists both as waiting on B-05, never skipped silently | B-05 | `crates/fx-assess` | A positive and a negative probe for each; `WAITING` is empty | blocked: B-05 |
| A-06 | Pipeline: rayon workers, bounded channel, shard writer, k-way merge (ADR-0002). ARCHITECTURE §3 names no crate for it; the proposal is `fx-pipeline` | A-01 | `crates/fx-pipeline` | `--threads 1` equals N threads byte for byte | done #20 |
| A-07 | Determinism matrix job | A-06 | `.github/` | Required and green | ready |
| A-08 | `fx-report`: `findings.ndjson` and `inventory.csv`, the cryptography inventory with the NSA PP-26-4956 Action 1 fields (where, algorithm, role, flags, Shor exposure). Streaming writers that check their input's id order | A-05 | `crates/fx-report` | Every NDJSON line validates against the bundle's `Finding` and reads back equal; the CSV parses under RFC 4180 by two independent parsers; a mutation run | done #39 |
| A-08b | `findings.json`: one document with `as_of`, the packs, the counts with their denominators, and the findings. A new record in the schema bundle, so a shared contract: an ADR and Track B's review (R25) | A-08 | `crates/fx-report`, `crates/fx-core/schemas/`, `docs/adr/` | Schema-validated; both tracks approve | ready |
| A-09 | CycloneDX 1.7 CBOM and SARIF 2.1.0 | A-08 | `crates/fx-report` | Valid against the official schemas | ready |
| A-11 | Manifest and report digest; `fx explain`, `fx schema` | A-08 | `crates/fx-cli` | Digest reproducible across the matrix | done #49 |
| A-12 | `finding-diff` job | A-11 | `crates/fx-bench`, `.github/` | Required | ready |
| A-13 | Scale gate | A-06, A-11 | `crates/fx-bench`, `.github/` | Required | ready |
| A-14 | `fx-mcp`, read-only | A-11 | `crates/fx-mcp` | Driven end to end by Claude Code | ready |
| A-15 | Linux self-sandbox; network-deny test | A-11 | `crates/fx-cli` | Sandbox test green | ready |
| A-16 | `fx-vocab` spelling map: surface spellings, JOSE and TLS names, OIDs → registry ids, with the role where a name alone is ambiguous (ADR-0008 §4) | A-02 | `crates/fx-vocab` | Every mapped id is registered; each table cites its source (RFC 7518, IANA TLS groups, OID registries) | ready |
| A-17 | `prefilter-recall` gate: run the corpus with the prefilter on and off and compare the facts; add the job to `docs/CI-CD.md` | A-02, A-06, B-07 | `crates/fx-pipeline/tests/`, `.github/`, `docs/CI-CD.md` | The facts are byte-identical; the job is required in CI | blocked: B-07 |
| A-18 | Release: `release.yml` builds static binaries for 3 OSes, SHA-256 checksums, artifact attestations, our own SBOM and CBOM; draft release only (PLAN §10.1) | A-11 | `.github/workflows/release.yml`, `Cargo.toml` (dist metadata) | A test tag gives artifacts that `gh attestation verify` accepts and whose checksums match | ready |
| A-19 | GitHub Action: download, verify, scan, SARIF upload, job summary with denominators, policy gate (PLAN §10.2) | A-09, A-18 | `action/`, `.github/workflows/action-selftest.yml` | Self-test green on 3 OSes; a tampered checksum fails it; held-back results are counted by rule | blocked: A-09, A-18 |
| A-20 | `fx-stack`: the stack profile, `stack.json` and its schema (PLAN §10.4) | A-06, B-04, B-05 | `crates/fx-stack` | Snapshot tests on the corpus; every count prints its denominator; manifest-only dependencies are `declared` | blocked: B-05 |
| A-21 | Subscription design: the upload schema (no source text), threat model, tenancy, pack feed signing (PLAN §10.3) | A-09; Q-B6 | `docs/SUBSCRIPTION.md` | Owner approves; a test proves the upload schema cannot carry source text | blocked: A-09, Q-B6 |
| A-22 | Speed from the 2026-12-04 audit: the LF view and line index use `memchr` (SIMD) instead of byte loops; no output changes | A-01 | `crates/fx-core/src/span.rs`, `crates/fx-core/Cargo.toml`, `Cargo.toml`, `Cargo.lock` | Property tests prove identical output to the old code; a same-session A/B shows the gain | done #13 |
| A-23 | Compress the sorted runs and `facts.ndjson` with zstd (ADR-0002 §5; ARCHITECTURE §2 names `facts.ndjson.zst`). A-06 writes plain NDJSON | A-06 | `crates/fx-pipeline`, `Cargo.toml`, `Cargo.lock` | The same bytes for any thread count, compressed and decompressed; a same-session A/B of size and time | ready |
| A-24 | Lazy views (2026-12-04 audit): `FileInput` builds the LF view and line index only when an extractor reads them, so a file no extractor accepts costs no view. A shared contract: its own PR, reviewed by both (R25) | A-06 | `crates/fx-core/src/extract.rs` | A property test shows lazy and eager inputs give the same facts; a same-session A/B (A-06 measured at most about 12%, [fx-pipeline README](../crates/fx-pipeline/README.md#measurements-2026-12-04)) | ready |
| A-25 | The pipeline sends language extractors only files that pass the prefilter, run on raw bytes (2026-12-04 audit): the LF view only drops a CR before an LF, and no term contains either byte. Lockfile, config and certificate extractors stay routed by path (fx-vocab) | A-06, B-07 | `crates/fx-pipeline` | A property test shows raw bytes and the LF view pass and fail together; A-17's gate compares prefilter on and off | blocked: B-07 |
| A-26 | UTF-16 text (2026-12-04 audit): intake classes a file with a NUL in its first 8 KiB as binary, so UTF-16 sources and configs never reach text extractors. Files with a UTF-16 mark: 12 of the 252,408 files in the 26-repository corpus (11 encoding fixtures and one audio file), but 80 of 769 in Windows PowerShell's folder. **As decided in Q-E12:** a file that starts with a UTF-16 byte order mark and whose rest decodes as strict UTF-16 with no U+0000 is decoded into a UTF-8 view; a UTF-8 byte order mark is left out of the view too, so extractors stop skipping it one by one (`fx-deps` does it itself today); a file with a UTF-16 mark that fails the strict decode (an audio file in the corpus does), one that looks like UTF-16 without a mark, or one that starts with a UTF-32 mark stays binary and is listed with a new notice reason, `undecoded-text` (outcome `scanned`), so it is never silent (R2). Digests stay over raw bytes (D5). Changes the shared contract (the new reason and its schema): its own PR, reviewed by both (R25) | A-01; Q-E12 | `crates/fx-intake`, `crates/fx-core/src/extract.rs`, `crates/fx-core/src/skip.rs`, `crates/fx-deps/src/common.rs` | Probes in UTF-16 LE and BE with a mark, and UTF-8 with a mark: spans and line:col point into the view, and the facts and ids equal those of the same text saved as UTF-8 without a mark at the same path. A UTF-16 file without a mark, a UTF-32 file and a binary file that starts with `FE FF` (a probe modelled on the corpus's `problem.pcm`) are each listed `undecoded-text` | ready |
| A-27 | The `docs-numbers` CI job (CI-CD §1, HARNESS L14, R6), which no row created: CI regenerates `docs/numbers.json` from the scale gate and the measure runs, and a docs check fails on a hand-typed measured number. Until it exists, the fx-deps and fx-pipeline READMEs carry dated local measurements with a reproduce command | A-06 | `.github/workflows/`, `docs/numbers.json`, `crates/*/README.md`, `README.md` | The check fails on a typed number in a probe README; the fx-deps and fx-pipeline numbers come from `docs/numbers.json` | ready |
| A-28 | Registry gaps found by W0-7: `secp256r1kyber768draft00` (RFC 10024 §7.4, code point 25498, obsoleted) and the Ascon family (IR 8547 Tables 7 and 8: Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128). A shared contract: its own PR, reviewed by both (R25) | W0-7 | `crates/fx-core/src/algo.rs`, the generated schema enum | Each id cites its source; schema and registry equal; golden ids unchanged | ready |
| A-29 | The corpus in CI, which no row created (HARNESS §3 promises the `small` tier in under 2 minutes in CI and `full` nightly): a job runs `corpus/fetch.sh` into a cache keyed by the manifest's hash, then scans each repository; a nightly job does the same for `full` | W0-5, A-06 | `.github/workflows/`, `docs/CI-CD.md` | The `small` job's time is printed and under 2 minutes with a warm cache; a manifest edit invalidates the cache; a repository that fails to fetch fails the job, never skipped silently | ready |
| A-30 | Lockfiles get their own byte cap, 32 MiB, in intake: the named lockfiles of every format `fx-deps` reads, never the 1 MiB config cap (Q-E9). Other per-type caps wait on Q-E4 | Q-E9 | `crates/fx-intake`, `crates/fx-pipeline` | A lockfile of 4 MiB plus one byte is read, not listed `too-large`; one over 32 MiB is listed `too-large`; a synthetic 32 MiB `package-lock.json` passes the scale gate's time and memory bounds | ready |
| A-31 | Readers accept every earlier minor of their major (Q-E13): `SchemaVersion` reads `1.0` and `1.1`, writes `1.1`, refuses `1.2`, `2.0` and malformed versions; the JSON Schema bundle accepts the same set. A shared contract: Track B reviews (R25) | Q-E13 | `crates/fx-core`, `crates/fx-core/schemas/` | A 1.0 fact reads, keeps its id, and is written back as 1.1; each refused version has a test; a mutation run | done #34 |
| A-32 | The first assessment on real repositories. Until now every rule has run on hand-made facts only. Intake, the pipeline with every merged extractor, `fx-assess` with the NSA pack and `fx-report`, over the 26-repository corpus, as an ignored test like `fx-pipeline`'s `measure`. Rerun when B-01a merges, so the certificate rules join | A-08 | `crates/fx-report/tests/`, `crates/fx-report/Cargo.toml`, `crates/fx-report/README.md`, `Cargo.toml`, `STATUS.md`, `README.md` | Per rule: the facts judged and the findings by verdict, each with its denominator; open group lists and unjoined certificate uses counted; every finding listed for B-06's triage; README's "What works today" updated | done #41 |
| A-33 | README's "What works today": every part, whether it is on `main`, and whether it has run on real repositories. The `queue` job checks that every workspace crate has one row, marked as on `main` | — | `README.md`, `docs/PR-REVIEW.md`, `.github/` | The check fails on a missing row, a new crate not marked as on `main`, a missing date and a broken row | done #37 |
| A-34 | `fx-assess` counts the `crypto-use` facts whose algorithm is unresolved: a new `Counts` field. No rule can judge them (ADR-0009 §2), and today nothing counts them, so a report must recount them itself. Found by A-32: three HAProxy `tune.ssl.default-dh-param` uses got no verdict and no count | A-32 | `crates/fx-assess`, `docs/adr/0009-assessment.md`, `crates/fx-report/tests/corpus.rs` | A probe with an unresolved use moves the count and a resolved one does not; the A-32 summary reads the count from `fx-assess`; a mutation run | done #48 |
| A-35 | `tls-pq-off` after Q-E32: which part of a TLS group list predicts the negotiated group, given OpenSSL 3.5+ tuples and client order by default (Track B's answer, #38). The non-compliant verdict (no quantum-safe group at all) stands either way; the compliant-or-interim boundary changes | Q-E32 | `docs/adr/0009-assessment.md`, `crates/fx-assess`, `docs/QUESTIONS.md` | ADR-0009 §3 states the rule with OpenSSL source citations; probes for one tuple, several tuples, a quantum-safe group alone in the first tuple, and stated server preference; a mutation run | blocked: Q-E32 |
| A-36 | Ready to be public (the owner plans to move the repository to the LegacyExodus organization and open it): SECURITY.md with GitHub's private vulnerability reporting, CONTRIBUTING.md, and a `public-check` CI step that refuses personal e-mail addresses and local user paths in tracked files. Commit history and the owner's settings are the owner's, listed in the PR | — | `SECURITY.md`, `CONTRIBUTING.md`, `.github/`, `STATUS.md`, `docs/QUEUE.md` | The check fails on a personal address, a real user folder and an 8.3 short path, passes on test fixtures and `HEAD~1`, and passes on `main` | done #42 |
| A-37 | `fx-x509`: a likely self-signed certificate's ECDSA signature takes its own subject key's curve (`ecdsa-<curve>`, confidence `inferred`; RSA and DSA signature sizes stay judged at the issuer, ADR-0009 §3), by OpenSSL's `EXFLAG_SS` test (names; authorityKeyIdentifier keyid, serial and issuer against the certificate; signature algorithm against the key; no malformed key identifier); and every signature OpenSSL's `obj_xref.txt` pairs with an RSA, DSA or ECDSA key (NIST `sigAlgs` 1-16, PKCS #1 3 and 15-16, OIW, RIPEMD-160, MDC-2) plus NIST's hash arc 1-12. Found by the A-32 rerun's OpenSSL oracle: 77 self-signed P-384 and P-521 roots flagged `cert-alg-not-approved` on their own signature (false positives), and 8 signatures `unknown-oid` (4 ECDSA with SHA-3, 4 DSA with SHA-384 or SHA-512); the corpus's other `unknown-oid` signatures are GOST, SM2 and test OIDs. Track B has no claim or open PR on `fx-x509` (B-01b, B-01c ready, unclaimed), so Track A fixes it and the PR says so (as AB-01..03 did the other way) | B-01a | `crates/fx-x509`, `probes/x509/` | Probes: self-signed, re-keyed, other algorithm, malformed key identifiers; the oracle agrees with every certificate verdict on the corpus; mutants caught | done #55 |
| A-38 | The A-32 rerun with certificates: the corpus harness reads them (`fx-x509`) and counts findings by path class; an independent OpenSSL oracle checks every certificate verdict | A-32, B-01a, A-37 | `crates/fx-report/tests/corpus.rs`, `crates/fx-report/README.md` | Same bytes at 16 and 5 threads; the oracle agrees with every verdict it can judge | done #57 |
| A-39 | Intake classes test-fixture folders the corpus shows as production (Q-E36): 1,011 of the A-38 run's 1,149 production findings | Q-E36 | `crates/fx-intake/src/class.rs` | Each new name with its corpus evidence and near misses (a production folder of the same name) as tests | blocked: Q-E36 |
| A-40 | CONTRIBUTING states the dependency rule that `deny.toml` and CI enforce: crates.io only, a reason for each new dependency, how updates merge (owner, 2026-12-11) | — | `CONTRIBUTING.md` | The text matches `deny.toml` and the CI jobs | done #59 |

### Track A: findings of the 2026-12-11 blind audit

From [audits/2026-12-11-gemini-blind.md](audits/2026-12-11-gemini-blind.md), where each finding has its verdict. Track B has no claim in these crates, so Track A fixes them. Each fix comes with a test that fails without it.

| Id | Item | Needs | Paths | Done when | Status |
|---|---|---|---|---|---|
| A-41 | The 2026-12-11 blind audit: each finding checked on the audited commit, with a verdict, a severity and a row | — | `docs/audits/2026-12-11-gemini-blind.md`, `docs/QUEUE.md`, `docs/QUESTIONS.md`, `STATUS.md` | Merged | done #60 |
| A-42 | `tls-pq-off` judges each group list (one directive) on its own, not a whole file; a generic id or a pre-standard draft is never quantum-safe; ADR-0009 §3 says so (GA-01, GA-02) | — | `crates/fx-assess`, `crates/fx-cli/tests`, `docs/adr/0009-assessment.md`, `RULES-CHANGELOG.md` | The auditor's four cases and their near misses are probes | done #61 |
| A-43 | `fx verify` and `--out`: outputs and manifest opened only as regular files, never through a link; the manifest only in the form `fx` writes (no duplicate keys, the `digested` keys checked), its size checked before decoding; `--out` checked without trailing separators and against the root by identity; a bad root reported as such before `--out` exists; JSON-mode errors, bidi marks, not-applicable counts, `--threads` digits only (GA-03, GA-04, GA-05, GA-30, GA-35) | — | `crates/fx-cli`, `crates/fx-intake` (the shared no-follow open) | A test per case: link, FIFO on Unix, duplicate key, trailing `/` | done #63 |
| A-44 | `inventory.csv`: a formula trigger after leading blanks, `\|`, and the text after a `;` guarded (quoting does not stop a split on `;`); the findings order checked (GA-07, GA-30) | — | `crates/fx-report` | The auditor's case, read back by the RFC 4180 parser and Python's `csv` | done #62 |
| A-45 | OpenSSL group lists as OpenSSL reads them: aliases resolved before `-`, the first of duplicates kept, n log n time, each group charged to `max_nodes`; an empty `Groups` or `Ciphersuites` stated, never silent (GA-08, GA-19) | — | `crates/fx-config` | Cases from `t1_lib.c` at `fc9cc24`; a 1 MiB list in n log n time | done #64 |
| A-46 | `fx-x509` on hostile certificates: a role the key cannot play is unresolved, never a contract error, and the bundle goes on; only signing OIDs sign; RSASSA-PSS parameters required; an unknown field type unreadable; TBSCertificate in order with nothing left over; duplicate extensions refused; inner and outer signature algorithms compared; keyUsage unused bits masked; a negative modulus has no size (GA-10, GA-15, GA-23, GA-28) | — | `crates/fx-x509` | Each case a hostile test; mutants on every keyUsage bit killed | done #65 |
| A-47 | PEM blocks: a marker is one line, the nearest BEGIN before an END opens the block, C arrays, Python byte strings, `\/` and `\`-newline are read; `accepts` searches once, with no allocation (GA-16, GA-32) | A-46 | `crates/fx-x509` | The auditor's three cases and the 27 OpenSSL test certificates; speed A/B on Node.js | done #68 |
| A-48 | NSA pack: `a4-reissue-rsa` for every role; MD5 and SHA-1 flagged under Actions 1 and 4; loading refuses a role no listed algorithm can play; the packs README on `WAITING` (GA-11, GA-12, GA-26) | — | `packs/`, `crates/fx-packs`, `RULES-CHANGELOG.md` | The auditor's two certificate cases flagged; the new digest pinned | done #78 |
| A-49 | Schema 1.2, a shared contract in its own PR (R25): certificate facts carry the version and OpenSSL's likely-self-signed test, the skip reason `unsupported-encoding` and the algorithm id `null-cipher` (for A-61) exist; the root rules judge self-signed CAs and v1 roots, never self-issued ones (GA-14, GA-24) | A-46 | `crates/fx-core`, the schema bundle, `crates/fx-x509`, `crates/fx-assess` | The v1 and key-rollover cases; golden ids rechecked | done #76 |
| A-50 | Curves the registry lacks (`secp224r1`, `prime192v1`, the binary curves) give generic ids with their names, so `a1-flag-curves` flags them (GA-13) | A-45, A-46 | `crates/fx-config`, `crates/fx-x509` | The auditor's two cases flagged | done #74 |
| A-51 | `fx-config` directives: a byte order mark, `)` after a quote, Apache and HAProxy escapes, Apache `\` continuations, `-all +TLSv1.2`, OpenSSL `+` entries, HAProxy `server-template` and `bind` options; `accepts` ignores comments and `key = value` files (GA-18, GA-25) | A-45 | `crates/fx-config` | The auditor's twelve cases | done #67 |
| A-52 | `oids.rs`: id-ecDH, id-RSAES-OAEP, HSS/LMS, ECDSA with SHAKE; OID arcs of any length (GA-27) | A-46 | `crates/fx-x509` | The auditor's four certificates resolved | done #69 |
| A-53 | `fx-deps`: one-line `( )` blocks, a strict `go` version, PEP 440 exact pins only, `[[package]]` only as tables; uv `subdirectory`, npm optional peer entries and v1 aliases, `requirements/` subfolders, TOML closings of 4 and 5 quotes, a depth ceiling under `toml`'s 80 (GA-09, GA-22) | — | `crates/fx-deps` | The auditor's twelve cases; TOML checked against Python's `tomllib` | done #66 |
| A-54 | A UTF-16 file (byte order mark) is recorded as `unsupported-encoding`, never silent (GA-17) | A-49 | `crates/fx-intake`, `crates/fx-pipeline` | The auditor's two cases recorded | done #82 |
| A-55 | Intake and pipeline: the generated-file header anchored to a generator's line; no case notice beside a skip of the same file; I/O errors reported as I/O; `.run` record lengths bounded (GA-20, GA-29) | — | `crates/fx-intake`, `crates/fx-pipeline` | The auditor's case gates again; a test per item | done #71 |
| A-56 | One report digest on LF and CRLF checkouts: the inputs digest is over the text view the extractors read; ADR-0003 D5 and the fx-cli README say so (GA-21) | — | `crates/fx-pipeline`, `crates/fx-cli`, `docs/adr/0003-*` | The auditor's LF and CRLF trees give one digest | ready |
| A-57 | The walk opens each folder without following links and checks its identity before and after listing it; file ids on Windows (GA-06) | — | `crates/fx-intake` | A folder swapped during the walk is caught | done #75 |
| A-58 | Docs and CI from the audit: the stale claims of GA-33; `cargo-deny` and `osv-scanner` pinned by version (GA-33, GA-35) | — | crate READMEs, `docs/`, `Cargo.toml`, `crates/fx-core/src/lib.rs`, `.github/workflows/ci.yml` | Each claim rechecked against a run | done #83 |
| A-59 | Mutation reruns on `fx-assess` and `fx-x509`: no surviving mutant that changes behaviour; the hollow hostile tests made real (GA-31) | A-42, A-46, A-47, A-49, A-50, A-52 | the `tests/` of `fx-assess`, `fx-x509`, `fx-deps`, `fx-config` | Each survivor listed with why it is equivalent | done #80 |
| A-60 | Prefilter: acronym and digit boundaries and the missing terms, before A-25 wires it (GA-34) | — | `crates/fx-vocab` | A probe per term | done #73 |
| A-61 | TLS 1.3 integrity-only suites (`TLS_SHA256_SHA256`, `TLS_SHA384_SHA384`, RFC 9150; in OpenSSL's suite table at `fc9cc24`) as facts: a hash and no encryption. Listed `unsupported-syntax` today; found during A-45 | — | `crates/fx-config`, `crates/fx-core/src/algo.rs` | A probe per suite; the assessment sees no encryption | ready |
| A-62 | Windows scan speed after A-57: the per-file open that reads a file index on the serial walk doubled a warm Node.js scan (2.6 to 2.7 s before #75, 5.1 to 5.8 s after, same session). Take the file identities off the serial walk without weakening the A-57 checks; found by A-58 | A-57 | `crates/fx-intake` | Same-session A/B on Node.js back near the pre-#75 time; every A-57 test and mutant still caught | ready |

## 4. Track B: extractors, corpus, evidence

| Id | Item | Needs | Paths | Done when | Status |
|---|---|---|---|---|---|
| B-01 | `fx-x509`: PEM and DER certificates, keys, CSRs; ML-DSA key encodings; MTC recognition (X21) | W0-1; B-01a, B-01b, B-01c; Q-E8 (decided: `certificate` plus one `crypto-use` per algorithm, ADR-0007 §7) | `crates/fx-x509`, `probes/x509/` | Probe pairs per rule | blocked: B-01b, B-01c |
| B-01a | `fx-x509` crate; X.509 certificates in PEM and DER: one `certificate` fact each (fingerprint, format, validity, basic constraints, self-issued, MTC flags) and one `crypto-use` per algorithm (subject key with `key-bits` or curve, signature and its hash), joined on `cert-sha256` (ADR-0009 §3) | W0-1; Q-E8 | `crates/fx-x509`, `probes/x509/`, `Cargo.toml`, `Cargo.lock` | Probe pairs per rule; agrees with `openssl x509` on the corpus certificates; every PEM certificate block in the corpus is a fact or listed | done #50 |
| B-01b | `fx-x509`: public and private keys (PKCS#8, SPKI, PKCS#1, SEC1, OpenSSH), CSRs, and ML-DSA key encodings (seed-only, expanded) | B-01a | `crates/fx-x509`, `probes/x509/` | Probe pairs per rule | ready |
| B-01c | `fx-x509`: certificates inside PKCS#7 / CMS `SignedData` bundles (`.p7b`, `.p7c`, DER or PEM), one `certificate` fact each, as B-01a; the census of 2026-12-11 found them in `amazon-roots.der` and `authenticode.der` | B-01a | `crates/fx-x509`, `probes/x509/` | Probe pairs per bundle form; the census counts bundle certificates; mutants caught | ready |
| B-02 | `fx-config`: nginx, Apache, HAProxy, `openssl.cnf`, `sshd_config`, strongSwan; PQ group order (X20) | W0-1; B-02a, B-02b, B-02c, B-02d | `crates/fx-config`, `probes/config/` | Unknown directives listed, not ignored | blocked: B-02b, B-02c, B-02d |
| B-02a | `fx-config` crate; nginx (`ssl_*`), Apache httpd (`mod_ssl`) and HAProxy (`ssl-*`, `bind`/`server` options) TLS settings: groups and curves in order (X20), TLS 1.3 suites, protocol versions, cipher strings. A TLS directive it does not interpret is listed, never ignored | W0-1 | `crates/fx-config`, `probes/config/`, `Cargo.toml`, `Cargo.lock` | Probe pairs per directive; on `server-configs-nginx` and HAProxy's own examples every TLS directive is either a fact or listed | done #30 |
| B-02b | `openssl.cnf`: `Groups`, `Curves`, `CipherString`, `Ciphersuites`, `MinProtocol`, `MaxProtocol`, `SignatureAlgorithms`, providers (OpenSSL `config(5)`, `SSL_CONF_cmd(3)`) | B-02a | `crates/fx-config`, `probes/config/` | Probe pairs per directive; the `.cnf` files of `openssl`, `oqs-provider` and `node` read with no directive unlisted | ready |
| B-02c | `sshd_config` and `ssh_config`: `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, with the `+`, `-` and `^` list edits (`sshd_config(5)`, `ssh_config(5)`) | B-02a | `crates/fx-config`, `probes/config/` | Probe pairs per keyword; `openssh-portable`'s own configs read; an oracle where `sshd -T` is installed | ready |
| B-02d | strongSwan `swanctl.conf` and `ipsec.conf` proposals (`ike`, `esp`), including the ML-KEM keywords | B-02a | `crates/fx-config`, `probes/config/` | Probe pairs per keyword; `strongswan`'s own examples read with no proposal unlisted | ready |
| B-02e | `fx-config`: HAProxy `tune.ssl.default-dh-param <bits>`, the largest DHE modulus HAProxy generates when a `bind` has no DH parameters of its own. A-32 found it as an unresolved use (`unsupported-syntax`) in 3 corpus files | B-02a, Q-E34 | `crates/fx-config`, `probes/config/` | A probe pair; the 3 corpus files give the use Q-E34 decides, never `unsupported-syntax` | blocked: Q-E34 |
| B-03 | `fx-config`: Kubernetes ingress, `java.security`, Spring TLS | B-02a | `crates/fx-config`, `probes/config/` | Probes pass | ready |
| B-04 | `fx-deps`: npm (`package-lock.json` v1-v3, `npm-shrinkwrap.json`) and `Cargo.lock` | W0-1 | `crates/fx-deps`, `probes/deps/` | Exact versions, no network; probe pairs per rule; agrees with an independent reader on real lockfiles | done #16 |
| B-04b | `fx-deps`: pnpm (`pnpm-lock.yaml`) and yarn (`yarn.lock` v1 and Berry). YAML through `saphyr-parser` under a map-only reader (Q-E10). The two-crate download (about 99 KB, listed in Q-E10) is approved | B-04; Q-E10 | `crates/fx-deps`, `probes/deps/` | Same bar as B-04, plus hostile YAML: anchors, aliases, tags, a second document and deep nesting are each `malformed` or `limit-exceeded`, never followed | ready |
| B-04c | `fx-deps`: Go (`go.mod` requirements and replacements; `go.sum` is checksums, not a lock) and Python (`poetry.lock`, `uv.lock`, `Pipfile.lock`, `pylock.toml` (PEP 751), requirements pins with `==`). Stacked on B-04 (#16) | B-04 | `crates/fx-deps`, `probes/deps/` | Same bar as B-04 | done #17 |
| B-04d | `fx-deps`: Gradle (`gradle.lockfile`) and Maven (`pom.xml` needs an XML reader: a question first) | B-04 | `crates/fx-deps`, `probes/deps/` | Same bar as B-04 | ready |
| B-05 | Readiness DB v0: 30 libraries, each claim with a source URL and a checked date | — | `data/readiness/` | Schema-checked | ready |
| B-06 | Corpus run; every finding triaged by hand | W0-5, A-06, A-32, B-01, B-02, B-04 | `corpus/` | Triage log committed | blocked: B-01, B-02 |
| B-07 | `fx-lang-js` on `oxc` (beta) | W0-1; Q-E1, Q-T5 | `crates/fx-lang-js`, `probes/js/` | Probe pairs per API | blocked: Q-E1 |
| B-08 | Held-out run for Track A's code | W0-6, A-11 | `ferrolith-heldout` | Results recorded separately | ready |
| B-09 | JS/TS precision on the triaged corpus, with denominators | B-06, B-07 | `docs/numbers.json` via CI | In the scorecard | blocked: B-06, B-07 |

### Track B: findings of the 2026-12-04 audit

From [audits/2026-12-04-account-b.md](audits/2026-12-04-account-b.md). AB-01 to AB-03 are in Track A's crates; Track A had no claim or open PR on them, so Track B fixes them and each PR says so.

| Id | Item | Needs | Paths | Done when | Status |
|---|---|---|---|---|---|
| AB-R | The audit report; Track B's stale rows (AB-05) | — | `docs/audits/2026-12-04-account-b.md`, `docs/QUEUE.md` (Track B rows) | Merged | done #23 |
| AB-01 | A panicking extractor ends the scan: contain it to its file, as a `contract-violation` record | — | `crates/fx-pipeline` | One panicking file among many gives the facts of the rest, the same for 1 and N threads, and one ledger record | done #24 |
| AB-02 | Ledger paths over 4,096 characters on disk: fail the run (pipeline) or are cut without a mark (intake). One constructor that never fails | — | `crates/fx-intake`, `crates/fx-pipeline` | A tree with a long NFD path runs to the end; two long names that differ late give two records told apart | done #25 |
| AB-03 | Prefilter recall: Solidity, PHP, Python `secrets`, Rust `rand` and Swift `SecKey` crypto passes nothing | — | `crates/fx-vocab` | A realistic file per language passes; each new term has a near-miss probe | done #26 |
| AB-04 | TOML depth by dotted keys and headers is not counted (budget bypassed; deep files `malformed`) | — | `crates/fx-deps` | Dotted depth at the budget passes, one more is `limit-exceeded: depth`, for every TOML extractor | done #27 |

## Corpus candidates for W0-5

A proposal from Track A, so W0-5 starts from a list. Track B checks each licence and repository, pins a commit, and records why each one is included. Small means about 8 repositories gating every PR; full means 15, run nightly; scale is the speed gate.

| Tier | Repository | Why |
|---|---|---|
| small | `panva/jose` | JS/TS JOSE: RSA, ECDSA, EdDSA, key wrapping |
| small | `auth0/node-jsonwebtoken` | JWT signing with algorithm choices |
| small | `digitalbazaar/forge` | Pure-JS RSA, X.509, PKCS#12 |
| small | `h5bp/server-configs-nginx` | nginx TLS configuration |
| small | `mozilla/ssl-config-generator` | TLS configs for many servers |
| small | `C2SP/x509-limbo` | Hostile and edge-case X.509 |
| small | `rustls/rustls` | Hybrid ML-KEM TLS, `Cargo.lock`, test certificates |
| small | `open-quantum-safe/oqs-provider` | ML-KEM and ML-DSA in OpenSSL 3 configs and certificates |
| full | `pyca/cryptography` | Python API, and many certificates and keys in its vectors |
| full | `cloudflare/cfssl` | Go PKI toolkit: certificates and configs |
| full | `cloudflare/circl` | Go post-quantum and classical primitives |
| full | `kubernetes/ingress-nginx` | Kubernetes ingress TLS |
| full | `strongswan/strongswan` | IKEv2 configs, including ML-KEM (GPL: read in CI, never copied) |
| full | `nextauthjs/next-auth` | An application's JWT and JWE use, with a pnpm lockfile |
| full | `bcgit/bc-java` | Java provider, for when Java lands |
| scale | `TryGhost/Ghost` plus the synthetic 50k generator | Speed and memory gate (HARNESS L7) |

**Cut order if behind** (never cut gates): A-14 → JS/TS (PLAN §4).
