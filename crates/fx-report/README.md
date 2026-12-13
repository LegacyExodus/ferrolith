# fx-report

Pipeline stage 7 (ARCHITECTURE §2): the reports. Track A.

```rust
let a = fx_assess::assess(|| read_facts(), &packs, &as_of)?;
let n = fx_report::write_findings_ndjson(findings_file, &a.findings)?;
fx_report::write_findings_json(document_file, &a.document_head(&packs, &as_of)?, &a.findings)?;
let counts = fx_report::write_inventory_csv(inventory_file, read_facts(), &a.findings)?;
```

| Report | What it holds |
|---|---|
| `findings.ndjson` | One `Finding` per line, in id order, as `fx-assess` gives them. Each line validates against the schema bundle and reads back equal |
| `findings.json` | The same findings in one document ([ADR-0010](../../docs/adr/0010-findings-document.md)), with `as_of`, the packs, and the counts that give them their denominators: per rule, the facts it judged and its findings by compliance and path class; what made findings unsure; what no rule judged; the rules waiting on B-05. Validates against the bundle's `FindingsDocument` and reads back equal |
| `inventory.csv` | The NSA PP-26-4956 Action 1 inventory: one row per `crypto-use`, `certificate` and `protocol-setting` fact, with where, algorithm, role, key size, Shor exposure, confidence and the findings that cite it. Dependencies are counted, not listed. 17 columns (`INVENTORY_COLUMNS`) |

- **`findings.json` is checked before its first byte:** the packs sorted by unique id, the findings in strict id order, every finding's rule counted, and each count cell equal to the findings (ADR-0010 §3). A head that does not match is `ReportError::Contract`, and nothing is written. Its bytes equal serializing the whole `FindingsDocument`, but the findings are streamed, never copied.
- **All three writers stream** and check that ids arrive in strict order, facts and findings alike: an unsorted input is `ReportError::Unsorted`, and a finding that cites a fact absent from the input is `ReportError::MissingFact`, never a dangling row.
- **The CSV** follows RFC 4180: CRLF, quoting only where needed, UTF-8 without a BOM.
- **No cell runs as a formula** (OWASP ASVS 5.0 V1.2.10). A cell starting `=`, `+`, `-`, `@`, `|`, a tab, CR, LF, NUL or their full-width forms, at once or after blanks, gets a leading `'`. So does the text after a `;`: where `;` is the list separator, a spreadsheet splits there, quotes or not.
- **`findings` cell:** `rule=compliance` for each finding that cites the fact. `InventoryCounts.flagged` counts rows with a non-compliant or interim finding.

## Tests

27 tests over hand-made facts ([#39](https://github.com/LegacyExodus/ferrolith/pull/39), A-44): 23 probes, 3 unit tests and a property test. The CSV is read back by a strict RFC 4180 parser written from the RFC's grammar (`tests/support/rfc4180.rs`), and by Python's `csv` module with `,` and with `;` as the separator. 66 of 66 hand mutants fail the suite.

## First run on real repositories (2026-12-05, local; moves to `docs/numbers.json` with QUEUE A-27, R6)

QUEUE A-32: intake, the pipeline with every merged extractor (8 lockfile readers and the nginx, Apache and HAProxy TLS readers), `fx-assess` with the NSA pack 0.1.0 at `as_of = 2026-12-05`, and both reports, over each of the 26 corpus repositories. `tests/corpus.rs`, an ignored test, writes each repository's reports and a `summary.md`.

```bash
FX_CORPUS_ROOT=<corpus> FX_CORPUS_OUT=<empty folder> FX_AS_OF=2026-12-05 \
  cargo test -p fx-report --release --test corpus -- --ignored --nocapture
```

**What it read:** 252,358 files; 17,030 facts: 17,008 dependencies, 14 `crypto-use` and 8 `protocol-setting` facts, from 6 TLS configuration files in 2 repositories; no certificates, since no certificate reader has merged (B-01a). 58 ledger records. The same corpus and counts as A-06, which read it as one tree and so also read its `MANIFEST.tsv` (252,359 files).

| Rule | In scope (ADR-0009 §3) | Non-compliant | Interim | Compliant |
|---|---|---|---|---|
| `cnsa-alg-not-approved` | 14 `crypto-use` | 3 | 0 | 0 |
| `weak-groups-offered` | 5 TLS key-establishment uses | 3 | 0 | 0 |
| `cert-alg-not-approved` | 0: no certificate facts | 0 | 0 | 0 |
| `root-base-below-3k-p384` | 0: no certificate facts | 0 | 0 | 0 |
| `trust-anchor-stale` | 0: no certificate facts | 0 | 0 | 0 |
| `tls-version-below-1.3` | 2 TLS `versions` settings | 2 | 0 | 0 |
| `tls-pq-off` | 2 files with TLS groups | 2 | 0 | 0 |
| `hybrid-not-rfc10024` | 0: no hybrid group in the corpus | 0 | 0 | 0 |
| `pq-capable-but-classic-default`, `sup-pqc-unknown` | waiting on B-05; listed, never skipped silently | | | |

**All 10 findings are correct**, checked by hand against the source lines (all in `server-configs-nginx`):

| File and line | The line | Findings |
|---|---|---|
| `h5bp/tls/policy_balanced.conf:16` | `ssl_protocols TLSv1.2;` | TLS below 1.3 |
| `h5bp/tls/policy_strict.conf:43` | `ssl_protocols TLSv1.2 TLSv1.3;` | TLS below 1.3 |
| `h5bp/tls/policy_balanced.conf:20` | `ssl_ecdh_curve X25519:prime256v1:secp521r1:secp384r1;` | CNSA and weak group, for X25519 and for P-256; PQ off. P-384 and P-521 pass |
| `h5bp/tls/policy_strict.conf:47` | `ssl_ecdh_curve X25519;` | CNSA, weak group, PQ off |

**What no rule judged, and why** (every item is in `inventory.csv`; the summary lists the first kind):
- **3 uses with an unresolved algorithm:** HAProxy's `tune.ssl.default-dh-param` in three test configurations. It sets the largest DHE modulus HAProxy generates when a `bind` has no DH parameters of its own (2048 in two files, 1024 in one; every size up to either is below Action 1's 3072), but the reader records it as unsupported syntax. A reader miss for Track B (B-02e, with Q-E34 on how to write a maximum, #43); until it is fixed, those groups go unflagged. `fx-assess` gives no verdict to an unresolved algorithm (ADR-0009 §2); it counts them (`unresolved_algorithms`, QUEUE A-34), and `summary.md` and `fx scan` show the count.
- **6 symmetric and hash uses** (HAProxy's TLS 1.3 suites: AES-128, AES-256, ChaCha20-Poly1305, SHA-256, SHA-384): the pack's Action 1 records name only DSA, ECDH and ECDSA off P-384 and P-521, EdDSA, DH below 3072 bits and pairing curves.
- **3 `disabled-versions` settings** (`no-sslv3`, `no-tlsv10`, `no-tlsv11`): they turn versions off from a default the file does not state; counted by `fx-assess`.
- **3 cipher selectors:** only an OpenSSL build resolves them (Q-E30).

**`tls-pq-off`:** both findings are non-compliant because neither list holds a quantum-safe group, a verdict that holds whatever order the server applies. The compliant-or-interim boundary still reads the first group's position; Q-E32 (Track B's answer, #38) shows that OpenSSL 3.5+ servers follow the client's order inside a tuple by default, so that boundary changes before any compliant verdict is trusted.

**Same bytes on a second run:** a second 16-thread run gave the same `findings.ndjson`, `inventory.csv`, `facts.ndjson` and `skipped.ndjson` for all 26 repositories (104 files compared by SHA-256). Thread-count independence was already shown by A-06 for the pipeline; assessment and reports are sequential.

**Not measured:** recall (B-06 triage, the held-out cases); precision beyond these 10 findings, all in one repository; speed, since another heavy job ran on the same machine (wall time 598 s and 613 s).

## Second run, with certificates (2026-12-11, local)

QUEUE A-38: the same harness and corpus at `as_of = 2026-12-11`, now with the certificate reader (`fx-x509`, [#50](https://github.com/LegacyExodus/ferrolith/pull/50)), Q-E35's vendor rule ([#51](https://github.com/LegacyExodus/ferrolith/pull/51)) and A-37's fixes ([#55](https://github.com/LegacyExodus/ferrolith/pull/55)). The summary now also counts findings by path class.

**Read:** 252,358 files; 26,569 facts: 17,008 dependencies, 7,137 `crypto-use`, 2,416 `certificate`, 8 `protocol-setting`.

| Rule | In scope | Non-compliant | Of which proven |
|---|---|---|---|
| `cert-alg-not-approved` | 7,123 certificate uses | 2,468 | 2,060 |
| `cnsa-alg-not-approved` | 7,137 uses | 1,067 | 661 |
| `root-base-below-3k-p384` | 823 CA subject keys | 511 | 511 |
| `trust-anchor-stale` | 1,302 CA certificates | 211 | 211 |
| `weak-groups-offered`, `tls-version-below-1.3`, `tls-pq-off` | as in the first run | 3, 2, 2 | all |

4,264 findings: 1,149 in production paths, 259 vendored, 2,821 test, 15 example, 20 docs. No verdict is interim or compliant.

**Production is overstated.** 1,011 of the 1,149 are fixtures in folders intake does not yet class as tests: pyca's `vectors/` (635), rustls's `test-ca/`, `rustls-test/` and `bogo/` (285), HAProxy's `reg-tests/` (55), OpenSSL's `fuzz/` (11), jose's `tap/` (9), Keycloak's `testsuite/` (7), Spring Boot's `smoke-test/` and `integration-test/` (9). Q-E36 asks how intake should know them (QUEUE A-39). The other 138 include Node's root store `src/node_root_certs.h` (55), OpenSSL's `apps/` demo certificates (16) and test modules inside source files (pyca's `src/rust`, 16), which a path cannot class.

**Checked against OpenSSL:** an independent script (workbench `tools/a32-cert-oracle.mjs`) reads each certificate's bytes at the finding's span, checks their SHA-256 against the fact, and takes the truth from OpenSSL through Node. It agrees with all 3,178 certificate verdicts it can judge. Before A-37 it found 77 false positives (self-signed P-384 and P-521 roots flagged on their own signature) and 8 misses (unknown signature OIDs). Node refuses 4 certificates; those are not judged.

**Same bytes at 16 and 5 threads:** findings, facts, skipped and inventory for all 26 repositories (104 files).

**Not measured:** recall outside certificates (B-06 triage, held-out cases); precision of the non-certificate findings beyond the first run's 10; speed (231 s and 37 s; the first run built and warmed the file cache).
