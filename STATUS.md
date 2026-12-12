# Status

The hand-off between people, machines and Claude accounts (R23). Each track edits only its own section. Keep it short: facts with links, not narrative. Replace, do not append; git keeps the history.

**Milestone:** Week 0 (started 2026-12-03) · **Plan:** [docs/PLAN.md](docs/PLAN.md)

## Track A: engine, packs, outputs, CI

- **Last updated:** 2026-12-11
- **Blind audit, 2026-12-11** ([verdicts](docs/audits/2026-12-11-gemini-blind.md)): Gemini, blind, on `443a6f4`, scored 5/10 with 35 findings. Each was rerun and read against the code: 22 confirmed, 12 partly, 1 to measure. 8 are blockers: false `compliant (proven)` for a classical block beside a post-quantum one, `verify` following links, a duplicate-key bypass of `--expect`, CSV formula injection, a quadratic group list, a proven SHA-1 from malformed PSS parameters, a stray PEM marker hiding certificates, UTF-16 files unread. Fixes are A-42 to A-60, blockers first; Q-E37 asks about SHA-256 under `nss`.
- **On real repositories: the second corpus run (A-38, 2026-12-11).** 26 repositories, 252,358 files, 2,416 certificates, 4,264 findings. An independent OpenSSL check agrees with all 3,178 certificate verdicts it can judge; it found the self-signed and OID gaps that A-37 fixed. 16 and 5 threads give the same bytes. Not yet shown: recall outside certificates (B-06, B-08), and a true production count, since 1,011 of the 1,149 production findings sit in test-fixture folders intake does not know (Q-E36, A-39). Numbers: [fx-report README](crates/fx-report/README.md).
- **On `main`** (merging is the owner's, R22): W0-1 to W0-4, W0-7 (IR 8547 and RFC 10024 notes), W0-10 to W0-13, A-01 `fx-intake`, A-02 `fx-vocab`, A-03 `fx-packs` and the NSA pack, A-06 `fx-pipeline`, A-22 ([#1](https://github.com/LegacyExodus/ferrolith/pull/1)-[#7](https://github.com/LegacyExodus/ferrolith/pull/7), [#10](https://github.com/LegacyExodus/ferrolith/pull/10)-[#14](https://github.com/LegacyExodus/ferrolith/pull/14), [#18](https://github.com/LegacyExodus/ferrolith/pull/18), [#20](https://github.com/LegacyExodus/ferrolith/pull/20), [#21](https://github.com/LegacyExodus/ferrolith/pull/21)); W0-5 ([#22](https://github.com/LegacyExodus/ferrolith/pull/22)); schema 1.1, the `certificate` and `protocol-setting` kinds ([#28](https://github.com/LegacyExodus/ferrolith/pull/28)); AB-05 the queue check ([#29](https://github.com/LegacyExodus/ferrolith/pull/29)); A-05 `fx-assess` ([#31](https://github.com/LegacyExodus/ferrolith/pull/31), [ADR-0009](docs/adr/0009-assessment.md)): eight of the NSA pack's ten rule ids, judged over facts with dated compliance and integer scores (the other two wait on B-05, A-05b); the owner decisions below, and the queue check now refuses rows whose cell count differs from their table's ([#32](https://github.com/LegacyExodus/ferrolith/pull/32); `queue` is a required check since then); open group lists ([#33](https://github.com/LegacyExodus/ferrolith/pull/33), found reviewing B-02a: `X25519:DEFAULT` is never a proven "PQ off", since the build's default may add ML-KEM). `fx-assess`: 30 probe tests over hand-made facts, 62 of 62 mutants killed. A-31, readers accept every earlier minor of their major ([#34](https://github.com/LegacyExodus/ferrolith/pull/34), Q-E13; 12 of 12 mutants killed; Track B reviewed), and its ADR-0007 note ([#35](https://github.com/LegacyExodus/ferrolith/pull/35)); A-33, README's "What works today" and the `queue` job's check that it names every crate ([#37](https://github.com/LegacyExodus/ferrolith/pull/37)); A-08 `fx-report` ([#39](https://github.com/LegacyExodus/ferrolith/pull/39)): `findings.ndjson` and the Action 1 `inventory.csv`, 25 tests over hand-made facts, 59 of 59 mutants killed, the CSV checked by Python's `csv` module; Q-E33 in ADR-0009 §3 ([#40](https://github.com/LegacyExodus/ferrolith/pull/40)).
- **Merged 2026-12-11:** A-11, the `fx` command ([#49](https://github.com/LegacyExodus/ferrolith/pull/49)): `scan` with every extractor including certificates, a manifest, report and inputs digests and a policy exit code; `verify`, `rules`, `explain`, `packs`, `schema`; `--format json`. On Node.js it reads 57,254 files in about 2.5 s warm and finds Node's RSA root store; the same report digest on six runs ([fx-cli README](crates/fx-cli/README.md)).
- **Merged 2026-12-11:** Q-E35, decided by the owner: a `deps/` directory directly under the scanned root is vendored code, so its findings no longer gate as production ([#51](https://github.com/LegacyExodus/ferrolith/pull/51)).
- **Merged 2026-12-11:** A-37 ([#55](https://github.com/LegacyExodus/ferrolith/pull/55)), found by the corpus rerun's independent OpenSSL check: a likely self-signed certificate's ECDSA signature takes its own key's curve (OpenSSL's `EXFLAG_SS` test; confidence `inferred`, since signatures are not verified), and `fx-x509` knows every signature OID that OpenSSL pairs with an RSA, DSA or ECDSA key. On the 26 corpus repositories the check now agrees with all 3,178 certificate verdicts it can judge; before, 77 self-signed P-384 and P-521 roots were flagged on their own signature and 8 signatures were unknown.
- **Verified (A-06):** the same `facts.ndjson` and `skipped.ndjson` bytes for 1 to 16 threads and any batch, run and fan-in size, equal to a plain sequential reference: in tests (green on Linux, macOS and Windows in CI), in 24 random option sets, and on all 26 public corpus repositories, 252,359 files, peak 104 MiB ([fx-pipeline README](crates/fx-pipeline/README.md#measurements-2026-12-04)). 22 of 22 mutants fail the suite, one per rule, including a ledger path in NFC.
- **Not verified:**
  - an independent JSON Schema validator;
  - the OneDrive and deduplicated-file read path on Windows (fx-intake README);
  - advisories locally (offline);
  - the pipeline on real trees on Linux and macOS (only its tests run there).
- **Decided on 2026-12-04** (the owner delegated them; the evidence is in each row of [QUESTIONS.md](docs/QUESTIONS.md)):
  - Q-E5: SHA-256 for whole-file and report digests;
  - Q-E6: names that are not UTF-8 are skipped and listed;
  - Q-E12: UTF-16 with a byte order mark that also decodes strictly is decoded; anything else stays binary and is listed (A-26);
  - Q-E8: a `certificate` fact plus one `crypto-use` per algorithm, joined on `cert-sha256` (schema 1.1; unblocks B-01);
  - Q-E30: a `protocol-setting` kind for TLS and IPsec versions and cipher selectors (schema 1.1; for B-02a);
  - Q-E31: a recognized directive that cannot be resolved is an unresolved `crypto-use` (no contract change);
  - Q-E9 (evening): lockfiles get their own 32 MiB cap and never the 1 MiB config cap, which would drop three corpus pnpm lockfiles (A-30);
  - Q-E10 (evening): the `saphyr-parser` and `arraydeque` download is approved, re-checked on crates.io (B-04b);
  - Q-E11 (evening): packages without a version stay skipped in v0.1, since the corpus has no third-party one; reopened if one appears;
  - Q-E13 (evening): readers accept earlier minors of their major (A-31);
  - Q-E14 (evening): the severity and score table as proposed, re-weighed after the first corpus assessment.
- **Next, in order:**
  1. The A-32 rerun with certificates; A-35 `tls-pq-off` follows Q-E32's answer (#38);
  2. A-09 CBOM and SARIF from `fx scan`; A-08b `findings.json` (a shared contract: an ADR and Track B's review); A-12 finding diffs; A-30 lockfile caps before B-04b lands;
  3. A-16 `fx-vocab` spelling map (ready);
  4. A-27 the `docs-numbers` CI job (ready): measured numbers in READMEs are still typed from local runs (R6); then A-29, the corpus in CI;
  5. A-24 lazy views and A-26 decoded views, both shared-contract changes to `FileInput`, one after the other (ready); then A-23 zstd (ready);
  6. A-04 IR 8547 records, from the W0-7 notes ([docs/standards](docs/standards/README.md)); A-28 the registry gaps those notes found (a shared-contract PR);
  7. A-04b CNSA 2.0 and 1.0 records, after W0-7b.
- **Waiting on the owner's hands:** save CNSS Policy 15 and NSA's CNSA 2.0 FAQ v2.2 into `C:\Projects\ferrolith-workbench\sources\` (W0-7b). Neither can be fetched on this PC: cnss.gov's certificate chain is not trusted here, and the FAQ is download-only.
- **Working rules:** [AGENT-LOOP.md](docs/AGENT-LOOP.md); claim from [QUEUE.md](docs/QUEUE.md) (R27).
- **Tools on the owner's PC** (checked 2026-12-04; check before installing anything):
  - **Installed:** rustc/cargo 1.100.0 with clippy and rustfmt, cargo-deny, cargo-audit, cargo-nextest, Node 24, Bun, gh, git; Python 3.13 with pip (per-user) and Go 1.27.4 (`C:\Tools\go1.27.4`), installed 2026-12-04 as the B-04c oracles.
  - **Not installed:** Docker, osv-scanner, Java.
- **Machine note:** WinLibs gcc sits under a path with a space in it, which breaks Rust linking. For the session, set `GCC_EXEC_PREFIX` to the 8.3 short form (no spaces) of WinLibs' `mingw64/lib/gcc/` folder under the WinGet packages folder, and `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER` to the `x86_64-w64-mingw32-gcc.exe` beside it.

## Track B: extractors, corpus, evidence

- **Last updated:** 2026-12-11. Account B is unavailable; account A finished B-01a, and Track B continues with the owner's second agent (Antigravity) from B-05.
- **On `main`:** B-04 and B-04c, the lockfiles ([#16](https://github.com/LegacyExodus/ferrolith/pull/16), [#17](https://github.com/LegacyExodus/ferrolith/pull/17)); the audit of 2026-12-04 and its fixes AB-01 to AB-04 ([#23](https://github.com/LegacyExodus/ferrolith/pull/23) to [#27](https://github.com/LegacyExodus/ferrolith/pull/27)); B-02a, TLS settings of nginx, Apache httpd and HAProxy ([#30](https://github.com/LegacyExodus/ferrolith/pull/30)); W0-6, the first 10 held-out cases ([#36](https://github.com/LegacyExodus/ferrolith/pull/36)); Q-E32, OpenSSL group tuples, answered from OpenSSL's source ([#38](https://github.com/LegacyExodus/ferrolith/pull/38)).
- **Merged:** B-01a, `fx-x509` ([#50](https://github.com/LegacyExodus/ferrolith/pull/50)): certificates in PEM and DER, including PEM inside source strings.
- **Verified (B-01a):**
  - probes, hostile inputs and unit tests pass; 50 of 52 mutants are caught, and the other 2 are equivalent, each with its reason;
  - recall census against Node, with OpenSSL 3.5.9 deciding disagreements, on 19 repositories: 1,599 of the 1,602 certificates Node reads agree with a fact, 0 disagree, and 3 sit in files listed `malformed` ([fx-x509 README](crates/fx-x509/README.md#measurements));
  - fixed from the census of 2026-12-05: explicit EC parameters now name their curve when they equal a registry curve, unknown curve OIDs stay unresolved, and `id-ea-rsa` (2.5.8.1.1) is RSA;
  - through the pipeline on the 26-repository corpus: 2,416 certificates and 7,113 `crypto-use` facts added, no earlier fact lost, the same bytes at 16 and 5 threads.
- **Not verified:** the items in the crate README's "Not verified" (CI ran the tests on Linux, macOS and Windows).
- **Next:**
  1. B-05, the readiness database (30 approved fetches);
  2. B-02b to B-02d;
  3. B-01b, keys and CSRs; then B-01c (proposed), the certificates inside PKCS#7 bundles, which the census found in `amazon-roots.der` and `authenticode.der`.

## Blocked

| Item | Waiting on | Question id |
|---|---|---|
| Website build | Owner decisions D-5 to D-8. The owner's 3 Dec brief is in the planning repo, `website/WEBSITE-PLAN.md`, "Owner brief" section | [QUESTIONS.md](docs/QUESTIONS.md) |

## Latest measured numbers

From `docs/numbers.json` (generated by CI). None yet.
