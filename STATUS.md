# Status

The hand-off between people, machines and Claude accounts (R23). Each track edits only its own section. Keep it short: facts with links, not narrative. Replace, do not append; git keeps the history.

**Milestone:** Week 0 (started 2026-12-03) · **Plan:** [docs/PLAN.md](docs/PLAN.md)

## Track A: engine, packs, outputs, CI

- **Last updated:** 2026-12-11
- **On real repositories: a first, thin run (A-32, 2026-12-05).** All eight NSA rules ran over the 26-repository corpus, through intake, the pipeline with every merged extractor and both reports. The corpus gives them little: 14 `crypto-use` and 8 `protocol-setting` facts from 6 TLS files, and no certificates until B-01a. The result is 10 findings, all correct on a hand check, all in `server-configs-nginx`. Recall is not measured. Found on the way: three HAProxy `tune.ssl.default-dh-param` uses are unresolved, so they get no verdict and no `fx-assess` count (A-34; the reader miss is Track B's). Numbers: [fx-report README](crates/fx-report/README.md). README's [What works today](README.md#what-works-today) holds the per-part state; the `queue` job checks it names every crate.
- **On `main`** (merging is the owner's, R22): W0-1 to W0-4, W0-7 (IR 8547 and RFC 10024 notes), W0-10 to W0-13, A-01 `fx-intake`, A-02 `fx-vocab`, A-03 `fx-packs` and the NSA pack, A-06 `fx-pipeline`, A-22 ([#1](https://github.com/raitaskeen/ferrolith/pull/1)-[#7](https://github.com/raitaskeen/ferrolith/pull/7), [#10](https://github.com/raitaskeen/ferrolith/pull/10)-[#14](https://github.com/raitaskeen/ferrolith/pull/14), [#18](https://github.com/raitaskeen/ferrolith/pull/18), [#20](https://github.com/raitaskeen/ferrolith/pull/20), [#21](https://github.com/raitaskeen/ferrolith/pull/21)); W0-5 ([#22](https://github.com/raitaskeen/ferrolith/pull/22)); schema 1.1, the `certificate` and `protocol-setting` kinds ([#28](https://github.com/raitaskeen/ferrolith/pull/28)); AB-05 the queue check ([#29](https://github.com/raitaskeen/ferrolith/pull/29)); A-05 `fx-assess` ([#31](https://github.com/raitaskeen/ferrolith/pull/31), [ADR-0009](docs/adr/0009-assessment.md)): eight of the NSA pack's ten rule ids, judged over facts with dated compliance and integer scores (the other two wait on B-05, A-05b); the owner decisions below, and the queue check now refuses rows whose cell count differs from their table's ([#32](https://github.com/raitaskeen/ferrolith/pull/32); `queue` is a required check since then); open group lists ([#33](https://github.com/raitaskeen/ferrolith/pull/33), found reviewing B-02a: `X25519:DEFAULT` is never a proven "PQ off", since the build's default may add ML-KEM). `fx-assess`: 30 probe tests over hand-made facts, 62 of 62 mutants killed. A-31, readers accept every earlier minor of their major ([#34](https://github.com/raitaskeen/ferrolith/pull/34), Q-E13; 12 of 12 mutants killed; Track B reviewed), and its ADR-0007 note ([#35](https://github.com/raitaskeen/ferrolith/pull/35)); A-33, README's "What works today" and the `queue` job's check that it names every crate ([#37](https://github.com/raitaskeen/ferrolith/pull/37)); A-08 `fx-report` ([#39](https://github.com/raitaskeen/ferrolith/pull/39)): `findings.ndjson` and the Action 1 `inventory.csv`, 25 tests over hand-made facts, 59 of 59 mutants killed, the CSV checked by Python's `csv` module; Q-E33 in ADR-0009 §3 ([#40](https://github.com/raitaskeen/ferrolith/pull/40)).
- **Open PRs:** A-34, unresolved uses counted ([#48](https://github.com/LegacyExodus/ferrolith/pull/48)); A-11, the `fx` command (this PR): `scan` with a manifest, report and inputs digests and a policy exit code; `explain`, `packs`, `schema`.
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
  1. A-35 `tls-pq-off` after Q-E32, once #38 merges; A-34 the unresolved-use count; the A-32 rerun when B-01a merges;
  2. A-08b `findings.json` (a shared contract: an ADR and Track B's review); A-09 CBOM and SARIF and A-11 the CLI, so a scan ends in a report; A-30 lockfile caps before B-04b lands;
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

- **Last updated:** 2026-12-04, night (account B, in the CLI).
- **On `main`:**
  - B-04 ([#16](https://github.com/raitaskeen/ferrolith/pull/16)) and B-04c ([#19](https://github.com/raitaskeen/ferrolith/pull/19));
  - the audit of 2026-12-04 and its fixes: [#23](https://github.com/raitaskeen/ferrolith/pull/23) (report), [#24](https://github.com/raitaskeen/ferrolith/pull/24) (AB-01), [#25](https://github.com/raitaskeen/ferrolith/pull/25) (AB-02), [#26](https://github.com/raitaskeen/ferrolith/pull/26) (AB-03), [#27](https://github.com/raitaskeen/ferrolith/pull/27) (AB-04).
- **Open PR:** [#30](https://github.com/raitaskeen/ferrolith/pull/30) B-02a `fx-config` for nginx, Apache httpd and HAProxy, with the two fixes from account A's review:
  - ffdhe groups carry `key-bits`;
  - `DEFAULT`, `auto`, variables and unknown group names are key-establishment members with their place (ADR-0009 §3).
- **Verified (#30):**
  - 20 probes (16 positive, 4 negative), their CRLF copies and the hostile suite pass;
  - 47 of 47 mutants are caught;
  - recall census against an independent Node reader: 0 TLS directives unaccounted for, on the probes (82) and on the 26-repository corpus (24);
  - the open-lists probe found that nginx did not read one-line blocks (`server { ssl_ecdh_curve …; }`); now fixed.
- **Not verified:**
  - Apache on real configurations: the corpus has none;
  - nginx's `ssl_conf_command` file-mode assumption, against nginx's source;
  - Linux and macOS until CI runs.
- **Next, in account A's order** (B-UPDATE-2026-12-04c):
  1. review #34 (A-31, a shared contract);
  2. B-01 `fx-x509`;
  3. B-05, the readiness database;
  4. B-02b to B-02d;
  5. B-04d, then B-04b after A-30;
  6. Q-E32 research alongside.

## Blocked

| Item | Waiting on | Question id |
|---|---|---|
| Website build | Owner decisions D-5 to D-8. The owner's 3 Dec brief is in the planning repo, `website/WEBSITE-PLAN.md`, "Owner brief" section | [QUESTIONS.md](docs/QUESTIONS.md) |

## Latest measured numbers

From `docs/numbers.json` (generated by CI). None yet.
