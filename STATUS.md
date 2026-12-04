# Status

The hand-off between people, machines and Claude accounts (R23). Each track edits only its own section. Keep it short: facts with links, not narrative. Replace, do not append; git keeps the history.

**Milestone:** Week 0 (started 2026-12-03) · **Plan:** [docs/PLAN.md](docs/PLAN.md)

## Track A: engine, packs, outputs, CI

- **Last updated:** 2026-12-04
- **On `main`** (merging is the owner's, R22): W0-1 to W0-4, W0-7 (IR 8547 and RFC 10024 notes), W0-10 to W0-13, A-01 `fx-intake`, A-02 `fx-vocab`, A-03 `fx-packs` and the NSA pack, A-06 `fx-pipeline`, A-22 ([#1](https://github.com/raitaskeen/ferrolith/pull/1)-[#7](https://github.com/raitaskeen/ferrolith/pull/7), [#10](https://github.com/raitaskeen/ferrolith/pull/10)-[#14](https://github.com/raitaskeen/ferrolith/pull/14), [#18](https://github.com/raitaskeen/ferrolith/pull/18), [#20](https://github.com/raitaskeen/ferrolith/pull/20), [#21](https://github.com/raitaskeen/ferrolith/pull/21)); W0-5 ([#22](https://github.com/raitaskeen/ferrolith/pull/22)); schema 1.1, the `certificate` and `protocol-setting` kinds ([#28](https://github.com/raitaskeen/ferrolith/pull/28)); AB-05 the queue check ([#29](https://github.com/raitaskeen/ferrolith/pull/29)); A-05 `fx-assess` ([#31](https://github.com/raitaskeen/ferrolith/pull/31), [ADR-0009](docs/adr/0009-assessment.md)): eight of the NSA pack's ten rule ids, judged over facts with dated compliance and integer scores (the other two wait on B-05, A-05b); the owner decisions below, and the queue check now refuses rows whose cell count differs from their table's ([#32](https://github.com/raitaskeen/ferrolith/pull/32); `queue` is a required check since then); open group lists ([#33](https://github.com/raitaskeen/ferrolith/pull/33), found reviewing B-02a: `X25519:DEFAULT` is never a proven "PQ off", since the build's default may add ML-KEM). `fx-assess`: 30 probe tests over hand-made facts, 62 of 62 mutants killed.
- **Open PRs:** [#34](https://github.com/raitaskeen/ferrolith/pull/34) A-31, readers accept every earlier minor of their major (Q-E13; 12 of 12 mutants killed). A shared contract, so Track B reviews it.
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
  1. A-08 `fx-report` (ready now that A-05 is done): findings JSON and NDJSON and the CSV inventory, then A-09 CBOM and SARIF and A-11 the CLI, so a scan ends in a report; A-30 lockfile caps before B-04b lands;
  2. A-16 `fx-vocab` spelling map (ready);
  3. A-27 the `docs-numbers` CI job (ready): measured numbers in READMEs are still typed from local runs (R6); then A-29, the corpus in CI;
  4. A-24 lazy views and A-26 decoded views, both shared-contract changes to `FileInput`, one after the other (ready); then A-23 zstd (ready);
  5. A-04 IR 8547 records, from the W0-7 notes ([docs/standards](docs/standards/README.md)); A-28 the registry gaps those notes found (a shared-contract PR);
  6. A-04b CNSA 2.0 and 1.0 records, after W0-7b.
- **Waiting on the owner's hands:** save CNSS Policy 15 and NSA's CNSA 2.0 FAQ v2.2 into `C:\Projects\ferrolith-workbench\sources\` (W0-7b). Neither can be fetched on this PC: cnss.gov's certificate chain is not trusted here, and the FAQ is download-only.
- **Working rules:** [AGENT-LOOP.md](docs/AGENT-LOOP.md); claim from [QUEUE.md](docs/QUEUE.md) (R27).
- **Tools on the owner's PC** (checked 2026-12-04; check before installing anything):
  - **Installed:** rustc/cargo 1.100.0 with clippy and rustfmt, cargo-deny, cargo-audit, cargo-nextest, Node 24, Bun, gh, git; Python 3.13 with pip (per-user) and Go 1.27.4 (`C:\Tools\go1.27.4`), installed 2026-12-04 as the B-04c oracles.
  - **Not installed:** Docker, osv-scanner, Java.
- **Machine note:** WinLibs gcc sits under a path with a space in it, which breaks Rust linking. For the session, set `GCC_EXEC_PREFIX` to `C:/Users/TECHPL~1/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64/lib/gcc/` and `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER` to the `x86_64-w64-mingw32-gcc.exe` beside it.

## Track B: extractors, corpus, evidence

- **Last updated:** 2026-12-04 (account B, in the CLI). Account B now builds Track B; Track A's builder had taken B-04 and B-04c earlier with the owner's OK.
- **On `main`:** B-04 ([#16](https://github.com/raitaskeen/ferrolith/pull/16)), B-04c ([#19](https://github.com/raitaskeen/ferrolith/pull/19)).
- **Open PRs, one stack, merge in this order:**
  1. [#23](https://github.com/raitaskeen/ferrolith/pull/23) AB-R: the audit of `main` at `f182114` ([report](docs/audits/2026-12-04-account-b.md)), 7 findings; Track B's stale queue rows;
  2. [#24](https://github.com/raitaskeen/ferrolith/pull/24) AB-01: a panicking extractor loses only its file, not the scan (Track A code, `fx-pipeline`);
  3. [#25](https://github.com/raitaskeen/ferrolith/pull/25) AB-02: one rule for ledger paths over 4,096 characters (Track A code, `fx-intake`, `fx-pipeline`);
  4. [#26](https://github.com/raitaskeen/ferrolith/pull/26) AB-03: the prefilter passes crypto built-ins outside JS/TS (Track A code, `fx-vocab`);
  5. [#27](https://github.com/raitaskeen/ferrolith/pull/27) AB-04: the TOML depth budget counts dotted headers and keys (`fx-deps`).
- **Claimed, no PR yet:** B-02a on `b/B-02a-tls-servers`: B-02 split into B-02a to B-02d; questions Q-E30 and Q-E31.
- **Verified:**
  - the whole-corpus `facts.ndjson` and `skipped.ndjson` digests in the [fx-pipeline README](crates/fx-pipeline/README.md#measurements-2026-12-04) reproduce at 16, 4 and 16 threads (17,008 facts, 58 ledger records);
  - each fix has a test that fails before it and a mutation that the tests catch; the local gate is green on the top of the stack (131 passed, 0 failed, 3 ignored).
- **Not verified:**
  - the stack on Linux and macOS (CI runs it when the PRs run);
  - AB-04 on the whole corpus (expected: identical facts);
  - lockfiles above 4 MiB (Q-E9); more than one real file each for Poetry, Pipfile and PEP 751.
- **For account A** (from the audit): AB-05, rows A-07, A-17, A-20 and A-29 still say `blocked: A-06`; AB-06, the fx-vocab README's numbers cannot be rerun.
- **Decisions waiting:** Q-E30 and Q-E31 (Track A and B, for B-02a); Q-E9 and Q-E11 (owner); the B-04b download (owner).
- **Next:** B-02a (groups and TLS 1.3 suites first; research notes in `ferrolith-workbench/evidence/2026-12-04-b02a/`), then B-02b to B-02d, B-01 after Q-E8, B-04b after the download OK, B-05, B-04d.

## Blocked

| Item | Waiting on | Question id |
|---|---|---|
| Website build | Owner decisions D-5 to D-8. The owner's 3 Dec brief is in the planning repo, `website/WEBSITE-PLAN.md`, "Owner brief" section | [QUESTIONS.md](docs/QUESTIONS.md) |

## Latest measured numbers

From `docs/numbers.json` (generated by CI). None yet.
