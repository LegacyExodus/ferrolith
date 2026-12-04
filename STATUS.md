# Status

The hand-off between people, machines and Claude accounts (R23). Each track edits only its own section. Keep it short: facts with links, not narrative. Replace, do not append; git keeps the history.

**Milestone:** Week 0 (started 2026-12-03) · **Plan:** [docs/PLAN.md](docs/PLAN.md)

## Track A: engine, packs, outputs, CI

- **Last updated:** 2026-12-04
- **On `main`** (merging is the owner's, R22): W0-1 to W0-4, W0-10 to W0-12, A-01 `fx-intake`, A-02 `fx-vocab`, A-03 `fx-packs` and the NSA pack ([#1](https://github.com/raitaskeen/ferrolith/pull/1)-[#7](https://github.com/raitaskeen/ferrolith/pull/7), [#10](https://github.com/raitaskeen/ferrolith/pull/10)-[#12](https://github.com/raitaskeen/ferrolith/pull/12), [#14](https://github.com/raitaskeen/ferrolith/pull/14) `sha2` 0.11.3 and `toml` 1.2.3).
- **Open PRs, in merge order:**
  1. [#18](https://github.com/raitaskeen/ferrolith/pull/18) lands A-22 (#13) and W0-13 (#15) on `main`. Both were merged into the W0-12 branch after #12 had merged it, so they never reached `main`;
  2. [#19](https://github.com/raitaskeen/ferrolith/pull/19) lands B-04c (#17) the same way;
  3. A-06 `fx-pipeline` ([#20](https://github.com/raitaskeen/ferrolith/pull/20)). Its branch already holds #18 and #19, so after they merge its diff is A-06 alone;
  4. W0-7 standards notes ([#21](https://github.com/raitaskeen/ferrolith/pull/21)), stacked on #20;
  5. W0-5 corpus manifest and four decisions (Q-E5, Q-E6, Q-E10, Q-E12) ([#22](https://github.com/raitaskeen/ferrolith/pull/22)), stacked on #21. When #21 merges, #22's base moves to `main` (GitHub does it if #21's branch is deleted).
- **Verified (A-06):** the same `facts.ndjson` and `skipped.ndjson` bytes for 1 to 16 threads and any batch, run and fan-in size, equal to a plain sequential reference: in tests, in 24 random option sets, and on real trees ([fx-pipeline README](crates/fx-pipeline/README.md#measurements-2026-12-04)). 22 of 22 mutants fail the suite, one per rule, including a ledger path in NFC.
- **Not verified:**
  - an independent JSON Schema validator;
  - the OneDrive and deduplicated-file read path on Windows (fx-intake README);
  - advisories locally (offline);
  - the pipeline on Linux and macOS until CI runs it.
- **Decided on 2026-12-04** (the owner delegated them; the evidence is in each row of [QUESTIONS.md](docs/QUESTIONS.md)):
  - Q-E5: SHA-256 for whole-file and report digests;
  - Q-E6: names that are not UTF-8 are skipped and listed;
  - Q-E12: UTF-16 with a byte order mark that also decodes strictly is decoded; anything else stays binary and is listed (A-26).
- **Next, in order:**
  1. A-05 `fx-assess`: must implement every rule id the NSA pack names (ready);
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

- **Last updated:** 2026-12-04. Track A's builder took B-04 and B-04c with the owner's OK while the partner has not joined.
- **Merged since last update:** [#16](https://github.com/raitaskeen/ferrolith/pull/16) B-04 `fx-deps`: npm (`package-lock.json` v1-v3, `npm-shrinkwrap.json`) and `Cargo.lock`.
- **Open PRs:**
  - [#19](https://github.com/raitaskeen/ferrolith/pull/19) lands [#17](https://github.com/raitaskeen/ferrolith/pull/17) B-04c `fx-deps` on `main`: Go (`go.mod`) and Python (`poetry.lock`, `uv.lock`, `pylock.toml`, `Pipfile.lock`, requirements pins). #17 was merged into the B-04 branch after #16 had merged it.
- **Verified:**
  - 41 probes (26 positive, 15 negative) and 26 hostile-input tests pass;
  - 66 of 66 mutants are caught;
  - npm and Cargo: on 599 unique real lockfiles, the same 35,271 dependencies as an independent reader;
  - Go and Python: on 21 real files from 16 projects, the same 3,371 dependencies as the ecosystems' own parsers (`go mod edit -json`, pip's requirement parser, `tomllib`) ([fx-deps README](crates/fx-deps/README.md#go-and-python-b-04c)).
- **Not verified:**
  - lockfiles above 4 MiB (none available; Q-E9);
  - a `go.mod` older than Go 1.17 in the wild (probes only), and more than one real file each for Poetry, Pipfile and PEP 751;
  - the corpus repositories: pinned by W0-5, not run yet (B-06).
- **Decided on 2026-12-04:** Q-E10, YAML through `saphyr-parser` under a map-only reader. B-04b is ready; its two-crate download (about 99 KB) needs the owner's OK first.
- **Decisions waiting on the owner:**
  - Q-E9 (proposed: a 32 MiB lockfile cap);
  - Q-E11 (pins without a version: skipped for now).
- **Next:**
  1. B-04d Gradle;
  2. B-04b pnpm and yarn, after the owner approves the download.

## Blocked

| Item | Waiting on | Question id |
|---|---|---|
| Website build | Owner decisions D-5 to D-8. The owner's 3 Dec brief is in the planning repo, `website/WEBSITE-PLAN.md`, "Owner brief" section | [QUESTIONS.md](docs/QUESTIONS.md) |

## Latest measured numbers

From `docs/numbers.json` (generated by CI). None yet.
