# Corpus

Public repositories the engine is measured on ([HARNESS §3](../docs/HARNESS.md#3-corpus)). Each is pinned by commit in [`manifest.toml`](manifest.toml) with its licence, tier and why it is included. No corpus file is committed here.

The engine never fetches anything (ADR-0004). `fetch.sh` is the separate, network-enabled setup step.

## Use

```bash
bash corpus/fetch.sh <cache-dir> small     # the PR tier
bash corpus/fetch.sh <cache-dir> full      # small plus the nightly repositories
bash corpus/fetch.sh <cache-dir> scale     # large trees for speed and memory runs
node corpus/census.mjs <cache-dir>/*       # the encoding census below (Node 18+)
node corpus/census.mjs --self-test
```

- Each repository is fetched at exactly its commit, depth 1, with:
  - `core.autocrlf false`: a converted line ending changes the bytes, and with them the fact ids (D14);
  - `core.symlinks false`: a symlink is checked out as a small file holding its target, on every OS. A Linux checkout would otherwise make real links, which intake lists as `symlink`, while Windows makes files it reads, so one commit would give different ledgers by OS. Intake's link handling is tested by its hostile suite (`crates/fx-intake/tests/hostile.rs`), not by the corpus;
  - `core.longpaths true`.
- A folder already at the pinned commit is kept. A folder at any other commit is reported `STALE` and left alone, never deleted; the script then exits 1.
- Submodules are not fetched. Their content is not part of the corpus: 2 in Ghost, 5 in deno.

## Rules

- **Pins are full commit SHAs**, never branches, so a run can be repeated byte for byte.
- **Licences** are the host's SPDX id where it gives one. Where it reports none, the value starts `files:` and says what the repository's own licence files say. Repositories are only fetched and read locally, never redistributed.
- **Why** is what the repository exercises, from `git grep -l -F` counts of tracked files at the pinned commit: "RS256 15 files" means 15 files mention `RS256`. A term in a file is not a finding; the counts only show that the material is there.
- **Independence:** the owner's own projects are not corpus repositories, and new measurements use this corpus.
- **Adding a repository:** a public licence, a reason no current entry covers, and the commit, file count and why checked against a fresh fetch.

## Tiers

| Tier | Repositories | Tracked files | Use |
|---|---|---|---|
| `small` | 8 | 4,084 | Every PR (A-29), and the first triage run (B-06) |
| `full` | `small` plus 11 | 58,727 | Nightly (A-29) |
| `scale` | 7 | 193,681 | Speed and memory runs (A-06, the scale gate) |

HARNESS §3 also names a synthetic generator for `scale`; it is not written yet. CI does not fetch the corpus yet (QUEUE A-29), so the `small` tier's CI time is not measured.

## Measurements (2026-12-04)

### Encoding census (Q-E6, Q-E12)

`node corpus/census.mjs` over the 26 repositories, Windows checkouts. Paths come from the git index as raw bytes; each regular file's first 8 KiB is read, the window intake uses for its binary rule.

| Count | Value |
|---|---|
| Index entries | 252,408 |
| Submodules, symlinks (not read) | 19, 90 |
| Paths that are not valid UTF-8 | 0 |
| Files that could not be read | 0 |
| UTF-16 with a byte order mark | 12 |
| of those, not strict UTF-16 text (Q-E12) | 1 |
| UTF-16 without one (heuristic: one byte lane at least 90% NUL, the other at least 90% printable ASCII) | 2 |
| UTF-32 with a byte order mark | 4 |
| UTF-8 with a byte order mark | 62 |
| A NUL byte in the first 8 KiB (binary today) | 6,475 |

- 11 of the 12 UTF-16 files with a mark are encoding test fixtures and decode as strict UTF-16: deno's `tests/testdata/encoding/utf-16le.ts` and `utf-16be.ts`, 5 `.css` fixtures in vscode, and 4 web-platform-test fixtures in node (2 `.html`, 2 `.js`).
- The twelfth is home-assistant's `homeassistant/components/voip/problem.pcm`: 190,976 bytes of audio that start with `FE FF`. Read as UTF-16 it holds a U+0000 at byte 14 and an unpaired surrogate at byte 1,624. A rule that trusted the mark alone would decode it into text facts; under Q-E12 it stays binary and is listed.
- The 4 UTF-32 files are node's web-platform-test encoding fixtures. Q-E12 lists them; it does not decode them.
- The 2 without a mark are also vscode fixtures, named for it: `src/vs/workbench/services/textfile/test/node/encoding/fixtures/utf16_le_nobom.txt` and `utf16_be_nobom.txt`.
- **Outside the corpus,** the same rules over folders of this Windows 11 machine (not repositories):
  - `C:\Windows\System32\WindowsPowerShell\v1.0`: 769 files; 80 UTF-16, all with a mark (`.psd1` 31, `.mfl` 15, `.mof` 14, `.ps1xml` 11, `.psm1` 6, `.ps1` 2, `.xsl` 1); none without.
  - `C:\Windows\INF`: 1,273 files; 813 UTF-16 with a mark (`.inf` 778, `.ini` 35); 8 without, all `PERFLIB\*\perf?.dat`, which are performance-counter name tables (index and name strings separated by NULs), not source or configuration.
  - All 893 files with a mark there decode as strict UTF-16 with no U+0000.

**Self-test:** `--self-test` plants one file of each kind in a fresh repository, including a non-UTF-8 name, a symlink and a submodule written straight into the index, three files with a UTF-16 mark that are not text (an unpaired surrogate, a U+0000, an odd length), and checks every count. 13 of 13 mutants of the census fail it (2026-12-04).

### `fetch.sh`

Tested on a copy with a one-repository manifest (`node-jsonwebtoken`, 2026-12-04):

- a fresh fetch lands on the pinned commit, and each of the 84 files' bytes hash to the committed blob (`git hash-object --no-filters`);
- `core.autocrlf` and `core.symlinks` are both `false`. On Windows the symlink check passes even without the line in `fetch.sh`, because `git init` sets it there itself; it only has teeth on Linux and macOS, where nothing has run it yet;
- a second run keeps the folder;
- a changed pin is reported `STALE`, exits 1 and leaves the folder alone;
- an unknown tier exits 2.

A mutant with `core.autocrlf true` fails the byte check on all 84 files.

## Not done yet

- **CI:** fetching `small` on every PR and `full` nightly (QUEUE A-29).
- **Triage:** the first corpus run and its triage log, `corpus/triage/*.toml` (B-06).
- **Planted cases** (HARNESS §3).
- **The `fx-deps` agreement checks on these lockfiles.** They ran on lockfiles from the owner's machine ([fx-deps README](../crates/fx-deps/README.md#measurements-2026-12-04)). The 26 repositories hold 107 `go.mod`, 55 `Cargo.lock`, 19 `package-lock.json`, 17 `pnpm-lock.yaml`, 14 `poetry.lock`, 4 `uv.lock` and 2 `yarn.lock`, and no `Pipfile.lock` or `pylock.toml`. The A-06 scale run over all 26 already reads them: 17,008 facts and one malformed lockfile, poetry's deliberately broken fixture ([fx-pipeline README](../crates/fx-pipeline/README.md#measurements-2026-12-04)); an independent reader has not checked them yet.
- **The synthetic generator** for `scale`.
