# fx-deps

Lockfile extractors (QUEUE B-04). A lockfile pins the exact version of every package a project installs. `fx-deps` reads those pins from the file's bytes alone and writes one `dependency` fact per installed package: ecosystem, name and exact version. There is no network, no package manager and no registry lookup (ADR-0004).

Readiness data (B-05) is keyed by these facts. A version alone says nothing about cryptography; it becomes a finding only when a rule joins it to the readiness database.

## What is read

| Extractor | Files | What becomes a fact |
|---|---|---|
| `deps-npm` | `package-lock.json`, `npm-shrinkwrap.json` | **v2, v3** (npm 7+): each key of `packages` under a `node_modules` segment. **v1** (npm 5, 6): each entry of `dependencies`, at every nesting level |
| `deps-cargo` | `Cargo.lock` (formats 1 to 4) | each `[[package]]` that has a `source` (registry, sparse registry or git) |

**The rules**, each with a probe in [`probes/deps/`](../../probes/deps/):

| Rule | Why | Probe |
|---|---|---|
| v2 reads `packages` and ignores the legacy `dependencies` section | npm does the same; reading both would double-count and report stale versions | `pos/npm-v2-packages-win` |
| The name is what follows the **last** `node_modules` segment | a nested copy is a separate install of that package | `pos/npm-v3-nested` |
| An entry's `name` field wins over its folder | an alias installs a package under another folder name | `pos/npm-v3-alias`, `pos/npm-v1-alias` |
| A key outside `node_modules` is skipped | it is the root project (`""`) or a workspace folder: first-party | `neg/npm-links-and-workspaces` |
| An entry with `"link": true` is skipped | a link to a workspace folder | `neg/npm-links-and-workspaces` |
| A packages entry under a workspace folder is read | `packages/api/node_modules/jose` is installed | `pos/npm-workspace-nested` |
| A v1 `file:` version is skipped, its own dependencies are read | a local folder is first-party, its installs are not | `neg/npm-v1-local-file` |
| A repeated key keeps its last value | `JSON.parse`, and so npm, does the same | `pos/npm-duplicate-key` |
| A Cargo package without `source` is skipped | a workspace member or path crate: first-party | `neg/cargo-workspace-only` |
| `node_modules/.package-lock.json` is not read | npm's cache of one machine's install, not the project's lockfile | `neg/npm-hidden-lockfile` |
| Manifests (`package.json`, `Cargo.toml`) are not read | they declare ranges, not exact versions; the stack profile reports them as `declared` (PLAN §10.4) | `neg/package-json`, `neg/cargo-toml` |

**Each fact:**
- **span:** for npm, the entry's key (`node_modules/a/node_modules/b`), which is unique in the file, so adding another copy of the same version elsewhere does not renumber this one's id; for Cargo, the version string;
- **derivation:** the entry and the version (and the source for Cargo, the alias for npm v1);
- **confidence:** `proven`, because every rule has positive and negative probes (R1);
- **context:** unresolved with reason `no-context-signal`, because a lockfile does not say which protocol uses a package (ADR-0006).

A byte order mark is skipped, as npm and Cargo skip it. A CRLF checkout gives byte-identical facts and ids (D5); a test checks both on every probe.

## What is not read yet

- **pnpm, yarn, Go, Python, Maven and Gradle lockfiles:** QUEUE B-04b to B-04d.
- **Development or production scope.** npm marks `dev`, `optional` and `peer` entries, but the fact contract has no field for scope, so all installed packages are reported alike. Adding a field is a contract change (fx-core).
- **Which lockfile wins** when a folder holds both `npm-shrinkwrap.json` and `package-lock.json` (npm uses the shrinkwrap). Both are read and reported by path; the linking stage can decide.

## Budgets and broken input (R12)

| Budget | Behaviour |
|---|---|
| `max_bytes` | A larger file stops with `limit-exceeded: bytes` before parsing |
| `max_depth` | A pre-scan counts bracket nesting outside strings (and TOML comments). Deeper than the budget, or than `PARSER_DEPTH_CEILING` (100), stops with `limit-exceeded: depth`. The JSON parser's own limit (128) is never reached, so a deep file is never misreported as malformed |
| `max_nodes` | Each lockfile entry read counts one, including nested v1 entries and Cargo workspace members |

Text that is not UTF-8 or does not parse, an entry without a version, a value of the wrong shape (an array where npm expects an object), or a name or version the contract refuses (whitespace, control characters, too long) stops with `malformed` at the byte offset. Facts pushed before the stop are kept, and intake lists the file in `skipped.ndjson`.

`tests/hostile.rs` checks each budget at its exact boundary, each malformed case at its offset, and that arbitrary bytes, structural noise and randomly mutated probes never panic and always give the same answer twice.

## Measurements (2026-12-04)

**Agreement with an independent reader.**
- **Corpus:** every npm and Cargo lockfile on the development machine (`C:\Projects` and the local Cargo registry). There were 709 files, which de-duplicate by content to 599 unique ones:
  - npm v1: 5; v2: 3; v3: 12;
  - Cargo.lock format 1 or 2: 34; format 3: 302; format 4: 243.
- **Oracle:** a second implementation written from the npm documentation and Cargo's output format, not from this code (`ferrolith-workbench/tools/deps-oracle.mjs`). It reads npm files with `JSON.parse`, as npm does.
- **Result:** both give the **same 35,271 dependencies** (6,141 npm, 29,130 Cargo), line for line.
- **Errors:** none in either.

**Shape of real lockfiles.**
- The deepest nests 8 levels (axios `package-lock.json`).
- The most entries is 2,111 (the same file).
- The largest is 1.7 MB.

**Speed.** One run of the release build on the development machine, which is noisy (ARCHITECTURE §10):

| Extractor | Files | Bytes | Time |
|---|---|---|---|
| `deps-npm` | 20 | 3.7 MB | 29 ms |
| `deps-cargo` | 579 | 7.0 MB | 181 ms |

- The slowest file was axios: 1.7 MB in 11 ms.
- Cargo is about 3× slower per byte than npm: the `toml` crate builds a document table before deserializing (`Deserializer::parse`), while the npm parser only validates and borrows. That is not worth optimising at these sizes.

**Mutation proof.** 16 deliberate bugs, each made the test suite fail:
- 10 break a rule in the table above;
- 6 break the BOM skip, span quotes, the depth scan's string handling, the depth ceiling, the node budget or the byte budget.

**Q-E9 (lockfile size).**
- No lockfile here comes near intake's 4 MiB cap; the largest is 1.7 MB. Ghost's `pnpm-lock.yaml`, for a later item, is 1.1 MB.
- Parsing is linear: the npm parser borrows from the file and builds no document tree, only a sorted map of entry positions. At the axios rate a 4 MiB lockfile costs about 30 ms.
- **Proposal:** lockfiles get their own, larger intake cap (32 MiB) when intake gains per-type caps, so a large monorepo lockfile is read rather than skipped `too-large`.
- No sample above 4 MiB was available to test, so the corpus run (B-06) should confirm.

**Reproduce:**

```sh
# A list of lockfile paths, one per line (C:/... form on Windows), then:
FX_DEPS_FILES=files.txt FX_DEPS_DUMP=fx-deps.tsv \
  cargo test -p fx-deps --release --test measure -- --ignored --nocapture
node deps-oracle.mjs files.txt oracle.tsv
diff <(sort fx-deps.tsv) <(sort oracle.tsv)
```
