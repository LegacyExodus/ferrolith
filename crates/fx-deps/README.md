# fx-deps

Lockfile extractors (QUEUE B-04, B-04c). A lockfile pins the exact version of every package a project installs. `fx-deps` reads those pins from the file's bytes alone and writes one `dependency` fact per installed package: ecosystem, name and exact version. There is no network, no package manager and no registry lookup (ADR-0004).

Readiness data ([`data/readiness/libraries.toml`](../../data/readiness/libraries.toml), QUEUE B-05) is loaded and validated by `fx_deps::readiness::ReadinessDb` and keyed by these facts (with PEP 503 normalization for PyPI names). A version alone says nothing about cryptography; it becomes a finding only when a rule joins it to the readiness database.

## What is read

| Extractor | Files | What becomes a fact |
|---|---|---|
| `deps-npm` | `package-lock.json`, `npm-shrinkwrap.json` | **v2, v3** (npm 7+): each installed key of `packages` under a `node_modules` segment (skipping links and versionless optional peer stubs). **v1** (npm 5, 6): each entry of `dependencies`, at every nesting level |
| `deps-pnpm` | `pnpm-lock.yaml` (lockfile 5.x, 6.x, 9.x) | each key of `packages` in every YAML document, except a local folder, a link or a runtime |
| `deps-yarn` | `yarn.lock`, v1 and Berry (yarn 2+) | each entry, except a local folder or workspace; Berry `patch:` entries too |
| `deps-cargo` | `Cargo.lock` (formats 1 to 4) | each `[[package]]` table that has a `source` (registry, sparse registry or git) |
| `deps-go` | `go.mod` | each `require`, after its `replace`: a module replacement is reported instead of the original |
| `deps-poetry` | `poetry.lock` | each `[[package]]` except a `directory` source |
| `deps-uv` | `uv.lock` | each `[[package]]` from a `registry`, `git`, `url` (with optional `subdirectory`) or `path` (archive) source |
| `deps-pylock` | `pylock.toml`, `pylock.<name>.toml` (PEP 751) | each `[[packages]]` with a `version`, except a `directory` |
| `deps-pipfile` | `Pipfile.lock` | each entry of every category (`default`, `develop`, custom) with an exact `==` (PEP 440) or `===` (arbitrary equality) pin, except a `path` |
| `deps-requirements` | `requirements.txt`, `requirements-*.txt`, `*-requirements.txt` (also `_` and `.`), any `.txt` under a `requirements/` folder (at any depth) | each exact pin: one `==` (PEP 440) or `===` (arbitrary equality) clause with valid PEP 508 extras |

**The rules**, each with a probe in [`probes/deps/`](../../probes/deps/):

| Rule | Why | Probe |
|---|---|---|
| v2 reads `packages` and ignores the legacy `dependencies` section | npm does the same; reading both would double-count and report stale versions | `pos/npm-v2-packages-win` |
| The name is what follows the **last** `node_modules` segment | a nested copy is a separate install of that package | `pos/npm-v3-nested` |
| An entry's `name` field wins over its folder | an alias installs a package under another folder name | `pos/npm-v3-alias`, `pos/npm-v1-alias` |
| A key outside `node_modules` is skipped | it is the root project (`""`) or a workspace folder: first-party | `neg/npm-links-and-workspaces` |
| An entry with `"link": true` or an uninstalled optional peer (`"peer": true`, `"optional": true`, no `version`) is skipped | links point to workspace folders; uninstalled optional peers are not installed (npm `package-lock.json` docs) | `neg/npm-links-and-workspaces`, `pos/npm-v3-optional-peer-stub` |
| A packages entry under a workspace folder is read | `packages/api/node_modules/jose` is installed | `pos/npm-workspace-nested` |
| A v1 `file:` version is skipped, its own dependencies are read | a local folder is first-party, its installs are not | `neg/npm-v1-local-file` |
| A repeated key keeps its last value | `JSON.parse`, and so npm, does the same | `pos/npm-duplicate-key` |
| pnpm: the key's form follows `lockfileVersion`: `/name/1.0.0_peers` before 6, `/name@1.0.0(peers)` in 6.x, `name@1.0.0` from 9; peers are not part of the version | pnpm's `dependency-path` | `pos/pnpm-v5-slash`, `pos/pnpm-v5-underscore-names`, `pos/pnpm-v6-peers`, `pos/pnpm-v6-underscore-peers`, `pos/pnpm-v9-registry` |
| pnpm: an entry's `name` and `version` fields win over its key | a tarball or git package's key names its source, not its version | `pos/pnpm-v5-slash`, `pos/pnpm-v9-tarball-git` |
| pnpm: every YAML document is read | pnpm 10 writes an "env lockfile" first (pnpm itself, config dependencies), then the project's | `pos/pnpm-v9-env-document` |
| pnpm: a `directory` resolution, a `link:` and a `runtime:` (the Node.js binary) are skipped; `importers` is never read | local folders and workspace projects are first-party (A-9); a runtime is not an npm package | `neg/pnpm-local-and-runtime` |
| yarn v1: one fact per entry; an `alias@npm:real@^1` specifier installs `real`; `file:` folders and `link:` are skipped, a `file:` archive is read | yarn 1's `stringify.js`; A-9 | `pos/yarn-v1`, `pos/yarn-v1-alias-no-range`, `neg/yarn-v1-local` |
| yarn Berry (a `__metadata:` line at column 0): by `resolution`; `workspace:`, `link:`, `portal:` and `file:` folders are skipped; `patch:` is skipped, since the package it patches has its own entry | A-9; no package counted twice | `pos/yarn-berry`, `pos/yarn-berry-patch-archive`, `neg/yarn-berry-workspaces` |
| A Cargo package without `source` is skipped | a workspace member or path crate: first-party | `neg/cargo-workspace-only` |
| `node_modules/.package-lock.json` is not read | npm's cache of one machine's install, not the project's lockfile | `neg/npm-hidden-lockfile` |
| Manifests (`package.json`, `Cargo.toml`) are not read | they declare ranges, not exact versions; the stack profile reports them as `declared` (PLAN §10.4) | `neg/package-json`, `neg/cargo-toml` |
| Go: from `go 1.17` a `require` is the selected version, `proven`; before 1.17 or with no `go` line it is a minimum, `inferred` (A-10) | module graph pruning puts every module that provides a package in `go.mod` at its selected version (go.dev/ref/mod) | `pos/go-require-block`, `pos/go-before-117` |
| Go: a `replace` by a module reports the replacement; a version-specific `replace` wins over one for all versions | that is what the build compiles | `pos/go-replace-module`, `pos/go-replace-specific-wins` |
| Go: a `replace` by a folder is skipped | local code (A-9) | `neg/go-replace-local` |
| Go: empty one-line blocks (`require ()`, `replace ()`) give no dependency; the `go` version follows `GoVersionRE` (`go.dev/ref/mod`) | empty blocks hold no entries; malformed `go` directives must not promote requires to `proven` | `neg/go-require-empty-parens` |
| `go.sum` and `go.work` are not read | `go.sum` holds checksums of every version the build looked at, not the selected ones; `go.work` lists local modules | `neg/go-sum`, `neg/go-work` |
| Python: a package from a folder is skipped (Poetry `directory`; uv `editable`, `virtual`, `directory`; PEP 751 `directory`; Pipfile `path`) | a local source tree is the project's own code (A-9) | `neg/poetry-directory`, `neg/uv-local-trees`, `neg/pylock-directory`, `neg/pipfile-local-path` |
| Python: a local archive is read (Poetry `file`, uv `path`) | a wheel or sdist file is someone else's package (A-9) | `pos/poetry-file-archive`, `pos/uv-path-archive` |
| uv: two versions of one package are both reported; `url` sources may carry `subdirectory` (`uv-lock` `SourceWire::Direct`) | a universal lock forks by environment; direct URLs can build from a subdirectory | `pos/uv-forked-versions`, `pos/uv-url-subdirectory` |
| Pipfile: every category is read, `==` requires a PEP 440 version, `===` accepts arbitrary equality (non-empty, no whitespace/`;`/`,`/`)`), and the operator is not part of the version | custom categories install too; ranges, wildcards and malformed strings are not exact pins | `pos/pipfile-categories` |
| requirements: only exact `==` (PEP 440) or `===` (arbitrary equality) pins with valid PEP 508 extras; nested folders under `requirements/` are read; ranges, wildcards, several clauses, URLs, `${VAR}`, options and comments are skipped, never malformed | a requirements file may hold any of them; only a valid pin names what is installed | `pos/requirements-pins`, `pos/requirements-nested-dir`, `neg/requirements-not-pins` |
| requirements: lines are read as pip reads them: `\` continues a line unless it is a comment, `#` after whitespace starts a comment, a word starting with `-` ends the requirement, `;` starts markers | pip's `req_file.py` | `pos/requirements-pins` |
| `requirements.in` is not read | it is pip-compile's input, not what is installed | `neg/requirements-in` |

**Each fact:**
- **span:** for npm, the entry's key (`node_modules/a/node_modules/b`), which is unique in the file, so adding another copy of the same version elsewhere does not renumber this one's id; likewise pnpm's `packages` key and yarn's entry (v1: its header of specifiers; Berry: its key); for Go, the required module path; for Cargo and the Python formats, the version text (after `==` in Pipfile and requirements files);
- **derivation:** the entry and the version, plus the source (Cargo, Poetry, uv, pylock), the alias (npm v1, yarn v1), the name field (pnpm), the resolution (yarn Berry) or the replacement (Go);
- **confidence:** `proven`, because every rule has positive and negative probes (R1); a `go.mod` older than Go 1.17 gives `inferred` (A-10);
- **context:** unresolved with reason `no-context-signal`, because a lockfile does not say which protocol uses a package (ADR-0006).

A byte order mark is skipped, as the package managers skip it. A CRLF checkout gives byte-identical facts and ids (D5); a test checks both on every probe.

## What is not read yet

- **Maven and Gradle lockfiles:** QUEUE B-04d.
- **Lockfile entries no install reaches.** A lockfile may keep entries its `package.json` no longer asks for; they are reported as written. `bun pm migrate`, which resolves from `package.json`, drops 26 such entries in the two larger yarn files measured below.
- **pnpm 5.x and 6.x keys with a registry host** (`registry.npmjs.org/jose/4.15.0`, `npm.pkg.github.com/@scope/pkg@1.0.0`) and no `name` and `version` fields: the file is listed malformed (the #99 review). Not seen in the corpus.
- **pnpm runtimes** (`node@runtime:22.11.0`): the Node.js, Deno or Bun binary pnpm installs. It is not an npm package, so it gives no fact; a runtime fact would need its own ecosystem in the contract.
- **A pin without a version** (Q-E11): a pnpm package keyed by a URL or another protocol with no `version` field (pnpm writes one), a Pipfile `git` or `file` entry without one, a PEP 751 package without one, a uv `git`, `url` or `path` package without one, and a requirements `name @ url` line. The contract needs a version, so these are skipped.
- **Requirements files under other names.** A file pulled in by `-r` or `-c` with a name outside the patterns above (`base.txt`, `constraints.txt`) is not read; includes are not followed.
- **Python names are kept as written**, not PEP 503-normalized (`PyJWT`, `pyjwt`); the readiness join (B-05) normalizes.
- **Development or production scope.** npm marks `dev`, `optional` and `peer` entries, but the fact contract has no field for scope, so all installed packages are reported alike. Adding a field is a contract change (fx-core).
- **Which lockfile wins** when a folder holds both `npm-shrinkwrap.json` and `package-lock.json` (npm uses the shrinkwrap). Both are read and reported by path; the linking stage can decide.

## Budgets and broken input (R12)

| Budget | Behaviour |
|---|---|
| `max_bytes` | A larger file stops with `limit-exceeded: bytes` before parsing |
| `max_depth` | A pre-scan counts nesting outside strings (including TOML 1.0.0 4- and 5-quote multiline closings) and TOML comments: brackets, and in TOML also the dotted segments of table headers and keys, which nest tables just as brackets do. Deeper than the budget, or than `PARSER_DEPTH_CEILING` (64), stops with `limit-exceeded: depth`. The parsers' own limits (JSON 128 levels; `toml` 1.2.3's 80 levels) are never reached, so a deep file is never misreported as malformed |
| `max_nodes` | Each lockfile entry read counts one, including nested v1 entries and Cargo workspace members; each `go.mod` directive; each Python package table; each Pipfile category and entry; each requirements line that is not blank; each YAML node (pnpm, yarn Berry: scalar, mapping or sequence); each yarn v1 line that is not blank or a comment |

**YAML** (pnpm, yarn Berry) is read through `saphyr-parser` events into a tree of text values (Q-E10): `5.4` stays `"5.4"`. Collections nest at most the depth budget (and the ceiling). Anything a lockfile writer never writes is `malformed` at its position, never followed: an anchor, an alias, a tag, a key that is not a scalar, a key twice in one mapping (as `js-yaml`, the writers' parser, refuses it), and in yarn Berry a second document. **yarn v1** is read line by line: a header at column 0 ending in `:`, fields two spaces in; a tab, a field before any entry, an unclosed quote, a version twice or an entry with no version is `malformed`.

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

**Mutation proof.** 66 deliberate bugs, one per rule, budget and parsing corner, each made the test suite fail. The list is `ferrolith-workbench/tools/mutate-deps.mjs`:
- 19 for B-04: npm (8), the shared JSON reader (3), Cargo (1), and the BOM skip, span quotes, depth scans, the depth ceiling and the node and byte budgets (7);
- 47 for B-04c: Go (20), Poetry, uv and PEP 751 (11), Pipfile (5), requirements files (11).

### pnpm and yarn (B-04b, 2026-12-14)

- **Files:** 27 real pnpm and yarn v1 lockfiles, all distinct: 18 `pnpm-lock.yaml` (17 in the 26-repository corpus: Ghost, grafana, keycloak, home-assistant, 3 vscode, 7 next-auth, 3 deno tests; plus a Ghost benchmark copy on the development machine) and 9 yarn v1 `yarn.lock` (2 deno tests, hono and lodash audit checkouts, 5 from Bun's package cache). Every pnpm file is lockfile 9.0; 7 hold two YAML documents.
- **Oracle:** `ferrolith-workbench/tools/deps-oracle-b04b.ts`, written from the pnpm and yarn documentation and run on Bun 1.4.4, whose YAML parser is its own (Zig), not `saphyr`. **Result: the same 20,623 dependencies** (17,764 pnpm, 2,859 yarn v1), file by file; no error on either side.
- **Third-party check:** `bun pm migrate` (Bun's own pnpm and yarn readers, offline) on the 21 files that are not from Bun's cache, each copied alone with its `package.json`: 13 migrated; 8 failed that way (workspaces, and folders that need more of their repository). Every package Bun lists, this crate lists too. This crate lists 43 more: pnpm's env document (16, which Bun does not read), a workspace member's package Bun could not see (1), and lockfile entries Bun re-resolves away (26, above).
- **yarn Berry:** one real file, yarn's own `yarn.lock` (`yarnpkg/berry` at `b2bd5beafa57`, 748 KB, lockfile version 10, SHA-256 `9ed5f223…`), kept outside the repository. Of 1,926 entries, 1,867 resolve to `npm:`, 1 to a git URL, 49 to `workspace:` and 9 to `patch:`; every patched package also has its own entry. fx and the oracle give the **same 1,868 dependencies**, read in 24 ms. `bun pm migrate` was not run: it needs the 49 workspaces' own `package.json` files.
- **Probes:** 8 positive, 3 negative, each read the same by the oracle.
- **Speed** (one release run, development machine): pnpm 6.3 MB in 215 ms, the largest (grafana, 1.06 MB) in 36 ms; yarn v1 784 KB in 12 ms.
- **Mutation proof (`ferrolith-workbench/tools/mutants-b04b.mjs`):** 34 of 35 hand mutants caught; the first run left 6 alive and each got a test or, for a check that repeated another, a simpler rule. The one left is equivalent: an alias cannot reach its arm, since anchors are refused first and the parser refuses an alias to no anchor.

### Go and Python (B-04c)

**Agreement with each ecosystem's own parser.**
- **Corpus:** 20 files from 15 public repositories, each pinned to a commit (`ferrolith-workbench/evidence/2026-12-04-deps-b04c/sources.tsv` lists repository, path, commit and size), plus the one `go.mod` on the development machine:
  - 10 `go.mod`: cloudflare/circl, cloudflare/cfssl, kubernetes, ingress-nginx, age, golang/crypto, smallstep/certificates, vault, etcd, and a test module in rustls-platform-verifier;
  - 3 `uv.lock` (pydantic, fastapi, flask), 1 `poetry.lock` (poetry), 1 `Pipfile.lock` and 1 `pylock.toml` (pipenv);
  - 5 requirements files (home-assistant ×2, pyca/cryptography, certbot, httpx).
- **Oracle:** `ferrolith-workbench/tools/deps-oracle-c.py`, written from each format's documentation and run through each ecosystem's own parser where one exists:
  - `go.mod`: `go mod edit -json` (Go 1.27.4), with replacements applied as the Go reference describes;
  - requirements files: pip 26.2's own line handling (`req_file.preprocess`, `break_args_options`) and its vendored `packaging` requirement parser;
  - TOML lockfiles: Python's `tomllib`; `Pipfile.lock`: Python's `json`.
- **Result:** the **same 3,371 dependencies** (1,130 Go, 2,241 PyPI), line for line, confidence included.
- **Errors:** none on either side; pip's parser refused no line.
- **Go corner cases, checked against Go itself** (`go mod edit -json`, `go list -m`): escapes in quoted strings, raw strings, quotes inside bare words, repeated and conflicting `replace`s, stray parentheses, quoted verbs. Each disagreement found was changed to Go's behaviour and has a hostile test.

**What the files hold.**
- Every `go.mod` declares `go 1.17` or later (one at exactly 1.17, the rest 1.25 to 1.27.4), so all 1,130 Go facts are `proven`. Folder replacements (`./staging/...`) appear in kubernetes, etcd and vault.
- uv: 410 registry, 1 git and 4 editable packages. The editable ones are the projects themselves; 3 of them have no version.

**Speed.** One run of the release build on the development machine:

| Extractor | Files | Bytes | Time |
|---|---|---|---|
| `deps-go` | 10 | 66 KB | 4.6 ms |
| `deps-uv` | 3 | 1.7 MB | 17 ms |
| `deps-requirements` | 5 | 100 KB | 6.3 ms |
| `deps-pylock` | 1 | 295 KB | 3.4 ms |
| `deps-poetry` | 1 | 234 KB | 3.0 ms |
| `deps-pipfile` | 1 | 93 KB | 0.6 ms |

The slowest file was fastapi's `uv.lock`: 791 KB in 7.7 ms.

**Limits of this evidence.** 21 files is a small sample:
- one file each for Poetry, Pipfile and PEP 751;
- no `go.mod` below Go 1.17, so the `inferred` rule rests on its probes and the Go reference.

The corpus run (B-06) widens it.

**Q-E9 (lockfile size).**
- No lockfile here comes near intake's 4 MiB cap; the largest is 1.7 MB. Ghost's `pnpm-lock.yaml`, for a later item, is 1.1 MB.
- Parsing is linear: the npm parser borrows from the file and builds no document tree, only a sorted map of entry positions. At the axios rate a 4 MiB lockfile costs about 30 ms.
- **Proposal:** lockfiles get their own, larger intake cap (32 MiB) when intake gains per-type caps, so a large monorepo lockfile is read rather than skipped `too-large`.
- No sample above 4 MiB was available to test, so the corpus run (B-06) should confirm.

### Audit hardening (A-53, 2026-12-11)

- **Independent oracle (`ferrolith-workbench/tools/oracle-a53.py`):** Python 3.13 (`tomllib`, `json`, `pip._internal.req.req_file`, `packaging.requirements` and `packaging.version`) compared against `fx scan` across `probes/deps/` (32 non-Go lockfiles, 39 dependencies) and all 26 corpus repositories (120 non-Go lockfiles and requirements files, 10,225 dependencies): **0 mismatches** (1 expected malformed fixture in Poetry, `tests/fixtures/invalid_lock/poetry.lock`, refused by both).
- **Corpus regression check:** `github-nodejs-node` (57,254 files, 5,321 facts) is byte-identical (`bff04a4d…`); `github-astral-sh-uv` loses 0 facts and gains 384 facts across 9 nested `test/requirements/compiled/*.txt` files, all matching pip's parser.
- **Mutation proof (`ferrolith-workbench/tools/mutate-deps-a53.mjs`):** 37 of 37 mutants covering every new A-53 branch and condition are caught.
- **Not verified:** one-line non-empty Go blocks (`replace ( example.com/a => ./local )`) are refused as malformed per the `go.dev/ref/mod` EBNF (`"(" newline { ReplaceSpec } ")" newline`); whether Go's `modfile` parser accepts them was not checked because no Go toolchain is installed on this machine.

**Reproduce:**

```sh
# A list of lockfile paths, one per line (C:/... form on Windows), then:
FX_DEPS_FILES=files.txt FX_DEPS_DUMP=fx-deps.tsv \
  cargo test -p fx-deps --release --test measure -- --ignored --nocapture
# npm and Cargo (the B-04 oracle writes no confidence column):
node deps-oracle.mjs files.txt oracle.tsv
diff <(cut -f1-4 fx-deps.tsv | sort) <(sort oracle.tsv)
# Go and Python (needs Go and Python 3.11+ with pip):
python -I deps-oracle-c.py files.txt oracle-c.tsv path/to/go.exe
diff <(sort fx-deps.tsv) <(sort oracle-c.tsv)
```
