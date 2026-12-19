# CI/CD

GitHub Actions. Every gate in [HARNESS.md](HARNESS.md) has a job here. Action versions are pinned by commit SHA; tools in `**[K]**` are to verify when the workflows are written.

---

## 1. Workflows

| File | Trigger | Jobs |
|---|---|---|
| `ci.yml` | Pull request, push to `main` | `fmt`, `clippy`, `test` (Linux, Windows, macOS), `probes`, `corpus-small`, `finding-diff`, `determinism`, `scale-pr`, `hostile-repos`, `schemas`, `docs-numbers`, `no-exec-no-net`, `deny`, `osv-scanner`, `golden-ids`, `queue` |
| `nightly.yml` | Schedule (daily) | `corpus-full`, `scale-nightly` (50k synthetic plus Ghost), `fuzz` (10 minutes per target), `heldout-full`, `oracle` (v0.2) |
| `weekly.yml` | Schedule (weekly) | `mutants` (`cargo-mutants` **[K]**), `deps-outdated` report |
| `codeql.yml` | PR, schedule | CodeQL for Rust **[K: confirm language support]** and Actions. **Paid on private repos [K]:** enabled when the repo goes public or Code Security is licensed |
| `dependency-review.yml` | PR | Dependency Review (licences, advisories). **Paid on private repos [K]:** until then `osv-scanner` and `cargo-deny` (which reads the RustSec advisory database) cover dependencies |
| `release.yml` | Tag `v*`; PRs that change the release files (no draft) | Builds for 3 OSes, checksums, our own SBOM and CBOM, licence notices, attestations when the repository is public, draft GitHub release (published only by the owner). §6 |

---

## 2. Required checks on `main`

`fmt`, `clippy (ubuntu-latest)`, `clippy (windows-latest)`, `test (ubuntu-latest)`, `test (windows-latest)`, `test (macos-latest)`, `probes`, `corpus-small`, `finding-diff`, `determinism`, `scale-pr`, `hostile-repos`, `schemas`, `docs-numbers`, `no-exec-no-net`, `deny`, `osv-scanner`, `queue`. Add `dependency-review` and `codeql` the day the repo goes public (or Code Security is licensed).

**Live now (W0-3, W0-10):** `fmt`, `clippy` (Linux and Windows), `test` (3 OSes), `golden-ids` (an independent Node implementation of the ADR-0007 id recipe must print the values `determinism.rs` pins), `queue` (`.github/scripts/queue-check.mjs`: no queue row blocked on a done item or a decided question, none ready while it needs open work, every blocked row naming all its open needs, and every row as wide as its table; audit AB-05; and `.github/scripts/docs-check.mjs`: README's "What works today" has one row per workspace crate, marked as on `main`, A-33), `deny`, `osv-scanner`, `determinism` (A-07; not yet in the ruleset). The others are required on `main`; `queue` since 2026-12-04 (the owner delegated it: it runs on every pull request in about five seconds, with no path filter, so it cannot block a pull request that never runs it). A job is added by the queue item that first gives it something to check (R28); until then it is not a required check. The hostile-repo suite (`crates/fx-intake/tests/hostile.rs`) runs inside `test` on all three OSes rather than in its own job. `cargo-deny`'s advisories check reads the RustSec database, so there is no separate `audit` job. A ruleset names each matrix check exactly as GitHub reports it, such as `clippy (windows-latest)`: a required name that no job reports blocks every PR. So the ruleset (W0-4) is set only after W0-10 merges, once the matrix names are final.

**Minutes [E]:** private repositories bill macOS minutes at 10× and Windows at 2×. If the monthly allowance runs short, move `test (macos)` to pushes on `main` and the nightly run, and keep Linux and Windows on every PR.

**Branch ruleset for `main`** (live since 2026-12-03, ruleset `main`, W0-4). Nobody bypasses it, admins included.
- Every change goes through a PR.
- 0 approvals while one person has write access, because GitHub never lets an author approve their own PR. When the partner joins, raise this to 1 and add CODEOWNERS for core paths. Until then one account is every gate: lesson M6, an open gap. Stale approvals are dismissed on new commits.
- The live checks above are required, by the exact names GitHub reports, and only from GitHub Actions. A branch need not be up to date with `main` before merging.
- No force-push, no deletion.
- **Merging:** use a merge commit for stacked PRs, because squashing makes the next PR in the stack conflict. Squash is fine for a single PR. Linear history is not required.

---

## 3. Key jobs in detail

| Job | What it does | Fails when |
|---|---|---|
| `probes` | Runs every probe pair; checks every rule has at least one positive and one negative probe | Any probe fails; a rule lacks a pair |
| `corpus-small` + `finding-diff` | Builds base and head; runs both on the small corpus; diffs findings | Any lost finding without the owner's `findings-lost-explained` label; gains are listed in the job summary |
| `determinism` | Each `test` job scans this repository's tracked files, every probe included, four ways with the `fx` it built: one thread; every core; every core with another time zone, locale and working folder; and every text file rewritten with CRLF. This job then compares the digests of the three platforms ([determinism.mjs](../.github/scripts/determinism.mjs)) | Any output byte differs (the manifest's `environment` block excluded), or a platform's result is missing |
| `scale-pr` | Release binary on 10k synthetic files as a child process; OS peak RSS and time; compares to `main`'s last run | Over budget, or slope above 2× from 10k to 50k (nightly) |
| `hostile-repos` | Symlink loops, junctions, case collisions, NFD names, huge files, deep trees, bad ignore files, parser bombs | A crash, hang, unlisted skip, or a write outside the output folder |
| `no-exec-no-net` | Searches engine crates for process and socket APIs outside the allow-list; on Linux runs a scan under a network-deny namespace | Any match or network attempt |
| `docs-numbers` | Regenerates `docs/numbers.json`; checks README and docs reference it, with no hand-typed measured numbers | A drift |
| `deny` | `cargo-deny` (licences, bans, duplicate versions, sources, RustSec advisories and yanked crates); config in `deny.toml` | Any violation |

---

## 4. Security of CI itself

- `permissions: contents: read` for the whole workflow (`ci.yml`); a job that needs more asks for it.
- Never `pull_request_target` with a checkout of PR code.
- No secrets in PR jobs. The held-out repository is read through a read-only deploy key, only on `push` and scheduled runs and on PRs from branches in this repository (never forks).
- Third-party actions pinned by SHA; Dependabot keeps them current.
- Tools that `taiki-e/install-action` installs are pinned by version (`cargo-deny@0.22.3`, `osv-scanner@2.7.1`). Dependabot does not see these pins: bump them by hand.
- Corpus fetching runs in its own setup job with network access. The engine job runs without network (Linux) and reads the cache only.

---

## 5. Caching and speed

- `Swatinem/rust-cache` **[K]** for builds; the corpus cache is keyed by `corpus/manifest.toml`'s hash.
- PR jobs stay under about 15 minutes end to end. Heavy work moves to the nightly run.
- CI runners have no GPU and vary in speed. Scale budgets compare against `main`'s recent runs on the same runner type, with one retry for timing.

---

## 6. Release (CD)

1. The owner decides to release. Version bump PR: `CHANGELOG.md` and **`RULES-CHANGELOG.md`** (every rule added, changed or retired, with the effect on finding ids).
2. Tag `vX.Y.Z` on `main` → `release.yml` runs every check of `ci.yml`, builds, and creates a **draft** release. It refuses a tag that is not on `main` or differs from `Cargo.toml`'s version, and a version with no text in `CHANGELOG.md`.
   - **Targets:** Linux x86-64 and ARM64 (static, musl), Windows x86-64 (static C runtime), macOS on Apple silicon. Intel Macs: not built.
   - **Each binary** must link nothing beyond the operating system, name no path of the build machine, and pass the `determinism` scans. The four must give the same bytes as each other.
   - **D10:** the Linux binary is built a second time in another folder, and must be identical. The other targets are not compared yet.
   - **Each archive** holds `fx`, the licence, and the licence texts of every crate linked into it ([release-files.mjs](../.github/scripts/release-files.mjs)). The build fails when a crate has none.
   - **SBOM:** CycloneDX 1.7, one per target, of exactly the linked crates. **CBOM:** `fx` on its own shipped sources. It names the cryptographic libraries only: Rust source is not read yet.
   - **Attestations** need a public repository on the current GitHub plan. The draft's notes say when there are none.
   - **No release tool:** `cargo-dist` was planned. A workflow and one script do the work, with no third-party tool in the release path.
3. The owner checks the draft (install test on a clean Windows machine; `fx --version`; a sample scan) and publishes it.
4. Later: crates.io, Homebrew, `winget`. Each needs the owner's go-ahead the first time.

**Website** (separate repo `ferrolith-web`): the build and Playwright suite run on each PR. Deploy to Cloudflare Pages from `main` only after the owner approves the change.

---

## 7. Toolchain

- `rust-toolchain.toml` pins the stable version; MSRV is set in `Cargo.toml`.
- `Cargo.lock` is committed; every build uses `--locked`.
- Release builds use `--remap-path-prefix` and fixed build metadata, so two builds compare equal (D10).
