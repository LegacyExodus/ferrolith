# Contributing

Start with [AGENTS.md](AGENTS.md): it holds the rules for every change, by people and by agents alike. Work is planned in [docs/QUEUE.md](docs/QUEUE.md), and the state of each track is in [STATUS.md](STATUS.md).

## How a change lands

- **One queue item per pull request.** Claim a row by pushing its branch, and mark the row `done #N` in the same PR.
- **Tests must be able to fail.** A fix comes with a test that fails without it. Measured numbers come from a run, never typed by hand.
- **Before you push:** `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. CI also runs the queue, docs and public checks under `.github/scripts/`.
- **Docs follow the engine.** If a PR changes what the engine can do, or where it has run, update README's "What works today" and STATUS ([docs/PR-REVIEW.md](docs/PR-REVIEW.md)).
- **Credit with GitHub's no-reply address** (`ID+login@users.noreply.github.com`), never a personal e-mail. The `public-check` step refuses personal addresses and local user paths in tracked files.

## Dependencies

Every dependency is code that ships with Ferrolith, so each one must earn its place.

- **crates.io only.** `deny.toml` rejects other registries, git sources, yanked crates, wildcard versions, and licences other than Apache-2.0, MIT, Unicode-3.0 and Zlib. CI also checks RustSec advisories and runs osv-scanner.
- **A new dependency or tool needs a reason in its PR:** what it does that the standard library or an existing dependency cannot, who maintains it and how it is released, and what it pulls in (`cargo tree -i <crate>`). Prefer established, maintained crates with few dependencies, and enable only the features you use.
- **Updates:** a Dependabot bump of the engine's dependencies merges once its release notes are read and CI is green. Manifests under `probes/` are test inputs, pinned on purpose, and Dependabot ignores them.

## Licence

Ferrolith is licensed under [Apache-2.0](LICENSE). Contributions are accepted under the same licence.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) explains.
