# Contributing

Start with [AGENTS.md](AGENTS.md): it holds the rules for every change, by people and by agents alike. Work is planned in [docs/QUEUE.md](docs/QUEUE.md), and the state of each track is in [STATUS.md](STATUS.md).

## How a change lands

- **One queue item per pull request.** Claim a row by pushing its branch, and mark the row `done #N` in the same PR.
- **Tests must be able to fail.** A fix comes with a test that fails without it. Measured numbers come from a run, never typed by hand.
- **Before you push:** `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. CI also runs the queue, docs and public checks under `.github/scripts/`.
- **Docs follow the engine.** If a PR changes what the engine can do, or where it has run, update README's "What works today" and STATUS ([docs/PR-REVIEW.md](docs/PR-REVIEW.md)).
- **Credit with GitHub's no-reply address** (`ID+login@users.noreply.github.com`), never a personal e-mail. The `public-check` step refuses personal addresses and local user paths in tracked files.

## Licence

Ferrolith is licensed under [Apache-2.0](LICENSE). Contributions are accepted under the same licence.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) explains.
