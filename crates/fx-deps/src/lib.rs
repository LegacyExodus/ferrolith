//! Lockfile extractors (ARCHITECTURE §3, QUEUE B-04).
//!
//! A lockfile pins the exact version of every package a project installs.
//! These extractors read those pins from the file's bytes alone: no network,
//! no package manager, no registry lookups (ADR-0004). Each pin becomes one
//! `dependency` fact with the ecosystem, the package name and the exact
//! version as written.
//!
//! | Extractor | Files | Reads |
//! |---|---|---|
//! | [`NpmLock`] (`deps-npm`) | `package-lock.json`, `npm-shrinkwrap.json` | v2 and v3: the `node_modules/` keys of `packages`; v1: the nested `dependencies` |
//! | [`PnpmLock`] (`deps-pnpm`) | `pnpm-lock.yaml` | every `packages` key, in every YAML document |
//! | [`YarnLock`] (`deps-yarn`) | `yarn.lock` | v1 and Berry: every entry not from a local folder or workspace |
//! | [`CargoLock`] (`deps-cargo`) | `Cargo.lock` | every `[[package]]` with a `source` |
//! | [`GoMod`] (`deps-go`) | `go.mod` | every `require`, through its `replace` |
//! | [`PoetryLock`] (`deps-poetry`) | `poetry.lock` | every `[[package]]` not from a directory |
//! | [`UvLock`] (`deps-uv`) | `uv.lock` | every `[[package]]` from a registry, git, URL or archive |
//! | [`PylockToml`] (`deps-pylock`) | `pylock.toml`, `pylock.<name>.toml` | every `[[packages]]` with a version, not from a directory |
//! | [`PipfileLock`] (`deps-pipfile`) | `Pipfile.lock` | every category's `==` pins |
//! | [`Requirements`] (`deps-requirements`) | `requirements*.txt`, `requirements/**/*.txt` | exact `==` and `===` PEP 440 pins only |
//!
//! [`EXTRACTORS`] lists them all; no two accept the same file.
//!
//! **First-party code is not a dependency** (A-9). The root project,
//! workspace members and links, and packages from a local folder (npm
//! `file:`, a Cargo path crate, a Go `replace` by a folder, a Python
//! directory or editable source tree) are skipped by rule, and each rule has
//! a negative probe in `probes/deps/neg/`. A local archive (a wheel or sdist
//! file) is someone else's package and stays a dependency.
//!
//! **Facts.** Confidence is `proven`: the fact restates a structural record
//! of the file, and every rule has positive and negative probes (R1). The
//! one exception is a `go.mod` older than Go 1.17, whose requirements are
//! minimums another module may raise: `inferred` (A-10). How a
//! version is used is not in a lockfile, so the context is unresolved with
//! reason `no-context-signal` (ADR-0006).
//!
//! **Budgets** (R12). Each extractor refuses a file over `max_bytes`, any
//! nesting deeper than `max_depth` (brackets, and TOML's dotted headers and keys) (and never deeper than
//! [`PARSER_DEPTH_CEILING`]), and more than `max_nodes` lockfile entries. It
//! returns [`fx_core::ExtractError::LimitExceeded`] rather than skipping
//! silently. Text that does not parse, and an entry that breaks the format,
//! return [`fx_core::ExtractError::Malformed`] with the byte offset.
//!
//! See the crate README for the full rules, what is not read yet, and the
//! measurements behind the size budget (Q-E9).

mod cargo;
mod common;
mod go;
mod json;
mod npm;
mod pipfile;
mod pnpm;
mod python;
pub mod readiness;
mod requirements;
mod yaml;
mod yarn;

pub use cargo::CargoLock;
pub use go::GoMod;
pub use npm::NpmLock;
pub use pipfile::PipfileLock;
pub use pnpm::PnpmLock;
pub use python::{PoetryLock, PylockToml, UvLock};
pub use requirements::Requirements;
pub use yarn::YarnLock;

use fx_core::Extractor;

/// Every extractor in this crate, in a fixed order.
pub static EXTRACTORS: &[&dyn Extractor] = &[
    &NpmLock,
    &CargoLock,
    &GoMod,
    &PoetryLock,
    &UvLock,
    &PylockToml,
    &PipfileLock,
    &Requirements,
    &PnpmLock,
    &YarnLock,
];

/// The deepest bracket or dotted-key nesting a lockfile may have, whatever
/// the budget says.
///
/// The `toml` parser (`toml` 1.2.3, `src/de/parser/mod.rs:71`) stops at 80
/// levels and `serde_json` stops at 128 levels, both with a parse error rather
/// than a budget error. Stopping at 64 guarantees every deep lockfile hits
/// [`fx_core::LimitKind::Depth`] before either parser's internal limit. The
/// deepest of 599 real lockfiles measured nests 8 levels (crate README).
pub const PARSER_DEPTH_CEILING: u32 = 64;
