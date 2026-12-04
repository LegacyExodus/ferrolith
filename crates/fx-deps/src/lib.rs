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
//! | [`CargoLock`] (`deps-cargo`) | `Cargo.lock` | every `[[package]]` with a `source` |
//!
//! **First-party code is not a dependency.** The root project, workspace
//! members, workspace links and local `file:` or path packages are skipped by
//! rule, and each rule has a negative probe in `probes/deps/neg/`.
//!
//! **Facts.** Confidence is `proven`: the fact restates a structural record
//! of the file, and every rule has positive and negative probes (R1). How a
//! version is used is not in a lockfile, so the context is unresolved with
//! reason `no-context-signal` (ADR-0006).
//!
//! **Budgets** (R12). Each extractor refuses a file over `max_bytes`, any
//! bracket nesting deeper than `max_depth` (and never deeper than
//! [`PARSER_DEPTH_CEILING`]), and more than `max_nodes` lockfile entries. It
//! returns [`fx_core::ExtractError::LimitExceeded`] rather than skipping
//! silently. Text that does not parse, and an entry that breaks the format,
//! return [`fx_core::ExtractError::Malformed`] with the byte offset.
//!
//! See the crate README for the full rules, what is not read yet, and the
//! measurements behind the size budget (Q-E9).

mod cargo;
mod common;
mod npm;

pub use cargo::CargoLock;
pub use npm::NpmLock;

/// The deepest bracket nesting a lockfile may have, whatever the budget says.
///
/// The JSON parser stops at 128 levels with an error that is not a budget
/// error, so the pre-scan stops well before it and reports a depth limit
/// instead. The deepest of 599 real lockfiles measured nests 8 levels
/// (crate README).
pub const PARSER_DEPTH_CEILING: u32 = 100;
