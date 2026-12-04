//! Configuration extractors (ARCHITECTURE §3, QUEUE B-02a): the TLS settings
//! of server configurations, read from the file's bytes alone (ADR-0004).
//!
//! | Extractor | Files | Reads |
//! |---|---|---|
//! | [`NginxConf`] (`config-nginx`) | `*.conf`, `nginx.conf*` with an nginx TLS directive | `ssl_ecdh_curve`, `ssl_conf_command` `Groups`, `Curves`, `Ciphersuites`; every other TLS directive is listed or named in [`nginx::NOT_ALGORITHMS`] |
//!
//! **Facts.** A group, curve or TLS 1.3 suite is a `crypto-use` fact with its
//! registry id, its `position` in the list (X20: the first is preferred, the
//! rest only advertised) and the `name` as written; confidence `proven`. A
//! TLS directive whose value is not one registry algorithm yet (protocol
//! versions and cipher strings until their kind lands, Q-E30; `auto`; a
//! variable; an unknown name) is a `crypto-use` with an unresolved algorithm
//! and the directive as `symbol` (Q-E31), so nothing is silent (R2).
//!
//! **Budgets** (R12): `max_bytes` before parsing, `max_depth` block nesting,
//! `max_nodes` statements. Includes are never followed (R11).

pub mod apache;
mod common;
pub mod haproxy;
pub mod nginx;
mod tls;
mod values;

pub use apache::ApacheConf;
pub use haproxy::HaproxyCfg;
pub use nginx::NginxConf;

use fx_core::Extractor;

/// Every extractor in this crate, in a fixed order.
pub static EXTRACTORS: &[&dyn Extractor] = &[&NginxConf, &ApacheConf, &HaproxyCfg];
