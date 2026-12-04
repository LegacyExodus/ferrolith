//! Ferrolith's shared contract.
//!
//! Every type that crosses a crate boundary lives here (ARCHITECTURE §3):
//! ids, facts, findings, evidence, pack records, the skip ledger and the
//! [`Extractor`] trait.
//! Changing this crate changes the contract. That needs its own PR, reviewed
//! by both tracks (R25). [ADR-0007] covers ids, spans and the schema policy.
//!
//! [ADR-0007]: https://github.com/raitaskeen/ferrolith/blob/main/docs/adr/0007-ids-spans-and-schemas.md
#![deny(clippy::float_arithmetic)]

#[macro_use]
mod macros;

mod algo;
mod confidence;
mod error;
mod extract;
mod fact;
mod finding;
mod hash;
mod name;
mod pack;
mod path;
pub mod schema;
mod skip;
mod span;

pub use algo::{ALGORITHMS, Algorithm};
pub use confidence::{Confidence, UnresolvedReason};
pub use error::ContractError;
pub use extract::{DraftStep, ExtractError, Extractor, FactDraft, FactSink, FileInput, LimitKind, Limits};
pub use fact::{
    BasicConstraints, CertFormat, Certificate, CryptoUse, Dependency, Ecosystem, Fact, ParamValue, PathClass, Payload,
    ProtocolSetting, ProtocolVersion, Resolved, Role, Setting, Step, UsageContext, Via,
};
pub use finding::{Compliance, Evidence, Finding, FindingDraft, Route, Severity};
pub use hash::{Digest256, FactId, FindingId, sha256};
pub use name::{
    AlgorithmId, ClauseId, ExtractorId, PackageName, PackageVersion, ParamName, ParamText, ProfileId, ProviderId,
    RuleId, StepId, Symbol, Text, Timestamp,
};
pub use pack::{AppliesTo, BitsRange, Date, Effect, Milestone, PackRecord, PackVersion, Reviewer, SourceRef};
pub use path::RelPath;
pub use skip::{Outcome, SkipReason, SkipRecord};
pub use span::{ByteRange, LineIndex, LineRange, Pos, Span, lf_view};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The version of every schema in this crate, written into every record.
///
/// An additive change (a new optional field or a new enum value) bumps the
/// minor number. Anything else bumps the major number (ADR-0007).
pub const SCHEMA_VERSION: &str = "1.1";

/// The `schema_version` field. It always writes [`SCHEMA_VERSION`] and refuses
/// to read any other version, so old and new records are never mixed silently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion;

impl Serialize for SchemaVersion {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(SCHEMA_VERSION)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = String::deserialize(d)?;
        if v == SCHEMA_VERSION {
            Ok(SchemaVersion)
        } else {
            Err(serde::de::Error::custom(format!(
                "schema_version {v:?} is not supported; this build reads {SCHEMA_VERSION:?}"
            )))
        }
    }
}
