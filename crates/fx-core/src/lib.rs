//! Ferrolith's shared contract.
//!
//! Every type that crosses a crate boundary lives here (ARCHITECTURE §3):
//! ids, facts, findings, evidence, pack records, the skip ledger and the
//! [`Extractor`] trait.
//! Changing this crate changes the contract. That needs its own PR, reviewed
//! by both tracks (R25). [ADR-0007] covers ids, spans and the schema policy.
//!
//! [ADR-0007]: https://github.com/LegacyExodus/ferrolith/blob/main/docs/adr/0007-ids-spans-and-schemas.md
#![deny(clippy::float_arithmetic)]

#[macro_use]
mod macros;

mod algo;
mod confidence;
mod document;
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
pub use document::{DocumentCounts, DocumentHead, FindingsDocument, NotJudged, PackRef, RuleCounts, Unsure};
pub use error::ContractError;
pub use extract::{DraftStep, ExtractError, Extractor, FactDraft, FactSink, FileInput, LimitKind, Limits};
pub use fact::{
    BasicConstraints, CertFormat, Certificate, CryptoUse, Dependency, Ecosystem, Fact, ParamValue, PathClass, Payload,
    ProtocolSetting, ProtocolVersion, Resolved, Role, Setting, Step, UsageContext, Via,
};
pub use finding::{Compliance, Evidence, Finding, FindingDraft, Route, Severity};
pub use hash::{Digest256, FactId, FindingId, sha256};
pub use name::{
    AlgorithmId, ClauseId, ExtractorId, PackId, PackageName, PackageVersion, ParamName, ParamText, ProfileId,
    ProviderId, RuleId, StepId, Symbol, Text, Timestamp,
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
pub const SCHEMA_VERSION: &str = "1.3";

/// The `schema_version` field. It always writes [`SCHEMA_VERSION`].
///
/// It reads every minor version of its own major up to its own (Q-E13). A
/// minor version only adds, so an older record is a valid current one, and a
/// fact keeps its id because the id names the major only (ADR-0007 §6). A
/// newer minor could hold kinds or fields this build does not know, and
/// another major means a different contract, so both are refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion;

impl SchemaVersion {
    /// Whether this build reads records written with version `v`.
    #[must_use]
    pub fn reads(v: &str) -> bool {
        match (major_minor(v), major_minor(SCHEMA_VERSION)) {
            (Some((major, minor)), Some((own_major, own_minor))) => major == own_major && minor <= own_minor,
            _ => false,
        }
    }
}

/// `MAJOR.MINOR` in ASCII digits, without a sign, spaces or leading zeros.
fn major_minor(v: &str) -> Option<(u64, u64)> {
    let number = |s: &str| {
        // `parse` alone would take a leading `+`; an empty part fails `parse`.
        let canonical = s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
        canonical.then(|| s.parse::<u64>().ok()).flatten()
    };
    let (major, minor) = v.split_once('.')?;
    Some((number(major)?, number(minor)?))
}

impl Serialize for SchemaVersion {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(SCHEMA_VERSION)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = String::deserialize(d)?;
        if Self::reads(&v) {
            Ok(SchemaVersion)
        } else {
            Err(serde::de::Error::custom(format!(
                "schema_version {v:?} is not supported; this build reads {SCHEMA_VERSION:?} and the earlier minor versions of its major"
            )))
        }
    }
}
