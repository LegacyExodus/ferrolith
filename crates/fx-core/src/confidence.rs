//! Confidence states (ADR-0001).

use serde::{Deserialize, Serialize};

/// How sure we are. Every fact, every resolved field and every finding has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", try_from = "ConfidenceWire")]
pub enum Confidence {
    /// A rule whose positive and negative probes pass, with a complete derivation (R1).
    Proven,
    /// Likely, from a documented heuristic or a second, independent signal.
    Inferred,
    /// One of several possibilities; each alternative is its own fact.
    Candidate,
    /// Unknown, with a machine-readable reason. Never dropped (R2, R3).
    Unresolved {
        /// Why.
        reason: UnresolvedReason,
    },
    /// Seen at runtime by the oracle (v0.2). Raises confidence; never hides a static fact.
    Observed,
}

impl Confidence {
    /// Whether this is [`Confidence::Unresolved`].
    pub const fn is_unresolved(&self) -> bool {
        matches!(self, Confidence::Unresolved { .. })
    }
}

/// The strict reading form. serde ignores unknown fields on unit variants of
/// an internally tagged enum, even with `deny_unknown_fields`; reading through
/// this struct refuses them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfidenceWire {
    state: State,
    #[serde(default)]
    reason: Option<UnresolvedReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum State {
    Proven,
    Inferred,
    Candidate,
    Unresolved,
    Observed,
}

impl TryFrom<ConfidenceWire> for Confidence {
    type Error = &'static str;

    fn try_from(w: ConfidenceWire) -> Result<Self, Self::Error> {
        match (w.state, w.reason) {
            (State::Unresolved, Some(reason)) => Ok(Confidence::Unresolved { reason }),
            (State::Unresolved, None) => Err("an unresolved confidence needs a reason"),
            (_, Some(_)) => Err("only an unresolved confidence has a reason"),
            (State::Proven, None) => Ok(Confidence::Proven),
            (State::Inferred, None) => Ok(Confidence::Inferred),
            (State::Candidate, None) => Ok(Confidence::Candidate),
            (State::Observed, None) => Ok(Confidence::Observed),
        }
    }
}

kebab_enum! {
    /// Why a value is unresolved. New reasons are additive (minor version).
    pub enum UnresolvedReason {
        /// Computed at runtime; not readable from the bytes.
        DynamicValue => "dynamic-value",
        /// An import or alias we cannot resolve. Never "external" (R3, AUD-01).
        UnresolvedImport => "unresolved-import",
        /// Comes from configuration, an environment variable or a flag we cannot see.
        ConfigIndirection => "config-indirection",
        /// More than one value fits and the extractor cannot choose.
        Ambiguous => "ambiguous",
        /// A byte, depth or node budget stopped the extractor (R12).
        LimitExceeded => "limit-exceeded",
        /// The bytes do not parse.
        ParseError => "parse-error",
        /// The syntax is valid but the extractor does not handle it yet.
        UnsupportedSyntax => "unsupported-syntax",
        /// Encrypted material we do not open (R13).
        Encrypted => "encrypted",
        /// An OID that is not in the vocabulary.
        UnknownOid => "unknown-oid",
        /// Nothing in the bytes says which protocol uses it (ADR-0006).
        NoContextSignal => "no-context-signal",
        /// A route needs deployment evidence (IaC) the repository does not hold.
        NoDeploymentEvidence => "no-deployment-evidence",
        /// A route needs a proven fact and this one is not.
        NotProven => "not-proven",
    }
}
