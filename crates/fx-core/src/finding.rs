//! Findings: facts judged against a requirement (ARCHITECTURE §4).

use crate::hash::Preimage;
use crate::{
    ClauseId, Confidence, ContractError, FactId, FindingId, PathClass, ProfileId, RelPath, RuleId, SchemaVersion, Span,
    Step, UnresolvedReason,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const FINDING_DOMAIN: &str = "ferrolith/finding-id/v1";

kebab_enum! {
    /// Where the code stands against the clause.
    pub enum Compliance {
        /// Breaks the clause now.
        NonCompliant => "non-compliant",
        /// Allowed for now; a dated milestone will make it non-compliant.
        Interim => "interim",
        /// Meets the clause.
        Compliant => "compliant",
        /// The clause does not apply here.
        NotApplicable => "not-applicable",
    }
}

kebab_enum! {
    /// Severity under one profile.
    pub enum Severity {
        /// Critical.
        Critical => "critical",
        /// High.
        High => "high",
        /// Medium.
        Medium => "medium",
        /// Low.
        Low => "low",
        /// Information only.
        Info => "info",
    }
}

/// Who can fix it. `source-change` and `provider-update` need proven facts;
/// `network-policy` needs IaC proof of where TLS ends (critique C6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", try_from = "RouteWire")]
pub enum Route {
    /// Network policy is enough, for example a PQ-terminating proxy.
    NetworkPolicy,
    /// The code or configuration must change.
    SourceChange,
    /// A library, provider or vendor must ship support first.
    ProviderUpdate,
    /// Hardware must be replaced.
    HardwareRefresh,
    /// Not known, with the reason.
    Unknown {
        /// Why.
        reason: UnresolvedReason,
    },
}

/// The strict reading form of [`Route`] (see `ConfidenceWire` for why).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteWire {
    kind: RouteKind,
    #[serde(default)]
    reason: Option<UnresolvedReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RouteKind {
    NetworkPolicy,
    SourceChange,
    ProviderUpdate,
    HardwareRefresh,
    Unknown,
}

impl TryFrom<RouteWire> for Route {
    type Error = &'static str;

    fn try_from(w: RouteWire) -> Result<Self, Self::Error> {
        match (w.kind, w.reason) {
            (RouteKind::Unknown, Some(reason)) => Ok(Route::Unknown { reason }),
            (RouteKind::Unknown, None) => Err("an unknown route needs a reason"),
            (_, Some(_)) => Err("only an unknown route has a reason"),
            (RouteKind::NetworkPolicy, None) => Ok(Route::NetworkPolicy),
            (RouteKind::SourceChange, None) => Ok(Route::SourceChange),
            (RouteKind::ProviderUpdate, None) => Ok(Route::ProviderUpdate),
            (RouteKind::HardwareRefresh, None) => Ok(Route::HardwareRefresh),
        }
    }
}

/// What a finding rests on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// The facts, sorted and unique; at least one.
    pub facts: Vec<FactId>,
    /// From facts to verdict (ADR-0001). Complete for every `proven` finding.
    pub derivation: Vec<Step>,
}

/// A finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Always [`crate::SCHEMA_VERSION`].
    pub schema_version: SchemaVersion,
    /// SHA-256/128 over the rule and the sorted fact ids.
    pub id: FindingId,
    /// The rule that judged.
    pub rule: RuleId,
    /// The clauses it cites, sorted and unique; at least one.
    pub requirement: Vec<ClauseId>,
    /// Primary location, copied from the main fact so reports can stream.
    pub file: RelPath,
    /// Primary span.
    pub span: Span,
    /// Primary path class (R5).
    pub path_class: PathClass,
    /// What it rests on.
    pub evidence: Evidence,
    /// How sure we are of the verdict.
    pub confidence: Confidence,
    /// The verdict.
    pub compliance: Compliance,
    /// Who can fix it.
    pub route: Route,
    /// Severity per profile; at least one.
    pub severity_by_profile: BTreeMap<ProfileId, Severity>,
    /// Priority score, 0 to 1000. Integers only (D7).
    pub score_permille: u32,
}

/// Everything in a [`Finding`] except its id and version.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(missing_docs, reason = "each field is documented on `Finding`")]
pub struct FindingDraft {
    pub rule: RuleId,
    pub requirement: Vec<ClauseId>,
    pub file: RelPath,
    pub span: Span,
    pub path_class: PathClass,
    pub evidence: Evidence,
    pub confidence: Confidence,
    pub compliance: Compliance,
    pub route: Route,
    pub severity_by_profile: BTreeMap<ProfileId, Severity>,
    pub score_permille: u32,
}

impl Finding {
    /// The id over the rule and the fact ids, which must be sorted and unique.
    pub fn compute_id(rule: &RuleId, sorted_facts: &[FactId]) -> FindingId {
        let facts: Vec<u8> = sorted_facts.iter().flat_map(|f| f.as_bytes().iter().copied()).collect();
        let mut p = Preimage::default();
        p.field(1, rule.as_str().as_bytes()).field(2, &facts);
        FindingId::from_bytes(p.id(FINDING_DOMAIN))
    }

    /// Sorts and de-duplicates the lists, computes the id, then checks everything.
    pub fn from_draft(mut d: FindingDraft) -> Result<Self, ContractError> {
        d.requirement.sort();
        d.requirement.dedup();
        d.evidence.facts.sort();
        d.evidence.facts.dedup();
        let f = Finding {
            schema_version: SchemaVersion,
            id: Self::compute_id(&d.rule, &d.evidence.facts),
            rule: d.rule,
            requirement: d.requirement,
            file: d.file,
            span: d.span,
            path_class: d.path_class,
            evidence: d.evidence,
            confidence: d.confidence,
            compliance: d.compliance,
            route: d.route,
            severity_by_profile: d.severity_by_profile,
            score_permille: d.score_permille,
        };
        f.check()?;
        Ok(f)
    }

    /// Checks every invariant, including that the id matches the content.
    pub fn check(&self) -> Result<(), ContractError> {
        let err = |p: &str| Err(ContractError::new("Finding", p));
        if !is_sorted_unique(&self.requirement) {
            return err("requirement must be non-empty, sorted and unique");
        }
        if !is_sorted_unique(&self.evidence.facts) {
            return err("evidence.facts must be non-empty, sorted and unique");
        }
        if self.severity_by_profile.is_empty() {
            return err("severity_by_profile needs at least one profile");
        }
        if self.score_permille > 1000 {
            return err("score_permille must be 0..=1000");
        }
        self.span.check()?;
        for step in &self.evidence.derivation {
            step.check()?;
        }
        if Self::compute_id(&self.rule, &self.evidence.facts) != self.id {
            return err("id does not match rule and facts");
        }
        Ok(())
    }
}

pub(crate) fn is_sorted_unique<T: Ord>(v: &[T]) -> bool {
    !v.is_empty() && v.windows(2).all(|w| w[0] < w[1])
}
