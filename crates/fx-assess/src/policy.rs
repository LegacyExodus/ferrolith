//! Severity and score weights: the owner's policy, in one table (ADR-0009 §7,
//! Q-E14). Integers only (D7).

use crate::Rule;
use fx_core::{Compliance, Confidence, PathClass, Severity};

/// The severity of a rule's findings, under every profile.
pub(crate) const fn severity(rule: Rule) -> Severity {
    match rule {
        Rule::CnsaAlgNotApproved
        | Rule::AlgTransition
        | Rule::WeakGroupsOffered
        | Rule::CertAlgNotApproved
        | Rule::RootBaseBelow3kP384
        | Rule::TlsPqOff => Severity::High,
        Rule::TlsVersionBelow13 | Rule::HybridNotRfc10024 | Rule::TrustAnchorStale => Severity::Medium,
    }
}

/// How sure a verdict is, from weakest to strongest. Observed counts as
/// proven: it raises confidence and never hides a static fact (ADR-0001).
pub(crate) const fn rank(c: &Confidence) -> u8 {
    match c {
        Confidence::Unresolved { .. } => 0,
        Confidence::Candidate => 1,
        Confidence::Inferred => 2,
        Confidence::Proven | Confidence::Observed => 3,
    }
}

/// `score_permille`: four per-mille factors, rounded down after each.
pub(crate) fn score(severity: Severity, compliance: Compliance, confidence: &Confidence, class: PathClass) -> u32 {
    let base: u32 = match severity {
        Severity::Critical => 1000,
        Severity::High => 800,
        Severity::Medium => 500,
        Severity::Low => 200,
        Severity::Info => 0,
    };
    let verdict: u32 = match compliance {
        Compliance::NonCompliant => 1000,
        Compliance::Interim => 500,
        Compliance::Compliant | Compliance::NotApplicable => 0,
    };
    let sure: u32 = match rank(confidence) {
        3 => 1000,
        2 => 800,
        1 => 600,
        _ => 400,
    };
    let place: u32 = match class {
        PathClass::Prod => 1000,
        PathClass::Vendor => 700,
        PathClass::Generated => 500,
        PathClass::Test => 300,
        PathClass::Example => 200,
        PathClass::Docs => 100,
    };
    [verdict, sure, place].iter().fold(base, |s, f| s * f / 1000)
}
