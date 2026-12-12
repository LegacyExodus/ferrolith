//! `findings.json`: the findings of one scan with their denominators
//! (ADR-0010).

use crate::{
    Compliance, ContractError, Date, Digest256, Finding, PackId, PackVersion, PathClass, RuleId, SchemaVersion, Text,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A pack that judged the findings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRef {
    /// The pack id, the prefix of its record ids.
    pub id: PackId,
    /// Its version.
    pub version: PackVersion,
    /// The SHA-256 of its canonical form (`fx packs`).
    pub sha256: Digest256,
    /// Whether a named reviewer signed it off.
    pub reviewed: bool,
}

/// One rule's denominator and findings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCounts {
    /// The facts in the rule's scope (ADR-0009 §3), each counted once; for
    /// `tls-pq-off`, the TLS group lists that name a group.
    pub judged: u64,
    /// Its findings by compliance, then path class. Empty cells are left out.
    pub findings: BTreeMap<Compliance, BTreeMap<PathClass, u64>>,
}

/// What made a finding's confidence unresolved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unsure {
    /// Facts a record bounds by key size whose size is unknown.
    pub unknown_key_size: u64,
    /// Facts with a generic id (`ecdsa`, `ml-kem`) that a record lists.
    pub generic_ids: u64,
    /// TLS group lists with a member this build cannot name or place.
    pub open_group_lists: u64,
}

/// What no rule judged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotJudged {
    /// `crypto-use` facts whose algorithm is unresolved.
    pub unresolved_algorithms: u64,
    /// Certificate uses whose `certificate` fact is missing from their file.
    pub unjoined_certificate_uses: u64,
    /// Certificate signatures a record bounds by key size: the key is the
    /// issuer's, judged at the issuer's certificate.
    pub signature_sizes_at_issuer: u64,
    /// Files with TLS settings but no TLS key-establishment groups.
    pub tls_files_without_groups: u64,
    /// `disabled-versions` settings.
    pub disabled_versions_not_judged: u64,
}

/// The denominators (R4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentCounts {
    /// Facts read.
    pub facts: u64,
    /// Every rule the packs run.
    pub rules: BTreeMap<RuleId, RuleCounts>,
    /// What made findings unsure.
    pub unsure: Unsure,
    /// What no rule judged.
    pub not_judged: NotJudged,
    /// Rules the packs name that wait on another item, with that item.
    pub waiting: BTreeMap<RuleId, Text>,
}

impl DocumentCounts {
    /// Adds each finding to its rule's cell. Every rule must already be
    /// under [`DocumentCounts::rules`].
    pub fn tally(&mut self, findings: &[Finding]) -> Result<(), ContractError> {
        for f in findings {
            let Some(rule) = self.rules.get_mut(&f.rule) else {
                return Err(ContractError::new(
                    "FindingsDocument",
                    format!("finding {} has rule {}, which is not under counts.rules", f.id, f.rule),
                ));
            };
            let n = rule
                .findings
                .entry(f.compliance)
                .or_default()
                .entry(f.path_class)
                .or_default();
            *n = n.saturating_add(1);
        }
        Ok(())
    }
}

/// The parts of a [`FindingsDocument`] other than its findings, so a writer
/// can stream the findings without a second copy of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentHead {
    /// The day every verdict was judged at.
    pub as_of: Date,
    /// The packs, sorted by id.
    pub packs: Vec<PackRef>,
    /// The counts, already tallied over the findings.
    pub counts: DocumentCounts,
}

impl DocumentHead {
    /// Checks the head against the findings it will be written with.
    pub fn check(&self, findings: &[Finding]) -> Result<(), ContractError> {
        let err = |p: String| Err(ContractError::new("FindingsDocument", p));
        if self.packs.is_empty() {
            return err("packs needs at least one pack".into());
        }
        if !self.packs.windows(2).all(|w| w[0].id < w[1].id) {
            return err("packs must be sorted by id, each id once".into());
        }
        if !findings.windows(2).all(|w| w[0].id < w[1].id) {
            return err("findings must be in strictly increasing id order".into());
        }
        if let Some(r) = self.counts.waiting.keys().find(|r| self.counts.rules.contains_key(*r)) {
            return err(format!("rule {r} is both judged and waiting"));
        }
        let mut again = self.counts.clone();
        for rule in again.rules.values_mut() {
            rule.findings.clear();
        }
        again.tally(findings)?;
        if again.rules != self.counts.rules {
            return err("counts.rules[*].findings differ from the findings".into());
        }
        for f in findings {
            f.check()?;
        }
        Ok(())
    }
}

/// `findings.json` (ADR-0010).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingsDocument {
    /// Always [`crate::SCHEMA_VERSION`].
    pub schema_version: SchemaVersion,
    /// The day every verdict was judged at.
    pub as_of: Date,
    /// The packs, sorted by id.
    pub packs: Vec<PackRef>,
    /// The denominators.
    pub counts: DocumentCounts,
    /// Every finding, in id order.
    pub findings: Vec<Finding>,
}

impl FindingsDocument {
    /// Joins a head and its findings, and checks them.
    pub fn new(head: DocumentHead, findings: Vec<Finding>) -> Result<Self, ContractError> {
        head.check(&findings)?;
        Ok(Self {
            schema_version: SchemaVersion,
            as_of: head.as_of,
            packs: head.packs,
            counts: head.counts,
            findings,
        })
    }

    /// Checks every invariant no schema can express (ADR-0010 §3).
    pub fn check(&self) -> Result<(), ContractError> {
        DocumentHead {
            as_of: self.as_of.clone(),
            packs: self.packs.clone(),
            counts: self.counts.clone(),
        }
        .check(&self.findings)
    }
}
