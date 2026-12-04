//! Pack records: one testable clause of a standard (ADR-0005).

use crate::finding::is_sorted_unique;
use crate::{AlgorithmId, ClauseId, ContractError, ProfileId, Role, RuleId, SchemaVersion, Text, UsageContext};
use serde::{Deserialize, Serialize};

pub(crate) fn date(s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !digits(0..4) || !digits(5..7) || !digits(8..10) {
        return Err(format!("{s:?} is not YYYY-MM-DD"));
    }
    let num = |r: std::ops::Range<usize>| b[r].iter().fold(0u32, |n, d| n * 10 + u32::from(d - b'0'));
    let (y, m, d) = (num(0..4), num(5..7), num(8..10));
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(format!("{s:?} has no month {m}")),
    };
    if d == 0 || d > days {
        return Err(format!("{s:?} has no day {d}"));
    }
    Ok(())
}

fn pack_version(s: &str) -> Result<(), String> {
    let parts: Vec<&str> = s.split('.').collect();
    let ok = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) && (p.len() == 1 || !p.starts_with('0')));
    if ok {
        Ok(())
    } else {
        Err(format!("{s:?} is not MAJOR.MINOR.PATCH"))
    }
}

string_type! {
    /// A calendar date, `YYYY-MM-DD`. A date in a document, never a clock (R16).
    pub struct Date, max = 10, check = date;
}
string_type! {
    /// A pack version, `MAJOR.MINOR.PATCH`.
    pub struct PackVersion, max = 32, check = pack_version;
}

kebab_enum! {
    /// What a milestone changes.
    pub enum Effect {
        /// Support the new algorithm and prefer it (CNSA 2.0 wording).
        SupportAndPrefer => "support-and-prefer",
        /// Use the new algorithm exclusively (CNSA 2.0 wording).
        Exclusive => "exclusive",
        /// Still allowed, but deprecated (IR 8547 wording).
        Deprecated => "deprecated",
        /// No longer allowed (IR 8547 wording).
        Disallowed => "disallowed",
    }
}

/// A dated change of state.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Milestone {
    /// From this date.
    pub date: Date,
    /// This applies.
    pub effect: Effect,
}

/// The exact place in the source document. Only sections actually read (ADR-0005).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    /// The document, such as `NIST IR 8547`.
    pub document: Text,
    /// Its version or date, such as `Initial public draft, November 2024`.
    pub version: Text,
    /// The section, table or paragraph.
    pub section: Text,
}

/// A key-size bound. At least one end is set; `min` never exceeds `max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitsRange {
    /// Smallest size, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
    /// Largest size, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u64>,
}

/// What a clause applies to. An empty list means any: an organizational
/// clause (keep an inventory, name owners) applies to all cryptography.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliesTo {
    /// Algorithms, sorted and unique; empty means any.
    pub algorithms: Vec<AlgorithmId>,
    /// Roles, sorted and unique; empty means any.
    pub roles: Vec<Role>,
    /// Usage contexts, sorted and unique; empty means any.
    pub contexts: Vec<UsageContext>,
    /// A key-size bound, when the clause has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<BitsRange>,
}

/// The cryptographer who reviewed the record. Without one, reports label it unreviewed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reviewer {
    /// Name.
    pub name: Text,
    /// Review date.
    pub date: Date,
}

/// One testable clause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRecord {
    /// Always [`crate::SCHEMA_VERSION`].
    pub schema_version: SchemaVersion,
    /// The clause id, `<pack>/<clause>`.
    pub id: ClauseId,
    /// Where it comes from.
    pub source: SourceRef,
    /// Our paraphrase. Never copied text (ADR-0005).
    pub summary: Text,
    /// What it applies to.
    pub applies_to: AppliesTo,
    /// Dated milestones, sorted by date.
    pub dates: Vec<Milestone>,
    /// Rules that test it, sorted and unique. Empty means checked by hand
    /// (an organizational action); reports say so.
    pub tests: Vec<RuleId>,
    /// Profiles it belongs to, sorted and unique; at least one.
    pub profiles: Vec<ProfileId>,
    /// The reviewer, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_by: Option<Reviewer>,
    /// The pack version this record was last changed in.
    pub pack_version: PackVersion,
}

impl PackRecord {
    /// Checks the ordering and bound rules, so a pack has one canonical form
    /// and its digest is stable (D11).
    pub fn check(&self) -> Result<(), ContractError> {
        let err = |p: &str| Err(ContractError::new("PackRecord", format!("{}: {p}", self.id)));
        let a = &self.applies_to;
        if !a.algorithms.is_empty() && !is_sorted_unique(&a.algorithms)
            || !a.roles.is_empty() && !is_sorted_unique(&a.roles)
            || !a.contexts.is_empty() && !is_sorted_unique(&a.contexts)
        {
            return err("applies_to lists must be sorted and unique");
        }
        if let Some(BitsRange { min, max }) = a.key_bits {
            match (min, max) {
                (None, None) => return err("applies_to.key_bits needs min or max"),
                _ if a.algorithms.is_empty() => return err("applies_to.key_bits needs algorithms to bound"),
                (Some(lo), Some(hi)) if lo > hi => return err("applies_to.key_bits.min exceeds max"),
                _ => {}
            }
        }
        if !self.dates.is_empty() && !is_sorted_unique(&self.dates) {
            return err("dates must be sorted and unique");
        }
        if !self.tests.is_empty() && !is_sorted_unique(&self.tests) {
            return err("tests must be sorted and unique");
        }
        if !is_sorted_unique(&self.profiles) {
            return err("profiles must be non-empty, sorted and unique");
        }
        Ok(())
    }

    /// Whether a named cryptographer reviewed it (ADR-0005 rule 4).
    pub fn is_reviewed(&self) -> bool {
        self.reviewed_by.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_real_calendar_days() {
        for ok in ["2030-12-31", "2028-02-29", "2000-02-29", "2035-01-01"] {
            assert!(Date::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "2030-13-01",
            "2030-02-29",
            "1900-02-29",
            "2030-04-31",
            "2030-1-01",
            "2030/01/01",
            "2030-00-10",
        ] {
            assert!(Date::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pack_versions_are_plain_semver() {
        for ok in ["0.1.0", "1.0.0", "10.20.30"] {
            assert!(PackVersion::new(ok).is_ok(), "{ok}");
        }
        for bad in ["1.0", "01.0.0", "1.0.0-rc.1", "v1.0.0", "1..0"] {
            assert!(PackVersion::new(bad).is_err(), "{bad}");
        }
    }
}
