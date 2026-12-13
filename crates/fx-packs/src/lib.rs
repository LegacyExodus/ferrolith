//! Requirement packs (ADR-0005): each testable clause of a standard is a
//! record, written in TOML under `packs/`, compiled into the binary, checked
//! and digested. Every report prints the digest of the packs it used.
//!
//! A pack file has one `[pack]` table and one `[[record]]` per clause.
//! Records are fx-core [`PackRecord`]s without `schema_version`, so a pack
//! can only name registered algorithms (ADR-0008) and valid enum values.

use fx_core::{
    AppliesTo, ClauseId, Digest256, Milestone, PackRecord, PackVersion, ProfileId, Reviewer, Role, RuleId,
    SchemaVersion, SourceRef, Text,
};
use serde::Deserialize;
use std::fmt;

/// The packs compiled into the binary, by file name.
const BUILTIN: &[(&str, &str)] = &[
    ("nist/ir-8547.toml", include_str!("../../../packs/nist/ir-8547.toml")),
    (
        "nist/sp-800-131a.toml",
        include_str!("../../../packs/nist/sp-800-131a.toml"),
    ),
    (
        "nsa/pp-26-4956.toml",
        include_str!("../../../packs/nsa/pp-26-4956.toml"),
    ),
];

/// A loaded, checked pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pack {
    id: String,
    title: Text,
    version: PackVersion,
    records: Vec<PackRecord>,
    digest: Digest256,
}

impl Pack {
    /// The pack id: the prefix of every record id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The title.
    pub fn title(&self) -> &Text {
        &self.title
    }

    /// The pack version.
    pub fn version(&self) -> &PackVersion {
        &self.version
    }

    /// The records, sorted by id.
    pub fn records(&self) -> &[PackRecord] {
        &self.records
    }

    /// SHA-256 over the canonical form: id, version, then each record as one
    /// JSON line (sorted keys, no `schema_version`) in id order. Reports print it (D11).
    pub fn digest(&self) -> Digest256 {
        self.digest
    }

    /// Whether every record names a reviewer. If not, reports label the
    /// pack unreviewed (ADR-0005 rule 4).
    pub fn is_reviewed(&self) -> bool {
        self.records.iter().all(PackRecord::is_reviewed)
    }
}

/// Why a pack did not load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackError {
    /// The file.
    pub file: String,
    /// What is wrong.
    pub problem: String,
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.file, self.problem)
    }
}

impl std::error::Error for PackError {}

/// The pack file as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackFile {
    pack: Header,
    record: Vec<RecordFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    id: String,
    title: Text,
    version: PackVersion,
}

/// A [`PackRecord`] without `schema_version`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordFile {
    id: ClauseId,
    source: SourceRef,
    summary: Text,
    applies_to: AppliesTo,
    #[serde(default)]
    dates: Vec<Milestone>,
    #[serde(default)]
    tests: Vec<RuleId>,
    profiles: Vec<ProfileId>,
    #[serde(default)]
    reviewed_by: Option<Reviewer>,
    pack_version: PackVersion,
}

/// Every built-in pack, sorted by id.
pub fn builtin() -> Result<Vec<Pack>, PackError> {
    let mut packs = BUILTIN
        .iter()
        .map(|(file, text)| load(file, text))
        .collect::<Result<Vec<_>, _>>()?;
    packs.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(w) = packs.windows(2).find(|w| w[0].id == w[1].id) {
        return Err(PackError {
            file: "builtin".into(),
            problem: format!("two packs have the id {}", w[0].id),
        });
    }
    Ok(packs)
}

/// Loads and checks one pack file.
pub fn load(file: &str, text: &str) -> Result<Pack, PackError> {
    let err = |problem: String| PackError {
        file: file.to_owned(),
        problem,
    };
    let parsed: PackFile = toml::from_str(text).map_err(|e| err(e.to_string()))?;
    let Header { id, title, version } = parsed.pack;
    ClauseId::new(format!("{id}/x"))
        .ok()
        .filter(|_| !id.is_empty() && !id.contains('/'))
        .ok_or_else(|| err(format!("pack id {id:?} must be a lowercase name without '/'")))?;
    let prefix = format!("{id}/");

    let mut records = Vec::with_capacity(parsed.record.len());
    for r in parsed.record {
        let record = PackRecord {
            schema_version: SchemaVersion,
            id: r.id,
            source: r.source,
            summary: r.summary,
            applies_to: r.applies_to,
            dates: r.dates,
            tests: r.tests,
            profiles: r.profiles,
            reviewed_by: r.reviewed_by,
            pack_version: r.pack_version,
        };
        record.check().map_err(|e| err(e.to_string()))?;
        if let Some(role) = unplayable_role(&record.applies_to) {
            return Err(err(format!(
                "{}: no listed algorithm plays the role {}",
                record.id,
                role.as_str()
            )));
        }
        if !record.id.as_str().starts_with(&prefix) {
            return Err(err(format!("{} does not start with {prefix}", record.id)));
        }
        if semver(&record.pack_version) > semver(&version) {
            return Err(err(format!(
                "{} was changed in {}, after the pack's version {version}",
                record.id, record.pack_version
            )));
        }
        records.push(record);
    }
    if records.is_empty() {
        return Err(err("a pack has at least one record".into()));
    }
    records.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(w) = records.windows(2).find(|w| w[0].id == w[1].id) {
        return Err(err(format!("two records have the id {}", w[0].id)));
    }
    let digest = digest(&id, &version, &records);
    Ok(Pack {
        id,
        title,
        version,
        records,
        digest,
    })
}

/// A listed role that none of the listed algorithms plays in the registry
/// (ADR-0008): such a pairing could never match a use, so the record would
/// stay silent where its summary promises a finding (audit GA-26). Records
/// without algorithms name roles alone and are not checked.
fn unplayable_role(a: &AppliesTo) -> Option<Role> {
    if a.algorithms.is_empty() {
        return None;
    }
    a.roles
        .iter()
        .copied()
        .find(|role| !a.algorithms.iter().any(|alg| alg.info().roles.contains(role)))
}

fn digest(id: &str, version: &PackVersion, records: &[PackRecord]) -> Digest256 {
    let mut bytes = format!("ferrolith/pack/v1\n{id}\n{version}\n").into_bytes();
    for r in records {
        bytes.extend_from_slice(&canonical(r));
        bytes.push(b'\n');
    }
    Digest256::of(&bytes)
}

/// One record as a JSON line with sorted keys and no `schema_version`. The
/// digest names what the pack says, so a contract version bump alone (such as
/// a new registry id, ADR-0008 rule 5) leaves every pack digest unchanged.
fn canonical(r: &PackRecord) -> Vec<u8> {
    let mut value = serde_json::to_value(r).expect("a checked record serializes");
    if let serde_json::Value::Object(fields) = &mut value {
        fields.remove("schema_version");
    }
    serde_json::to_vec(&value).expect("a JSON value serializes")
}

/// `MAJOR.MINOR.PATCH` as numbers; [`PackVersion`] guarantees the shape.
fn semver(v: &PackVersion) -> (u64, u64, u64) {
    let mut parts = v.as_str().split('.').map(|p| p.parse::<u64>().unwrap_or(u64::MAX));
    let mut next = || parts.next().unwrap_or(u64::MAX);
    (next(), next(), next())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
[pack]
id = "demo"
title = "Demo"
version = "1.2.0"

[[record]]
id = "demo/b"
summary = "Second."
profiles = ["demo"]
pack_version = "1.0.0"
[record.source]
document = "Doc"
version = "1"
section = "2"
[record.applies_to]
algorithms = ["dsa"]
roles = []
contexts = []

[[record]]
id = "demo/a"
summary = "First."
profiles = ["demo"]
pack_version = "1.2.0"
[record.source]
document = "Doc"
version = "1"
section = "1"
[record.applies_to]
algorithms = []
roles = []
contexts = []
"#;

    fn with(from: &str, to: &str) -> String {
        assert!(MINIMAL.contains(from), "{from}");
        MINIMAL.replacen(from, to, 1)
    }

    #[test]
    fn a_pack_loads_sorted_with_a_stable_digest() {
        let p = load("demo.toml", MINIMAL).expect("loads");
        let ids: Vec<&str> = p.records().iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["demo/a", "demo/b"]);
        assert!(!p.is_reviewed());
        assert_eq!(p.digest(), load("other-name.toml", MINIMAL).expect("loads").digest());
    }

    #[test]
    fn any_change_to_a_record_changes_the_digest() {
        let a = load("demo.toml", MINIMAL).expect("loads").digest();
        let b = load("demo.toml", &with("Second.", "Second!")).expect("loads").digest();
        assert_ne!(a, b);
    }

    #[test]
    fn the_digest_ignores_the_contract_version() {
        let p = load("demo.toml", MINIMAL).expect("loads");
        for r in p.records() {
            let line = String::from_utf8(canonical(r)).expect("JSON is UTF-8");
            assert!(!line.contains("schema_version"), "{line}");
            assert!(line.contains(r.id.as_str()), "{line}");
        }
    }

    #[test]
    fn bad_packs_are_refused_with_the_reason() {
        let cases = [
            (
                "unregistered algorithm",
                with("[\"dsa\"]", "[\"dsa-1024\"]"),
                "algorithm registry",
            ),
            (
                "unknown field",
                with("summary = \"First.\"", "summary = \"First.\"\nnote = 1"),
                "unknown field",
            ),
            (
                "foreign record id",
                with("id = \"demo/a\"", "id = \"other/a\""),
                "does not start with",
            ),
            (
                "duplicate id",
                with("id = \"demo/a\"", "id = \"demo/b\""),
                "two records",
            ),
            (
                "record newer than pack",
                with("version = \"1.2.0\"", "version = \"1.1.0\""),
                "after the pack",
            ),
            ("unsorted algorithms", with("[\"dsa\"]", "[\"rsa\", \"dsa\"]"), "sorted"),
            (
                "pack id with a slash",
                with("id = \"demo\"", "id = \"de/mo\""),
                "without '/'",
            ),
            (
                "a role no listed algorithm plays",
                with(
                    "algorithms = [\"dsa\"]\nroles = []",
                    "algorithms = [\"dsa\"]\nroles = [\"hash\"]",
                ),
                "no listed algorithm plays the role hash",
            ),
            (
                "unknown role",
                with(
                    "roles = []\ncontexts = []\n\n[[record]]",
                    "roles = [\"nope\"]\ncontexts = []\n\n[[record]]",
                ),
                "nope",
            ),
        ];
        for (name, text, expect) in cases {
            let e = load("demo.toml", &text).expect_err(name);
            assert!(e.to_string().contains(expect), "{name}: {e}");
        }
    }

    #[test]
    fn builtin_packs_load() {
        let packs = builtin().expect("the built-in packs are valid");
        assert!(!packs.is_empty());
    }
}
