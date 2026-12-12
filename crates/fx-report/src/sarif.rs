//! `results.sarif`: the findings as SARIF 2.1.0 (A-09). The mapping is in
//! the crate README.

use crate::{ReportError, in_order};
use fx_core::{Compliance, Finding, FindingId, PackRecord};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, Write};

/// The SARIF version written.
pub const SARIF_VERSION: &str = "2.1.0";

/// The base every result's `uri` is relative to: the scanned folder.
pub const SRCROOT: &str = "SRCROOT";

/// The finding id's key in each result's `partialFingerprints`.
pub const FINGERPRINT: &str = "ferrolithFindingId/v1";

/// A rule for the tool's `rules` array.
#[derive(Clone, Copy, Debug)]
pub struct SarifRule<'a> {
    /// The rule id, as findings cite it.
    pub id: &'a str,
    /// One line: SARIF's `shortDescription`.
    pub summary: &'a str,
}

/// Writes `results.sarif`: one run, one result per finding in id order, then
/// `\n`. `rules` must be sorted by id and unique; `clauses` are the packs'
/// records, whose summaries the messages quote.
///
/// # Errors
///
/// - [`ReportError::Unsorted`] unless `rules` and the finding ids strictly
///   increase;
/// - [`ReportError::Unknown`] if a finding cites a rule not in `rules` or a
///   clause not in `clauses`; nothing is written then;
/// - [`ReportError::Io`] if writing fails.
pub fn write_sarif<W: Write>(
    mut w: W,
    engine_version: &str,
    rules: &[SarifRule<'_>],
    clauses: &[PackRecord],
    findings: &[Finding],
) -> Result<u64, ReportError> {
    let mut previous_rule = None;
    for r in rules {
        in_order("rule", &mut previous_rule, r.id)?;
    }
    let index: BTreeMap<&str, usize> = rules.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
    let summaries: BTreeMap<&str, &str> = clauses.iter().map(|c| (c.id.as_str(), c.summary.as_str())).collect();
    let mut previous: Option<FindingId> = None;
    for f in findings {
        in_order("finding", &mut previous, f.id)?;
        let unknown = |what, id: &str| ReportError::Unknown {
            finding: f.id,
            what,
            id: id.to_owned(),
        };
        if !index.contains_key(f.rule.as_str()) {
            return Err(unknown("rule", f.rule.as_str()));
        }
        if let Some(c) = f.requirement.iter().find(|c| !summaries.contains_key(c.as_str())) {
            return Err(unknown("clause", c.as_str()));
        }
    }

    let json = io::Error::from;
    let driver = json!({
        "name": "Ferrolith",
        "version": engine_version,
        "informationUri": "https://github.com/LegacyExodus/ferrolith",
        "rules": rules.iter().map(|r| json!({
            "id": r.id,
            "shortDescription": { "text": r.summary },
            "properties": { "tags": ["security", "cryptography", "post-quantum"] },
        })).collect::<Vec<_>>(),
    });
    w.write_all(b"{\"$schema\":\"https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":")?;
    serde_json::to_writer(&mut w, &driver).map_err(json)?;
    w.write_all(b"},\"columnKind\":\"unicodeCodePoints\",\"originalUriBaseIds\":{\"SRCROOT\":{\"description\":{\"text\":\"The scanned folder\"}}},\"results\":[")?;
    let mut n = 0u64;
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        serde_json::to_writer(&mut w, &result(f, index[f.rule.as_str()], &summaries)).map_err(json)?;
        n += 1;
    }
    w.write_all(b"]}]}\n")?;
    w.flush()?;
    Ok(n)
}

/// One finding as a SARIF result.
fn result(f: &Finding, rule_index: usize, summaries: &BTreeMap<&str, &str>) -> Value {
    let (kind, level, verdict) = match f.compliance {
        Compliance::NonCompliant => ("fail", "error", "Non-compliant with"),
        Compliance::Interim => ("fail", "warning", "Interim under"),
        Compliance::Compliant => ("pass", "none", "Compliant with"),
        Compliance::NotApplicable => ("notApplicable", "none", "Not applicable:"),
    };
    let ids: Vec<&str> = f.requirement.iter().map(|c| c.as_str()).collect();
    let summary = ids.first().map_or("", |c| summaries[c]);
    let region = match &f.span.lines {
        Some(l) => json!({
            "startLine": l.start.line,
            "startColumn": l.start.col,
            "endLine": l.end.line,
            "endColumn": l.end.col,
        }),
        // A binary file's view is its raw bytes, so the offsets are exact.
        None => json!({ "byteOffset": f.span.start, "byteLength": f.span.end - f.span.start }),
    };
    json!({
        "ruleId": f.rule.as_str(),
        "ruleIndex": rule_index,
        "kind": kind,
        "level": level,
        "message": { "text": format!("{verdict} {}: {summary}", ids.join(", ")) },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": uri(f.file.as_str()), "uriBaseId": SRCROOT },
                "region": region,
            },
        }],
        "partialFingerprints": { FINGERPRINT: f.id.to_string() },
        "properties": {
            "findingId": f.id.to_string(),
            "compliance": f.compliance.as_str(),
            "pathClass": f.path_class.as_str(),
            "route": f.route,
            "confidence": f.confidence,
            "scorePermille": f.score_permille,
            "severityByProfile": f.severity_by_profile,
            "requirements": ids,
        },
    })
}

/// A relative `/` path as a URI reference (RFC 3986 §2): unreserved
/// characters, sub-delimiters, `@` and `/` stay; every other byte of the
/// UTF-8 is percent-encoded, `:` included, so a first segment never reads
/// as a scheme (§4.2).
pub fn uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=@/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
