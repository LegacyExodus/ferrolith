//! Reports: the files a scan leaves for people and tools (ARCHITECTURE §2,
//! stage 7).
//!
//! - [`write_findings_ndjson`] writes `findings.ndjson`: one [`Finding`] per
//!   line, in id order. Every line is a record of the schema bundle
//!   (`fx schema`), so any JSON Schema validator can check it.
//! - [`write_findings_json`] writes `findings.json` (ADR-0010): the same
//!   findings in one document, with `as_of`, the packs and the counts that
//!   give them their denominators.
//! - [`write_inventory_csv`] writes `inventory.csv`, the cryptography
//!   inventory that NSA PP-26-4956 Action 1 asks for: where cryptography is
//!   used, which algorithm in which role, which uses Shor's algorithm breaks,
//!   and what the rules found.
//!
//! Both writers stream. Memory holds one record at a time, plus one entry per
//! fact that a finding cites. Neither sorts: each checks that its input is in
//! strictly increasing id order, as the merge stage and `fx-assess` write
//! it, so the bytes are the same for any thread count (D7). An input out of
//! order is an error, never a silently different file. After any error the
//! output is incomplete: write to a temporary file and rename it only on
//! success.
//!
//! # `inventory.csv`
//!
//! One row per `crypto-use`, `certificate` and `protocol-setting` fact, in
//! fact-id order. Sort it in a spreadsheet by `file` and `line` to read it by
//! place.
//!
//! | Column | Value |
//! |---|---|
//! | `fact_id` | The fact's id: 32 hex characters (ADR-0007). |
//! | `file` | The path, relative to the scanned folder. |
//! | `line`, `column` | Where the fact starts, from 1. Empty in a binary file. |
//! | `path_class` | `prod`, `test`, `vendor`, `generated`, `example` or `docs`. |
//! | `kind` | `crypto-use`, `certificate` or `protocol-setting`. |
//! | `context` | Where it is used: `tls`, `ssh`, `ipsec`, `x509-pki`, `code-signing`… |
//! | `algorithm` | The registered id (ADR-0008), such as `ecdsa-p256`. |
//! | `role` | `key-establishment`, `digital-signature`… |
//! | `key_bits` | The `key-bits` parameter: an RSA modulus or DH group size. |
//! | `shor_vulnerable` | `yes` or `no`, from the registry: the quantum exposure ADR-0008 defines. |
//! | `provider` | The library or tool that implements it, such as `openssl`. |
//! | `confidence` | The fact's confidence: `proven`, `inferred`, `candidate`, `unresolved` or `observed`. |
//! | `unresolved` | Every unknown value in the row, as `field=reason`: `fact` (the fact's own confidence), then `context`, `algorithm`, `role`, `provider` and `params.<name>`. |
//! | `findings` | Every finding that cites this fact, as `rule=compliance`: `non-compliant`, `interim`, `compliant` or `not-applicable`. |
//! | `symbol` | The name as written in the file, such as `ssl_ecdh_curve`. |
//! | `detail` | The rest, as `name=value` pairs: a `crypto-use`'s other parameters; a certificate's `sha256`, `format`, `not_before`, `not_after`, `ca`, `path_len`, `self_issued`, `mtc_proof` and `mtc_authority`; a protocol setting's `protocol`, `setting`, one `version` per version and one `item` per item, in the order written. |
//!
//! - **Lists** (`unresolved`, `findings`, `detail`) are separated by single
//!   spaces. Their values are tokens, which hold no whitespace, so splitting
//!   on spaces, then at the first `=`, is unambiguous.
//! - **Empty cells:** a cell is empty when its value does not apply to the
//!   kind or is unknown; `unresolved` tells the two apart. An unknown value
//!   is never dropped (R2).
//! - **Dependencies are counted, not listed.** A lockfile pins every package.
//!   Which of them are cryptographic libraries is the readiness database's
//!   question (B-05).
//! - **Action 1 fields a repository cannot show:** whether a system faces the
//!   internet, holds long-lived data or is mission-critical, and who owns
//!   each product. The owner adds those.
//!
//! **Format.**
//! - RFC 4180: a header row, commas, CRLF line ends, and double quotes
//!   around a cell that holds a comma, a quote or a line break (a quote
//!   inside is doubled). UTF-8 without a byte-order mark.
//! - A cell whose first character is `=`, `+`, `-`, `@`, a tab, a carriage
//!   return, a line feed, NUL, or the full-width `＝`, `＋`, `－` or `＠` gets
//!   a leading `'`. A spreadsheet then shows it as text instead of running it
//!   as a formula (CSV injection; OWASP ASVS 5.0 V1.2.10). A scanned file
//!   named `-x.conf` reads `'-x.conf`.

use fx_core::{
    Certificate, Compliance, Confidence, ContractError, CryptoUse, DocumentHead, Fact, FactId, Finding, FindingId,
    ParamValue, Payload, ProtocolSetting, Resolved, RuleId, SchemaVersion,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::io::{self, Write};

mod cbom;
mod sarif;
pub use cbom::{CBOM_SPEC_VERSION, CbomCounts, write_cbom};
pub use sarif::{FINGERPRINT, SARIF_VERSION, SRCROOT, SarifRule, uri, write_sarif};

/// The header of `inventory.csv`, in column order.
pub const INVENTORY_COLUMNS: [&str; 17] = [
    "fact_id",
    "file",
    "line",
    "column",
    "path_class",
    "kind",
    "context",
    "algorithm",
    "role",
    "key_bits",
    "shor_vulnerable",
    "provider",
    "confidence",
    "unresolved",
    "findings",
    "symbol",
    "detail",
];

/// Why a report could not be written.
#[derive(Debug)]
pub enum ReportError {
    /// Writing failed.
    Io(io::Error),
    /// Reading the facts failed.
    Read(Box<dyn Error + Send + Sync>),
    /// The input was not in strictly increasing id order: a record came
    /// after one with the same or a greater id.
    Unsorted {
        /// `fact` or `finding`.
        what: &'static str,
        /// The id before.
        previous: String,
        /// The id that broke the order.
        next: String,
    },
    /// A finding cites a fact that the facts did not hold, so the two inputs
    /// come from different scans.
    MissingFact {
        /// The finding.
        finding: FindingId,
        /// The fact it cites.
        fact: FactId,
    },
    /// The document broke the contract (ADR-0010 §3).
    Contract(ContractError),
    /// A finding cites a rule or a clause that the SARIF writer was not given.
    Unknown {
        /// The finding.
        finding: FindingId,
        /// `rule` or `clause`.
        what: &'static str,
        /// The id cited.
        id: String,
    },
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "writing the report failed: {e}"),
            Self::Read(e) => write!(f, "reading the facts failed: {e}"),
            Self::Unsorted { what, previous, next } => {
                write!(
                    f,
                    "{what} {next} comes after {previous}; the input must be in increasing id order"
                )
            }
            Self::MissingFact { finding, fact } => {
                write!(f, "finding {finding} cites fact {fact}, which the facts do not hold")
            }
            Self::Contract(e) => write!(f, "findings.json: {e}"),
            Self::Unknown { finding, what, id } => {
                write!(f, "finding {finding} cites {what} {id}, which the report was not given")
            }
        }
    }
}

impl Error for ReportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Read(e) => Some(e.as_ref()),
            Self::Contract(e) => Some(e),
            Self::Unsorted { .. } | Self::MissingFact { .. } | Self::Unknown { .. } => None,
        }
    }
}

impl From<io::Error> for ReportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// What [`write_inventory_csv`] wrote, for the denominators a summary states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InventoryCounts {
    /// `crypto-use` rows.
    pub crypto_uses: u64,
    /// `certificate` rows.
    pub certificates: u64,
    /// `protocol-setting` rows.
    pub protocol_settings: u64,
    /// `dependency` facts read and not listed.
    pub dependencies: u64,
    /// Rows that at least one `non-compliant` or `interim` finding cites:
    /// the uses Action 1 flags for migration.
    pub flagged: u64,
}

impl InventoryCounts {
    /// Every row below the header.
    #[must_use]
    pub const fn rows(&self) -> u64 {
        self.crypto_uses + self.certificates + self.protocol_settings
    }
}

/// Writes `findings.ndjson`: each finding as one line of compact JSON ending
/// in `\n`. Returns the number of lines.
///
/// # Errors
///
/// [`ReportError::Unsorted`] unless the ids strictly increase, as
/// `fx-assess` returns them; [`ReportError::Io`] if writing fails.
pub fn write_findings_ndjson<W: Write>(mut w: W, findings: &[Finding]) -> Result<u64, ReportError> {
    let mut previous = None;
    let mut lines = 0;
    for finding in findings {
        in_order("finding", &mut previous, finding.id)?;
        serde_json::to_writer(&mut w, finding).map_err(io::Error::from)?;
        w.write_all(b"\n")?;
        lines += 1;
    }
    w.flush()?;
    Ok(lines)
}

/// Writes `findings.json` (ADR-0010): compact JSON, then `\n`. The bytes
/// are those of serializing the whole [`fx_core::FindingsDocument`], but the findings
/// are streamed from `findings`, never copied.
///
/// # Errors
///
/// [`ReportError::Contract`] if `head` fails [`DocumentHead::check`] against
/// `findings` (which includes their id order); [`ReportError::Io`] if
/// writing fails.
pub fn write_findings_json<W: Write>(mut w: W, head: &DocumentHead, findings: &[Finding]) -> Result<(), ReportError> {
    head.check(findings).map_err(ReportError::Contract)?;
    let json = io::Error::from;
    w.write_all(b"{\"schema_version\":")?;
    serde_json::to_writer(&mut w, &SchemaVersion).map_err(json)?;
    w.write_all(b",\"as_of\":")?;
    serde_json::to_writer(&mut w, &head.as_of).map_err(json)?;
    w.write_all(b",\"packs\":")?;
    serde_json::to_writer(&mut w, &head.packs).map_err(json)?;
    w.write_all(b",\"counts\":")?;
    serde_json::to_writer(&mut w, &head.counts).map_err(json)?;
    w.write_all(b",\"findings\":[")?;
    for (i, finding) in findings.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        serde_json::to_writer(&mut w, finding).map_err(json)?;
    }
    w.write_all(b"]}\n")?;
    w.flush()?;
    Ok(())
}

/// Writes `inventory.csv` (see the crate documentation for its columns).
///
/// `facts` are the scan's facts in id order; `findings` are the findings
/// judged from them. Every fact a finding cites must be among the facts.
///
/// # Errors
///
/// - [`ReportError::Unsorted`] unless the fact ids and the finding ids
///   strictly increase;
/// - [`ReportError::MissingFact`] if a finding cites a fact not read;
/// - [`ReportError::Read`] if a fact cannot be read;
/// - [`ReportError::Io`] if writing fails.
pub fn write_inventory_csv<W, I, E>(mut w: W, facts: I, findings: &[Finding]) -> Result<InventoryCounts, ReportError>
where
    W: Write,
    I: IntoIterator<Item = Result<Fact, E>>,
    E: Into<Box<dyn Error + Send + Sync>>,
{
    let mut cited: BTreeMap<FactId, Cited<'_>> = BTreeMap::new();
    let mut previous_finding = None;
    for finding in findings {
        in_order("finding", &mut previous_finding, finding.id)?;
        for fact in &finding.evidence.facts {
            let entry = cited.entry(*fact).or_insert_with(|| Cited {
                finding: finding.id,
                verdicts: BTreeSet::new(),
                read: false,
            });
            entry.verdicts.insert((&finding.rule, finding.compliance));
        }
    }

    write_row(&mut w, &INVENTORY_COLUMNS)?;
    let mut counts = InventoryCounts::default();
    let mut previous = None;
    for fact in facts {
        let fact = fact.map_err(|e| ReportError::Read(e.into()))?;
        in_order("fact", &mut previous, fact.id)?;
        let (findings, flagged) = match cited.get_mut(&fact.id) {
            Some(c) => {
                c.read = true;
                let listed: Vec<String> = c
                    .verdicts
                    .iter()
                    .map(|(rule, compliance)| format!("{rule}={}", compliance.as_str()))
                    .collect();
                (
                    listed.join(" "),
                    c.verdicts.iter().any(|(_, compliance)| needs_action(*compliance)),
                )
            }
            None => (String::new(), false),
        };
        let mut row = Row::new(&fact);
        match &fact.payload {
            Payload::Dependency(_) => {
                counts.dependencies += 1;
                continue;
            }
            Payload::CryptoUse(u) => {
                counts.crypto_uses += 1;
                row.crypto_use(u);
            }
            Payload::Certificate(c) => {
                counts.certificates += 1;
                row.certificate(c);
            }
            Payload::ProtocolSetting(s) => {
                counts.protocol_settings += 1;
                row.protocol_setting(s);
            }
        }
        if flagged {
            counts.flagged += 1;
        }
        row.findings = findings;
        write_row(&mut w, &row.cells())?;
    }
    if let Some((fact, c)) = cited.iter().find(|(_, c)| !c.read) {
        return Err(ReportError::MissingFact {
            finding: c.finding,
            fact: *fact,
        });
    }
    w.flush()?;
    Ok(counts)
}

/// The findings that cite one fact.
struct Cited<'a> {
    /// The first finding that cites it, for the error message.
    finding: FindingId,
    /// Each finding's rule and verdict.
    verdicts: BTreeSet<(&'a RuleId, Compliance)>,
    read: bool,
}

/// Whether a verdict asks for migration: now, or by a dated milestone.
const fn needs_action(c: Compliance) -> bool {
    match c {
        Compliance::NonCompliant | Compliance::Interim => true,
        Compliance::Compliant | Compliance::NotApplicable => false,
    }
}

/// Errs unless `next` is greater than the id before it.
pub(crate) fn in_order<T: Ord + Copy + fmt::Display>(
    what: &'static str,
    previous: &mut Option<T>,
    next: T,
) -> Result<(), ReportError> {
    if let Some(p) = *previous
        && p >= next
    {
        return Err(ReportError::Unsorted {
            what,
            previous: p.to_string(),
            next: next.to_string(),
        });
    }
    *previous = Some(next);
    Ok(())
}

/// One inventory row, by column.
struct Row<'a> {
    fact: &'a Fact,
    algorithm: String,
    role: String,
    key_bits: String,
    shor_vulnerable: &'static str,
    provider: String,
    unresolved: Vec<String>,
    findings: String,
    symbol: String,
    detail: Vec<String>,
    context: String,
}

impl<'a> Row<'a> {
    fn new(fact: &'a Fact) -> Self {
        let mut unresolved = Vec::new();
        if let Confidence::Unresolved { reason } = &fact.confidence {
            unresolved.push(format!("fact={}", reason.as_str()));
        }
        let context = shown(&fact.context, "context", &mut unresolved, |c| c.as_str().to_owned());
        Self {
            fact,
            algorithm: String::new(),
            role: String::new(),
            key_bits: String::new(),
            shor_vulnerable: "",
            provider: String::new(),
            unresolved,
            findings: String::new(),
            symbol: String::new(),
            detail: Vec::new(),
            context,
        }
    }

    fn crypto_use(&mut self, u: &CryptoUse) {
        self.algorithm = shown(&u.algorithm, "algorithm", &mut self.unresolved, |a| {
            a.as_str().to_owned()
        });
        self.shor_vulnerable = match &u.algorithm.value {
            Some(a) if a.info().shor_vulnerable => "yes",
            Some(_) => "no",
            None => "",
        };
        self.role = shown(&u.role, "role", &mut self.unresolved, |r| r.as_str().to_owned());
        self.provider = shown(&u.provider, "provider", &mut self.unresolved, |p| p.as_str().to_owned());
        for (name, value) in &u.params {
            let field = format!("params.{name}");
            let text = shown(value, &field, &mut self.unresolved, param);
            if name.as_str() == "key-bits" {
                self.key_bits = text;
            } else if !text.is_empty() {
                self.detail.push(format!("{name}={text}"));
            }
        }
        if let Some(s) = &u.symbol {
            self.symbol = s.as_str().to_owned();
        }
    }

    fn certificate(&mut self, c: &Certificate) {
        let d = &mut self.detail;
        d.push(format!("sha256={}", c.sha256.to_hex()));
        d.push(format!("format={}", c.format.as_str()));
        d.push(format!("not_before={}", c.not_before));
        d.push(format!("not_after={}", c.not_after));
        if let Some(bc) = &c.basic_constraints {
            d.push(format!("ca={}", yes_no(bc.ca)));
            if let Some(n) = bc.path_len {
                d.push(format!("path_len={n}"));
            }
        }
        d.push(format!("self_issued={}", yes_no(c.self_issued)));
        d.push(format!("mtc_proof={}", yes_no(c.mtc_proof)));
        d.push(format!("mtc_authority={}", yes_no(c.mtc_authority)));
    }

    fn protocol_setting(&mut self, s: &ProtocolSetting) {
        let d = &mut self.detail;
        d.push(format!("protocol={}", s.protocol.as_str()));
        d.push(format!("setting={}", s.setting.as_str()));
        d.extend(s.versions.iter().map(|v| format!("version={}", v.as_str())));
        d.extend(s.items.iter().map(|i| format!("item={i}")));
        self.symbol = s.symbol.as_str().to_owned();
    }

    fn cells(self) -> [String; 17] {
        let f = self.fact;
        let (line, column) = match &f.span.lines {
            Some(l) => (l.start.line.to_string(), l.start.col.to_string()),
            None => (String::new(), String::new()),
        };
        [
            f.id.to_hex(),
            f.file.as_str().to_owned(),
            line,
            column,
            f.path_class.as_str().to_owned(),
            f.payload.kind().to_owned(),
            self.context,
            self.algorithm,
            self.role,
            self.key_bits,
            self.shor_vulnerable.to_owned(),
            self.provider,
            confidence(&f.confidence).to_owned(),
            self.unresolved.join(" "),
            self.findings,
            self.symbol,
            self.detail.join(" "),
        ]
    }
}

/// The value as text, or empty with `field=reason` added to `unresolved`.
fn shown<T>(r: &Resolved<T>, field: &str, unresolved: &mut Vec<String>, show: impl Fn(&T) -> String) -> String {
    match &r.confidence {
        Confidence::Unresolved { reason } => {
            unresolved.push(format!("{field}={}", reason.as_str()));
            String::new()
        }
        Confidence::Proven | Confidence::Inferred | Confidence::Candidate | Confidence::Observed => {
            r.value.as_ref().map(show).unwrap_or_default()
        }
    }
}

fn param(v: &ParamValue) -> String {
    match v {
        ParamValue::Int(n) => n.to_string(),
        ParamValue::Text(t) => t.as_str().to_owned(),
    }
}

/// The wire name of a confidence state, as in the JSON records.
const fn confidence(c: &Confidence) -> &'static str {
    match c {
        Confidence::Proven => "proven",
        Confidence::Inferred => "inferred",
        Confidence::Candidate => "candidate",
        Confidence::Unresolved { .. } => "unresolved",
        Confidence::Observed => "observed",
    }
}

const fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// First characters that make a spreadsheet read a cell as a formula (OWASP
/// ASVS 5.0 V1.2.10): the four operators, the pipe (a DDE call), the line
/// breaks, NUL, and the full-width forms of the operators and the pipe.
const FORMULA_START: [char; 14] = [
    '=', '+', '-', '@', '|', '\t', '\r', '\n', '\0', '＝', '＋', '－', '＠', '｜',
];

/// A spreadsheet would run the text as a formula: it starts with a formula
/// character, or does after leading blanks or quotes (audit GA-07). A
/// reader that splits on `;` keeps a quote there as text.
fn runs_as_formula(value: &str) -> bool {
    value.starts_with(FORMULA_START)
        || value
            .trim_start_matches(|c: char| c.is_whitespace() || c == '"')
            .starts_with(FORMULA_START)
}

fn write_row<W: Write, S: AsRef<str>>(w: &mut W, cells: &[S]) -> io::Result<()> {
    let mut line = String::new();
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        push_cell(&mut line, cell.as_ref());
    }
    line.push_str("\r\n");
    w.write_all(line.as_bytes())
}

/// Appends one RFC 4180 field, quoted only when it must be, and guarded: a
/// `'` goes before a cell that would run as a formula, and after each `;`
/// whose rest would. Where `;` is the list separator, a spreadsheet splits
/// the line at every `;`, quotes or not, so the rest starts a cell (GA-07).
fn push_cell(line: &mut String, value: &str) {
    let quote = value.contains(['"', ',', '\r', '\n']);
    if quote {
        line.push('"');
    }
    if runs_as_formula(value) {
        line.push('\'');
    }
    for (i, c) in value.char_indices() {
        if c == '"' {
            line.push('"');
        }
        line.push(c);
        if c == ';' && value.get(i + 1..).is_some_and(runs_as_formula) {
            line.push('\'');
        }
    }
    if quote {
        line.push('"');
    }
}

#[cfg(test)]
#[path = "../tests/support/rfc4180.rs"]
mod rfc4180;

#[cfg(test)]
mod tests {
    use super::{FORMULA_START, push_cell, write_row};
    use crate::rfc4180;
    use proptest::prelude::*;

    fn one(value: &str) -> String {
        let mut line = String::new();
        push_cell(&mut line, value);
        line
    }

    #[test]
    fn a_plain_cell_is_written_as_it_is() {
        for v in [
            "",
            "rsa",
            "src/app.conf",
            "a'b",
            "x=1",
            "名前",
            " leading space",
            "a b=c",
            "a;b",
            "a; b=c",
        ] {
            assert_eq!(one(v), v);
        }
    }

    #[test]
    fn a_cell_with_a_comma_quote_or_line_break_is_quoted() {
        assert_eq!(one("a,b"), "\"a,b\"");
        assert_eq!(one("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(one("a\rb"), "\"a\rb\"");
        assert_eq!(one("a\nb"), "\"a\nb\"");
        assert_eq!(one("\""), "\"\"\"\"");
    }

    #[test]
    fn every_formula_start_gets_a_quote_mark_and_nothing_else_does() {
        // Listed here, not read from the constant, so dropping one fails.
        let starts = [
            '=', '+', '-', '@', '|', '\t', '\r', '\n', '\0', '＝', '＋', '－', '＠', '｜',
        ];
        assert_eq!(FORMULA_START.len(), starts.len());
        for c in starts {
            let v = format!("{c}cmd");
            let field = rfc4180::parse(&format!("{}\r\n", one(&v))).expect("parses");
            assert_eq!(field, vec![vec![format!("'{v}")]], "{c:?}");
        }
        // After leading blanks it still runs (GA-07): space, no-break space,
        // ideographic space.
        for blank in [" ", "   ", "\u{a0}", "\u{3000}"] {
            for c in ['=', '|', '＋'] {
                let v = format!("{blank}{c}1+1.conf");
                assert_eq!(one(&v), format!("'{v}"), "{v:?}");
            }
        }
        // After a `;`, which some locales split on, and after quotes there.
        assert_eq!(one("a;=1+1.conf"), "a;'=1+1.conf");
        assert_eq!(one("a; |x;b;\t-y"), "a;' |x;b;'\t-y");
        assert_eq!(one("a;\"=1"), "\"a;'\"\"=1\"");
        assert_eq!(one(";=x"), ";'=x");
        // A formula character after the first text is harmless.
        assert_eq!(one("a=b"), "a=b");
        assert_eq!(one("'=x"), "'=x");
        assert_eq!(one("  a=b"), "  a=b");
    }

    proptest! {
        // No regressions file: a failure prints its input, and mutation runs
        // must not leave files in the tree.
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

        /// Any text survives a round trip through an independent RFC 4180
        /// parser, with only the guard added, and no parsed cell starts a
        /// formula.
        #[test]
        fn any_row_round_trips(cells in proptest::collection::vec(any::<String>(), 1..6)) {
            let mut out = Vec::new();
            write_row(&mut out, &cells).expect("vec");
            let text = String::from_utf8(out).expect("utf-8");
            let parsed = rfc4180::parse(&text).expect("parses");
            prop_assert_eq!(parsed.len(), 1);
            prop_assert_eq!(parsed[0].len(), cells.len());
            let marks = |s: &str| s.replace('\'', "");
            for (cell, read) in cells.iter().zip(&parsed[0]) {
                // Only guard marks are added, and none to a harmless cell.
                prop_assert_eq!(marks(cell), marks(read));
                if !cell.contains(FORMULA_START) {
                    prop_assert_eq!(cell, read);
                }
            }
            // Read with `,` as the separator, no cell runs.
            for cell in &parsed[0] {
                prop_assert!(!cell.trim_start().starts_with(FORMULA_START), "{:?}", cell);
            }
            // Read with `;` as the separator, quotes as text, none does either.
            for part in text.trim_end_matches("\r\n").split(';') {
                let part = part.trim_start_matches(|c: char| c.is_whitespace() || c == '"');
                prop_assert!(!part.starts_with(FORMULA_START), "{:?} in {:?}", part, text);
            }
        }
    }
}
