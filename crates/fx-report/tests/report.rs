//! Probes for the two writers: every column of the inventory for each fact
//! kind, the verdicts joined from real findings, the order and consistency
//! checks, the CSV quoting and formula guard through the public API, and the
//! findings' NDJSON against the schema bundle.

#[path = "support/rfc4180.rs"]
mod rfc4180;
#[path = "../../fx-core/tests/support/validator.rs"]
mod validator;

use fx_assess::{Assessment, assess, rule_summary};
use fx_core::{
    ALGORITHMS, AlgorithmId, BasicConstraints, ByteRange, CertFormat, Certificate, Compliance, Confidence, CryptoUse,
    Date, Dependency, Digest256, DocumentHead, DraftStep, Ecosystem, Fact, FactDraft, FactSink, FileInput, Finding,
    FindingsDocument, PackageName, PackageVersion, ParamName, ParamText, ParamValue, PathClass, Payload,
    ProtocolSetting, ProtocolVersion, RelPath, Resolved, Role, RuleId, Setting, StepId, Symbol, Text, Timestamp,
    UnresolvedReason, UsageContext, Via, schema,
};
use fx_report::{
    CbomCounts, FINGERPRINT, INVENTORY_COLUMNS, InventoryCounts, ReportError, SarifRule, uri, write_cbom,
    write_findings_json, write_findings_ndjson, write_inventory_csv, write_sarif,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::io::{self, Write};

// ---- building facts ----

fn known<T>(value: T) -> Resolved<T> {
    Resolved::known(value, Via::Literal, Confidence::Proven).expect("known")
}

fn unknown<T>(reason: UnresolvedReason) -> Resolved<T> {
    Resolved::unknown(reason)
}

fn text(s: &str) -> ParamValue {
    ParamValue::Text(ParamText::new(s).expect("text"))
}

struct D {
    payload: Payload,
    context: Resolved<UsageContext>,
    confidence: Confidence,
}

fn d(payload: Payload, context: UsageContext) -> D {
    D {
        payload,
        context: known(context),
        confidence: Confidence::Proven,
    }
}

fn use_(alg: &str, role: Role, params: &[(&str, ParamValue)]) -> CryptoUse {
    CryptoUse {
        algorithm: known(AlgorithmId::new(alg).expect("alg")),
        role: known(role),
        params: params
            .iter()
            .map(|(k, v)| (ParamName::new(*k).expect("name"), known(v.clone())))
            .collect(),
        provider: unknown(UnresolvedReason::DynamicValue),
        symbol: None,
    }
}

fn group(alg: &str, position: u64) -> D {
    d(
        Payload::CryptoUse(use_(
            alg,
            Role::KeyEstablishment,
            &[("position", ParamValue::Int(position))],
        )),
        UsageContext::Tls,
    )
}

/// A list member this build cannot name, after `DEFAULT` (B-02a).
fn unnamed_member() -> D {
    let mut u = use_("x25519", Role::KeyEstablishment, &[]);
    u.algorithm = unknown(UnresolvedReason::DynamicValue);
    u.params.insert(
        ParamName::new("position").expect("name"),
        unknown(UnresolvedReason::ConfigIndirection),
    );
    u.symbol = Some(Symbol::new("ssl_ecdh_curve").expect("symbol"));
    D {
        payload: Payload::CryptoUse(u),
        context: known(UsageContext::Tls),
        confidence: Confidence::Unresolved {
            reason: UnresolvedReason::ConfigIndirection,
        },
    }
}

fn setting(setting: Setting, versions: &[ProtocolVersion], items: &[&str], symbol: &str) -> D {
    d(
        Payload::ProtocolSetting(ProtocolSetting {
            protocol: UsageContext::Tls,
            setting,
            versions: versions.to_vec(),
            items: items.iter().map(|i| ParamText::new(*i).expect("item")).collect(),
            symbol: Symbol::new(symbol).expect("symbol"),
        }),
        UsageContext::Tls,
    )
}

const ROOT_SEED: &str = "root";

fn root() -> D {
    d(
        Payload::Certificate(Certificate {
            sha256: Digest256::of(ROOT_SEED.as_bytes()),
            format: CertFormat::Pem,
            not_before: Timestamp::new("2020-01-01T00:00:00Z").expect("time"),
            not_after: Timestamp::new("2035-06-30T23:59:59Z").expect("time"),
            basic_constraints: Some(BasicConstraints {
                ca: true,
                path_len: Some(1),
            }),
            self_issued: true,
            mtc_proof: false,
            mtc_authority: false,
            version: Some(3),
            self_signed: Some(true),
        }),
        UsageContext::X509Pki,
    )
}

fn root_key() -> D {
    let hex = Digest256::of(ROOT_SEED.as_bytes()).to_hex();
    d(
        Payload::CryptoUse(use_(
            "rsa",
            Role::DigitalSignature,
            &[
                ("cert-sha256", text(&hex)),
                ("cert-field", text("subject-public-key")),
                ("key-bits", ParamValue::Int(2048)),
            ],
        )),
        UsageContext::X509Pki,
    )
}

fn dependency() -> D {
    d(
        Payload::Dependency(Dependency {
            ecosystem: Ecosystem::Cargo,
            name: PackageName::new("rustls").expect("name"),
            version: PackageVersion::new("0.23.1").expect("version"),
        }),
        UsageContext::Tls,
    )
}

/// The facts of one file, one draft per line.
fn file(path: &str, class: PathClass, binary: bool, drafts: Vec<D>) -> Vec<Fact> {
    let mut raw = String::new();
    let mut ranges = Vec::new();
    for i in 0..drafts.len() {
        let start = u64::try_from(raw.len()).expect("small");
        raw.push_str(&format!("line {i}\n"));
        let end = u64::try_from(raw.len()).expect("small") - 1;
        ranges.push(ByteRange::new(start, end).expect("range"));
    }
    let path = RelPath::new(path).expect("path");
    let input = if binary {
        FileInput::binary(&path, class, raw.as_bytes())
    } else {
        FileInput::text(&path, class, raw.as_bytes())
    };
    let mut sink = FactSink::new(&input);
    for (draft, range) in drafts.into_iter().zip(ranges) {
        sink.push(FactDraft {
            range,
            payload: draft.payload,
            context: draft.context,
            confidence: draft.confidence,
            derivation: vec![DraftStep {
                step: StepId::new("probe.fact").expect("step"),
                range: Some(range),
            }],
        })
        .expect("push");
    }
    sink.finish().expect("finish")
}

/// Every fact kind, an unknown member, a binary file and a hostile name, in
/// id order as the merge stage writes them.
fn scan() -> Vec<Fact> {
    let mut facts = file(
        "etc/nginx/tls.conf",
        PathClass::Prod,
        false,
        vec![
            group("x25519", 0),
            group("x25519mlkem768", 1),
            unnamed_member(),
            setting(
                Setting::Versions,
                &[ProtocolVersion::Tls12, ProtocolVersion::Tls13],
                &[],
                "ssl_protocols",
            ),
            setting(Setting::CipherSelector, &[], &["HIGH", "!aNULL"], "ssl_ciphers"),
        ],
    );
    facts.extend(file("certs/root.pem", PathClass::Prod, false, vec![root(), root_key()]));
    facts.extend(file("certs/root.der", PathClass::Test, true, vec![root_key()]));
    facts.extend(file("Cargo.lock", PathClass::Prod, false, vec![dependency()]));
    let mut hostile = use_("dsa", Role::DigitalSignature, &[]);
    hostile.symbol = Some(Symbol::new("-oops").expect("symbol"));
    let mut lost = d(Payload::CryptoUse(hostile), UsageContext::CodeSigning);
    lost.context = unknown(UnresolvedReason::NoContextSignal);
    facts.extend(file("=calc,\"x\".conf", PathClass::Prod, false, vec![lost]));
    facts.sort_by_key(|f| f.id);
    facts
}

// ---- running ----

fn judge(facts: &[Fact]) -> Assessment {
    let packs = fx_packs::builtin().expect("builtin packs");
    let as_of = Date::new("2026-12-04").expect("date");
    assess(|| facts.iter().cloned().map(Ok::<_, Infallible>), &packs, &as_of).expect("assess")
}

struct Csv {
    text: String,
    rows: Vec<Vec<String>>,
    counts: InventoryCounts,
}

fn inventory(facts: &[Fact], findings: &[Finding]) -> Csv {
    let mut out = Vec::new();
    let counts =
        write_inventory_csv(&mut out, facts.iter().cloned().map(Ok::<_, Infallible>), findings).expect("inventory");
    let text = String::from_utf8(out).expect("utf-8");
    let mut rows = rfc4180::parse(&text).expect("RFC 4180");
    let header = rows.remove(0);
    assert_eq!(header, INVENTORY_COLUMNS);
    Csv { text, rows, counts }
}

fn col<'a>(row: &'a [String], name: &str) -> &'a str {
    let i = INVENTORY_COLUMNS.iter().position(|c| *c == name).expect("column");
    &row[i]
}

impl Csv {
    fn row(&self, fact: &Fact) -> &[String] {
        let id = fact.id.to_hex();
        self.rows.iter().find(|r| r[0] == id).expect("a row for the fact")
    }
}

/// The scan's fact whose payload satisfies `pick`.
fn find(facts: &[Fact], pick: impl Fn(&Fact) -> bool) -> &Fact {
    let found: Vec<&Fact> = facts.iter().filter(|f| pick(f)).collect();
    assert_eq!(found.len(), 1, "exactly one fact matches");
    found[0]
}

fn alg_is(f: &Fact, alg: &str) -> bool {
    matches!(&f.payload, Payload::CryptoUse(u) if u.algorithm.value.as_ref().is_some_and(|a| a.as_str() == alg))
}

// ---- inventory.csv ----

#[test]
fn the_header_is_the_documented_columns() {
    let csv = inventory(&[], &[]);
    assert_eq!(
        csv.text,
        "fact_id,file,line,column,path_class,kind,context,algorithm,role,key_bits,shor_vulnerable,provider,confidence,unresolved,findings,symbol,detail\r\n"
    );
    assert_eq!(csv.counts, InventoryCounts::default());
}

#[test]
fn one_row_per_crypto_fact_in_fact_id_order_and_dependencies_counted() {
    let facts = scan();
    let csv = inventory(&facts, &[]);
    let listed: Vec<String> = facts
        .iter()
        .filter(|f| !matches!(f.payload, Payload::Dependency(_)))
        .map(|f| f.id.to_hex())
        .collect();
    let ids: Vec<String> = csv.rows.iter().map(|r| r[0].clone()).collect();
    assert_eq!(ids, listed);
    assert!(csv.rows.iter().all(|r| r.len() == INVENTORY_COLUMNS.len()));
    assert_eq!(
        csv.counts,
        InventoryCounts {
            crypto_uses: 6,
            certificates: 1,
            protocol_settings: 2,
            dependencies: 1,
            flagged: 0,
        }
    );
    assert_eq!(csv.counts.rows(), 9);
    // CRLF only, no byte-order mark.
    assert!(!csv.text.starts_with('\u{feff}'));
    assert_eq!(csv.text.matches('\n').count(), csv.text.matches("\r\n").count());
    assert_eq!(csv.text.matches("\r\n").count(), 10);
}

#[test]
fn a_crypto_use_row_fills_every_column() {
    let facts = scan();
    let csv = inventory(&facts, &[]);
    let x25519 = csv.row(find(&facts, |f| alg_is(f, "x25519")));
    let expected = [
        ("file", "etc/nginx/tls.conf"),
        ("line", "1"),
        ("column", "1"),
        ("path_class", "prod"),
        ("kind", "crypto-use"),
        ("context", "tls"),
        ("algorithm", "x25519"),
        ("role", "key-establishment"),
        ("key_bits", ""),
        ("shor_vulnerable", "yes"),
        ("provider", ""),
        ("confidence", "proven"),
        ("unresolved", "provider=dynamic-value"),
        ("findings", ""),
        ("symbol", ""),
        ("detail", "position=0"),
    ];
    for (name, value) in expected {
        assert_eq!(col(x25519, name), value, "{name}");
    }
    let hybrid = csv.row(find(&facts, |f| alg_is(f, "x25519mlkem768")));
    assert_eq!(col(hybrid, "shor_vulnerable"), "no");
    assert_eq!(col(hybrid, "line"), "2");
    let hex = Digest256::of(ROOT_SEED.as_bytes()).to_hex();
    let key = csv.row(find(&facts, |f| {
        alg_is(f, "rsa") && f.file.as_str() == "certs/root.pem"
    }));
    assert_eq!(col(key, "key_bits"), "2048");
    assert_eq!(col(key, "role"), "digital-signature");
    assert_eq!(col(key, "context"), "x509-pki");
    assert_eq!(
        col(key, "detail"),
        format!("cert-field=subject-public-key cert-sha256={hex}")
    );
}

#[test]
fn a_certificate_row_lists_the_certificate_in_detail() {
    let facts = scan();
    let csv = inventory(&facts, &[]);
    let row = csv.row(find(&facts, |f| matches!(f.payload, Payload::Certificate(_))));
    let hex = Digest256::of(ROOT_SEED.as_bytes()).to_hex();
    assert_eq!(col(row, "kind"), "certificate");
    assert_eq!(col(row, "context"), "x509-pki");
    assert_eq!(
        col(row, "detail"),
        format!(
            "sha256={hex} format=pem not_before=2020-01-01T00:00:00Z not_after=2035-06-30T23:59:59Z ca=yes path_len=1 self_issued=yes mtc_proof=no mtc_authority=no"
        )
    );
    for empty in [
        "algorithm",
        "role",
        "key_bits",
        "shor_vulnerable",
        "provider",
        "unresolved",
        "symbol",
    ] {
        assert_eq!(col(row, empty), "", "{empty}");
    }
}

#[test]
fn a_certificate_without_basic_constraints_omits_them() {
    let mut cert = root();
    if let Payload::Certificate(c) = &mut cert.payload {
        c.basic_constraints = Some(BasicConstraints {
            ca: false,
            path_len: None,
        });
        // With the root, every pair of the four flags differs in one
        // certificate, so swapping any two shows.
        c.self_issued = true;
        c.mtc_proof = true;
        c.mtc_authority = false;
        c.format = CertFormat::Der;
    }
    let mut bare = root();
    if let Payload::Certificate(c) = &mut bare.payload {
        c.basic_constraints = None;
    }
    let mut facts = file("a.pem", PathClass::Prod, false, vec![cert, bare]);
    facts.sort_by_key(|f| f.id);
    let csv = inventory(&facts, &[]);
    let details: BTreeSet<&str> = csv.rows.iter().map(|r| col(r, "detail")).collect();
    let hex = Digest256::of(ROOT_SEED.as_bytes()).to_hex();
    let dates = "not_before=2020-01-01T00:00:00Z not_after=2035-06-30T23:59:59Z";
    let expected: BTreeSet<String> = [
        format!("sha256={hex} format=der {dates} ca=no self_issued=yes mtc_proof=yes mtc_authority=no"),
        format!("sha256={hex} format=pem {dates} self_issued=yes mtc_proof=no mtc_authority=no"),
    ]
    .into();
    assert_eq!(details, expected.iter().map(String::as_str).collect());
}

#[test]
fn a_protocol_setting_row_keeps_versions_and_items_in_order() {
    let facts = scan();
    let csv = inventory(&facts, &[]);
    let versions = csv.row(find(
        &facts,
        |f| matches!(&f.payload, Payload::ProtocolSetting(s) if s.setting == Setting::Versions),
    ));
    assert_eq!(col(versions, "kind"), "protocol-setting");
    assert_eq!(col(versions, "symbol"), "ssl_protocols");
    assert_eq!(
        col(versions, "detail"),
        "protocol=tls setting=versions version=tls1.2 version=tls1.3"
    );
    let selector = csv.row(find(
        &facts,
        |f| matches!(&f.payload, Payload::ProtocolSetting(s) if s.setting == Setting::CipherSelector),
    ));
    assert_eq!(
        col(selector, "detail"),
        "protocol=tls setting=cipher-selector item=HIGH item=!aNULL"
    );
    assert_eq!(col(selector, "symbol"), "ssl_ciphers");
}

#[test]
fn every_unknown_value_is_listed_with_its_reason() {
    let facts = scan();
    let csv = inventory(&facts, &[]);
    let member = csv.row(find(
        &facts,
        |f| matches!(&f.payload, Payload::CryptoUse(u) if u.algorithm.value.is_none()),
    ));
    assert_eq!(col(member, "algorithm"), "");
    assert_eq!(col(member, "shor_vulnerable"), "", "never guessed");
    assert_eq!(col(member, "role"), "key-establishment");
    assert_eq!(col(member, "confidence"), "unresolved");
    assert_eq!(
        col(member, "unresolved"),
        "fact=config-indirection algorithm=dynamic-value provider=dynamic-value params.position=config-indirection"
    );
    assert_eq!(col(member, "detail"), "", "an unknown parameter is not a detail");
    assert_eq!(col(member, "symbol"), "ssl_ecdh_curve");

    let lost = csv.row(find(&facts, |f| alg_is(f, "dsa")));
    assert_eq!(col(lost, "context"), "");
    assert_eq!(
        col(lost, "unresolved"),
        "context=no-context-signal provider=dynamic-value"
    );

    let mut blind = use_("rsa", Role::DigitalSignature, &[]);
    blind.role = unknown(UnresolvedReason::Ambiguous);
    blind.params.insert(
        ParamName::new("key-bits").expect("name"),
        unknown(UnresolvedReason::DynamicValue),
    );
    blind.provider = known(fx_core::ProviderId::new("openssl").expect("provider"));
    let facts = file(
        "b.c",
        PathClass::Prod,
        false,
        vec![d(Payload::CryptoUse(blind), UsageContext::Tls)],
    );
    let csv = inventory(&facts, &[]);
    let row = &csv.rows[0];
    assert_eq!(col(row, "role"), "");
    assert_eq!(col(row, "key_bits"), "");
    assert_eq!(col(row, "provider"), "openssl");
    assert_eq!(col(row, "unresolved"), "role=ambiguous params.key-bits=dynamic-value");
}

#[test]
fn a_binary_file_has_no_line_or_column() {
    let facts = scan();
    let csv = inventory(&facts, &[]);
    let der = csv.row(find(&facts, |f| f.file.as_str() == "certs/root.der"));
    assert_eq!(col(der, "line"), "");
    assert_eq!(col(der, "column"), "");
    assert_eq!(col(der, "path_class"), "test");
    assert_eq!(col(der, "key_bits"), "2048");
}

#[test]
fn hostile_names_are_quoted_and_cannot_start_a_formula() {
    let facts = scan();
    let csv = inventory(&facts, &[]);
    let row = csv.row(find(&facts, |f| alg_is(f, "dsa")));
    assert_eq!(col(row, "file"), "'=calc,\"x\".conf");
    assert_eq!(col(row, "symbol"), "'-oops");
    assert!(csv.text.contains(",\"'=calc,\"\"x\"\".conf\","), "{}", csv.text);
    for row in &csv.rows {
        for cell in row {
            assert!(!cell.starts_with(['=', '+', '-', '@']), "{cell:?}");
        }
    }
}

#[test]
fn the_findings_column_lists_each_citing_finding_and_its_verdict() {
    let facts = scan();
    let a = judge(&facts);
    let csv = inventory(&facts, &a.findings);
    let rules: BTreeSet<&str> = a.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.len() >= 2, "the scan exercises several rules: {rules:?}");
    let mut cited_rows = 0;
    for fact in facts.iter().filter(|f| !matches!(f.payload, Payload::Dependency(_))) {
        let expected: BTreeSet<String> = a
            .findings
            .iter()
            .filter(|f| f.evidence.facts.contains(&fact.id))
            .map(|f| format!("{}={}", f.rule, f.compliance.as_str()))
            .collect();
        let cell = col(csv.row(fact), "findings");
        let listed: BTreeSet<String> = cell.split(' ').filter(|s| !s.is_empty()).map(str::to_owned).collect();
        assert_eq!(listed, expected, "{}", fact.file);
        assert_eq!(
            cell.split(' ').filter(|s| !s.is_empty()).count(),
            expected.len(),
            "no repeats"
        );
        cited_rows += u64::from(!expected.is_empty());
    }
    assert!(
        cited_rows > 0 && cited_rows < csv.counts.rows(),
        "some rows cited, some not"
    );
    let flagged = facts
        .iter()
        .filter(|fact| {
            a.findings.iter().any(|f| {
                f.evidence.facts.contains(&fact.id)
                    && matches!(f.compliance, Compliance::NonCompliant | Compliance::Interim)
            })
        })
        .count();
    assert_eq!(csv.counts.flagged, u64::try_from(flagged).expect("small"));
}

#[test]
fn only_non_compliant_and_interim_verdicts_flag_a_row() {
    let facts = file(
        "sign.sh",
        PathClass::Prod,
        false,
        vec![d(
            Payload::CryptoUse(use_("dsa", Role::DigitalSignature, &[])),
            UsageContext::CodeSigning,
        )],
    );
    let a = judge(&facts);
    // DSA has an NSA finding and a NIST one (A-04); one rule's row is enough here.
    let only: Vec<_> = a
        .findings
        .iter()
        .filter(|f| f.rule.as_str() == "cnsa-alg-not-approved")
        .cloned()
        .collect();
    assert_eq!(a.findings.len(), 2, "{:#?}", a.findings);
    assert_eq!(only.len(), 1);
    for (compliance, flagged) in [
        (Compliance::NonCompliant, 1),
        (Compliance::Interim, 1),
        (Compliance::Compliant, 0),
        (Compliance::NotApplicable, 0),
    ] {
        let mut findings = only.clone();
        findings[0].compliance = compliance;
        let csv = inventory(&facts, &findings);
        assert_eq!(csv.counts.flagged, flagged, "{compliance:?}");
        assert_eq!(
            col(&csv.rows[0], "findings"),
            format!("cnsa-alg-not-approved={}", compliance.as_str())
        );
    }
}

/// GA-07 (2026-12-11 blind audit): a formula after leading blanks, and one
/// after a `;`, which spreadsheets split on where it is the separator.
#[test]
fn a_formula_after_blanks_or_a_semicolon_cannot_run() {
    let mut facts = file(" =1+1.conf", PathClass::Prod, false, vec![group("x25519", 0)]);
    facts.extend(file("a;=1+1.conf", PathClass::Prod, false, vec![group("x25519", 0)]));
    facts.extend(file("|cmd.conf", PathClass::Prod, false, vec![group("x25519", 0)]));
    facts.sort_by_key(|f| f.id);
    let csv = inventory(&facts, &[]);
    let mut files: Vec<&str> = csv.rows.iter().map(|r| col(r, "file")).collect();
    files.sort_unstable();
    assert_eq!(files, ["' =1+1.conf", "'|cmd.conf", "a;'=1+1.conf"]);
    for line in csv.text.lines() {
        for part in line.split(';').skip(1) {
            assert!(part.starts_with('\''), "{line}");
        }
    }
}

#[test]
fn inventory_findings_out_of_order_or_repeated_are_refused() {
    let facts = scan();
    let a = judge(&facts);
    assert!(a.findings.len() >= 2, "the scan gives at least two findings");
    let mut swapped = a.findings.clone();
    swapped.swap(0, 1);
    let mut repeated = a.findings.clone();
    repeated.insert(1, a.findings[0].clone());
    for (bad, previous, next) in [
        (swapped, a.findings[1].id, a.findings[0].id),
        (repeated, a.findings[0].id, a.findings[0].id),
    ] {
        let err = write_inventory_csv(io::sink(), facts.iter().cloned().map(Ok::<_, Infallible>), &bad)
            .expect_err("unsorted");
        let ReportError::Unsorted {
            what,
            previous: p,
            next: n,
        } = err
        else {
            panic!("{err}");
        };
        assert_eq!((what, p, n), ("finding", previous.to_hex(), next.to_hex()));
    }
}

#[test]
fn a_finding_that_cites_a_missing_fact_is_refused() {
    let facts = scan();
    let a = judge(&facts);
    let finding = &a.findings[0];
    let gone = finding.evidence.facts[0];
    let rest: Vec<Fact> = facts.iter().filter(|f| f.id != gone).cloned().collect();
    let err = write_inventory_csv(io::sink(), rest.into_iter().map(Ok::<_, Infallible>), &a.findings)
        .expect_err("a cited fact is missing");
    let ReportError::MissingFact { finding: f, fact } = err else {
        panic!("{err}");
    };
    assert_eq!(fact, gone);
    let first = a
        .findings
        .iter()
        .find(|x| x.evidence.facts.contains(&gone))
        .expect("cites it");
    assert_eq!(f, first.id, "the first finding in id order that cites it");
    // A cited dependency fact counts as read.
    let deps = file("Cargo.lock", PathClass::Prod, false, vec![dependency()]);
    let mut cites_dep = a.findings[0].clone();
    cites_dep.evidence.facts = vec![deps[0].id];
    let counts = write_inventory_csv(io::sink(), deps.into_iter().map(Ok::<_, Infallible>), &[cites_dep])
        .expect("the cited fact was read");
    assert_eq!(counts.dependencies, 1);
    assert_eq!(counts.flagged, 0);
}

#[test]
fn facts_out_of_order_or_repeated_are_refused() {
    let facts = scan();
    let mut swapped = facts.clone();
    swapped.swap(1, 2);
    let mut repeated = facts.clone();
    repeated.insert(1, facts[0].clone());
    for (bad, previous, next) in [
        (swapped, facts[2].id, facts[1].id),
        (repeated, facts[0].id, facts[0].id),
    ] {
        let err = write_inventory_csv(io::sink(), bad.into_iter().map(Ok::<_, Infallible>), &[]).expect_err("unsorted");
        let ReportError::Unsorted {
            what,
            previous: p,
            next: n,
        } = err
        else {
            panic!("{err}");
        };
        assert_eq!((what, p, n), ("fact", previous.to_hex(), next.to_hex()));
    }
}

#[test]
fn a_read_error_is_passed_on() {
    let facts = scan();
    let items = vec![Ok(facts[0].clone()), Err(io::Error::other("disk"))];
    let err = write_inventory_csv(io::sink(), items, &[]).expect_err("read error");
    assert!(matches!(&err, ReportError::Read(e) if e.to_string() == "disk"), "{err}");
}

/// A writer that fails after `left` bytes, or, with `left: usize::MAX`,
/// only when flushed.
struct Full {
    left: usize,
}

impl Write for Full {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::other("full"));
        }
        let n = buf.len().min(self.left);
        self.left -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush"))
    }
}

#[test]
fn a_write_or_flush_error_is_passed_on() {
    let facts = scan();
    let a = judge(&facts);
    let csv = |left| write_inventory_csv(Full { left }, facts.iter().cloned().map(Ok::<_, Infallible>), &[]);
    let ndjson = |left| write_findings_ndjson(Full { left }, &a.findings);
    for (err, expected) in [
        (csv(200).expect_err("full"), "full"),
        (csv(usize::MAX).expect_err("flush"), "flush"),
        (ndjson(10).expect_err("full"), "full"),
        (ndjson(usize::MAX).expect_err("flush"), "flush"),
    ] {
        assert!(matches!(&err, ReportError::Io(e) if e.to_string() == expected), "{err}");
    }
}

#[test]
fn errors_say_what_went_wrong_and_keep_their_cause() {
    use std::error::Error;
    let io_err = ReportError::Io(io::Error::other("full"));
    assert_eq!(io_err.to_string(), "writing the report failed: full");
    assert_eq!(io_err.source().map(ToString::to_string).as_deref(), Some("full"));
    let read = ReportError::Read("disk".into());
    assert_eq!(read.to_string(), "reading the facts failed: disk");
    assert_eq!(read.source().map(ToString::to_string).as_deref(), Some("disk"));
    let unsorted = ReportError::Unsorted {
        what: "fact",
        previous: "b".to_owned(),
        next: "a".to_owned(),
    };
    assert_eq!(
        unsorted.to_string(),
        "fact a comes after b; the input must be in increasing id order"
    );
    assert!(unsorted.source().is_none());
    let facts = scan();
    let a = judge(&facts);
    let missing = ReportError::MissingFact {
        finding: a.findings[0].id,
        fact: facts[0].id,
    };
    assert_eq!(
        missing.to_string(),
        format!(
            "finding {} cites fact {}, which the facts do not hold",
            a.findings[0].id.to_hex(),
            facts[0].id.to_hex()
        )
    );
    assert!(missing.source().is_none());
}

#[test]
fn the_column_counts_characters_from_the_start_of_the_line() {
    // "a\n é x\n": `x` is byte 6, and the 4th character of line 2.
    let path = RelPath::new("c.conf").expect("path");
    let input = FileInput::text(&path, PathClass::Prod, "a\n é x\n".as_bytes());
    let mut sink = FactSink::new(&input);
    let range = ByteRange::new(6, 7).expect("range");
    let g = group("x25519", 0);
    sink.push(FactDraft {
        range,
        payload: g.payload,
        context: g.context,
        confidence: g.confidence,
        derivation: vec![DraftStep {
            step: StepId::new("probe.fact").expect("step"),
            range: Some(range),
        }],
    })
    .expect("push");
    let facts = sink.finish().expect("finish");
    let csv = inventory(&facts, &[]);
    assert_eq!((col(&csv.rows[0], "line"), col(&csv.rows[0], "column")), ("2", "4"));
}

#[test]
fn every_confidence_state_is_written_by_its_wire_name() {
    let states = [
        (Confidence::Proven, "proven"),
        (Confidence::Inferred, "inferred"),
        (Confidence::Candidate, "candidate"),
        (Confidence::Observed, "observed"),
        (
            Confidence::Unresolved {
                reason: UnresolvedReason::NotProven,
            },
            "unresolved",
        ),
    ];
    let drafts = states
        .iter()
        .map(|(c, _)| {
            let mut g = group("x25519", 0);
            g.confidence = *c;
            g
        })
        .collect();
    let mut facts = file("d.conf", PathClass::Prod, false, drafts);
    facts.sort_by_key(|f| f.id);
    let csv = inventory(&facts, &[]);
    assert_eq!(csv.rows.len(), states.len());
    for fact in &facts {
        let (_, name) = states.iter().find(|(s, _)| *s == fact.confidence).expect("a state");
        let row = csv.row(fact);
        assert_eq!(col(row, "confidence"), *name);
        // The wire name is the one the JSON record carries.
        let json = serde_json::to_value(fact.confidence).expect("json");
        assert_eq!(json["state"], *name);
    }
}

/// For the independent check with Python's `csv` module (workbench
/// `tools/csv-oracle.py`): the sample inventory and the rows this crate's
/// reader parsed from it.
#[test]
fn write_the_sample_for_the_csv_oracle() {
    let mut facts = scan();
    for hostile in [" =1+1.conf", "a;=1+1.conf", "|cmd.conf", "b; \"|x.conf"] {
        facts.extend(file(hostile, PathClass::Prod, false, vec![group("x25519", 0)]));
    }
    facts.sort_by_key(|f| f.id);
    let a = judge(&facts);
    let csv = inventory(&facts, &a.findings);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(dir.join("inventory-sample.csv"), &csv.text).expect("write");
    let mut all = vec![INVENTORY_COLUMNS.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>()];
    all.extend(csv.rows);
    std::fs::write(
        dir.join("inventory-sample.json"),
        serde_json::to_string(&all).expect("json"),
    )
    .expect("write");
}

// ---- findings.ndjson ----

#[test]
fn each_ndjson_line_is_a_valid_finding_that_reads_back_equal() {
    let facts = scan();
    let a = judge(&facts);
    assert!(a.findings.len() >= 3, "{}", a.findings.len());
    let mut out = Vec::new();
    let n = write_findings_ndjson(&mut out, &a.findings).expect("ndjson");
    assert_eq!(n, u64::try_from(a.findings.len()).expect("small"));
    let text = String::from_utf8(out).expect("utf-8");
    assert!(text.ends_with('\n') && !text.contains('\r'));
    let validator = validator::Validator::new(schema::BUNDLE).expect("bundle");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), a.findings.len());
    for (line, finding) in lines.iter().zip(&a.findings) {
        let value: Value = serde_json::from_str(line).expect("json");
        assert_eq!(validator.validate("#/$defs/Finding", &value), Ok(()), "{line}");
        let back: Finding = serde_json::from_str(line).expect("strict read");
        assert_eq!(&back, finding);
        assert!(!line.contains('\n') && !line.contains(": "), "compact: {line}");
    }
    let mut empty = Vec::new();
    assert_eq!(write_findings_ndjson(&mut empty, &[]).expect("empty"), 0);
    assert!(empty.is_empty());
}

#[test]
fn findings_out_of_order_or_repeated_are_refused() {
    let a = judge(&scan());
    let mut reversed = a.findings.clone();
    reversed.reverse();
    let mut repeated = a.findings.clone();
    repeated.insert(1, a.findings[0].clone());
    for (bad, previous, next) in [
        (
            reversed,
            a.findings[a.findings.len() - 1].id,
            a.findings[a.findings.len() - 2].id,
        ),
        (repeated, a.findings[0].id, a.findings[0].id),
    ] {
        let err = write_findings_ndjson(io::sink(), &bad).expect_err("unsorted");
        let ReportError::Unsorted {
            what,
            previous: p,
            next: n,
        } = err
        else {
            panic!("{err}");
        };
        assert_eq!((what, p, n), ("finding", previous.to_hex(), next.to_hex()));
    }
}

// ---- findings.json ----

fn head(a: &Assessment) -> DocumentHead {
    let packs = fx_packs::builtin().expect("builtin packs");
    a.document_head(&packs, &Date::new("2026-12-04").expect("date"))
        .expect("head")
}

fn rule(id: &str) -> RuleId {
    RuleId::new(id).expect("rule id")
}

/// ADR-0010: one compact document, valid against the bundle, that reads back
/// equal, with the bytes of serializing the whole document.
#[test]
fn findings_json_is_one_valid_document_that_reads_back_equal() {
    let facts = scan();
    let a = judge(&facts);
    let head = head(&a);
    let mut out = Vec::new();
    write_findings_json(&mut out, &head, &a.findings).expect("findings.json");
    let whole = FindingsDocument::new(head.clone(), a.findings.clone()).expect("document");
    let mut want = serde_json::to_vec(&whole).expect("json");
    want.push(b'\n');
    assert_eq!(out, want, "streamed bytes equal the whole document's");
    let text = String::from_utf8(out).expect("utf-8");
    assert_eq!(text.matches('\n').count(), 1, "compact, one newline at the end");
    let value: Value = serde_json::from_str(&text).expect("json");
    let validator = validator::Validator::new(schema::BUNDLE).expect("bundle");
    assert_eq!(validator.validate("#/$defs/FindingsDocument", &value), Ok(()));
    let keys: Vec<&str> = value.as_object().expect("object").keys().map(String::as_str).collect();
    assert_eq!(keys, ["as_of", "counts", "findings", "packs", "schema_version"]);
    assert!(
        text.starts_with("{\"schema_version\":\"1.5\",\"as_of\":\"2026-12-04\",\"packs\":[{\"id\":\"nist-ir-8547\"")
    );
    let back: FindingsDocument = serde_json::from_str(&text).expect("strict read");
    assert_eq!(back.check(), Ok(()));
    assert_eq!(back, whole);
    assert_eq!(back.findings, a.findings);
}

/// The denominators of the fixture, counted by hand from `scan()`
/// (ADR-0009 §3's "Judges" column).
#[test]
fn findings_json_counts_each_rule_s_scope_by_hand() {
    let a = judge(&scan());
    let c = head(&a).counts;
    assert_eq!(c.facts, 10);
    let judged: Vec<(&str, u64)> = c.rules.iter().map(|(r, n)| (r.as_str(), n.judged)).collect();
    assert_eq!(
        judged,
        [
            // Every crypto-use, like cnsa-alg-not-approved.
            ("alg-transition", 6),
            // root.pem's key only: root.der's has no certificate in its file.
            ("cert-alg-not-approved", 1),
            // Every crypto-use: two groups, the unnamed member, two root keys, DSA.
            ("cnsa-alg-not-approved", 6),
            ("hybrid-not-rfc10024", 1),
            ("root-base-below-3k-p384", 1),
            // Each group has its own derivation step, so each is a list; the
            // unnamed member's list names no group.
            ("tls-pq-off", 2),
            // `versions`; the cipher selector is not judged.
            ("tls-version-below-1.3", 1),
            ("trust-anchor-stale", 1),
            ("weak-groups-offered", 3),
        ]
    );
    assert_eq!(
        (
            c.not_judged.unresolved_algorithms,
            c.not_judged.unjoined_certificate_uses
        ),
        (1, 1)
    );
    assert_eq!(c.unsure.open_group_lists, 1);
    let waiting: Vec<(&str, &str)> = c.waiting.iter().map(|(r, t)| (r.as_str(), t.as_str())).collect();
    assert_eq!(
        waiting,
        [("pq-capable-but-classic-default", "B-05"), ("sup-pqc-unknown", "B-05")]
    );
    // Every finding sits in exactly one cell.
    let cells: u64 = c
        .rules
        .values()
        .flat_map(|r| r.findings.values().flat_map(BTreeMap::values))
        .sum();
    assert_eq!(cells, u64::try_from(a.findings.len()).expect("small"));
    // DSA and X25519, both in production files; RSA is in no CNSA flag list,
    // and root.der's key is unjoined, so no rule judges it.
    let cnsa = &c.rules[&rule("cnsa-alg-not-approved")].findings;
    assert_eq!(
        cnsa,
        &BTreeMap::from([(Compliance::NonCompliant, BTreeMap::from([(PathClass::Prod, 2)]))])
    );
}

/// ADR-0010 §3: what no schema can express is refused before any byte is
/// written.
#[test]
fn findings_json_refuses_a_head_that_does_not_match_its_findings() {
    let a = judge(&scan());
    let good = head(&a);
    let mut reversed = a.findings.clone();
    reversed.reverse();
    let mut off_by_one = good.clone();
    let cell = off_by_one
        .counts
        .rules
        .values_mut()
        .flat_map(|r| r.findings.values_mut().flat_map(BTreeMap::values_mut))
        .next()
        .expect("a cell");
    *cell += 1;
    let mut both = good.clone();
    both.counts
        .waiting
        .insert(rule("tls-pq-off"), Text::new("B-05").expect("text"));
    let mut missing = good.clone();
    missing.counts.rules.remove(&a.findings[0].rule);
    let mut packs = good.clone();
    packs.packs.push(packs.packs[0].clone());
    let mut no_packs = good.clone();
    no_packs.packs.clear();
    for (name, h, findings) in [
        ("reversed findings", &good, &reversed),
        ("a cell off by one", &off_by_one, &a.findings),
        ("a rule judged and waiting", &both, &a.findings),
        ("a finding's rule missing", &missing, &a.findings),
        ("a pack twice", &packs, &a.findings),
        ("no pack", &no_packs, &a.findings),
    ] {
        let mut out = Vec::new();
        let err = write_findings_json(&mut out, h, findings).expect_err(name);
        assert!(matches!(err, ReportError::Contract(_)), "{name}: {err}");
        assert!(out.is_empty(), "{name}: nothing written");
    }
    // No findings at all is a valid document: the denominators still say
    // what was judged.
    let empty = judge(&[]);
    let mut out = Vec::new();
    write_findings_json(&mut out, &head(&empty), &[]).expect("empty");
    let back: FindingsDocument = serde_json::from_slice(&out).expect("read");
    assert!(back.findings.is_empty() && back.counts.rules.values().all(|r| r.judged == 0));
    assert_eq!(back.counts.rules.len(), 9);
}

/// Each of fx-assess's counters lands in its own field of the document: a
/// distinct value per counter, so a swap shows.
#[test]
fn document_head_carries_every_counter_to_its_field() {
    let mut a = judge(&scan());
    let c = &mut a.counts;
    (c.facts, c.unknown_key_size, c.generic_ids, c.open_group_lists) = (11, 12, 13, 14);
    (
        c.unresolved_algorithms,
        c.unjoined_certificate_uses,
        c.signature_sizes_at_issuer,
    ) = (15, 16, 17);
    (c.tls_files_without_groups, c.disabled_versions_not_judged) = (18, 19);
    for (i, n) in c.judged.values_mut().enumerate() {
        *n = 100 + u64::try_from(i).expect("small");
    }
    let judged = c.judged.clone();
    let d = head(&a).counts;
    assert_eq!(d.facts, 11);
    assert_eq!(
        (
            d.unsure.unknown_key_size,
            d.unsure.generic_ids,
            d.unsure.open_group_lists
        ),
        (12, 13, 14)
    );
    let n = d.not_judged;
    assert_eq!(
        (
            n.unresolved_algorithms,
            n.unjoined_certificate_uses,
            n.signature_sizes_at_issuer,
            n.tls_files_without_groups,
            n.disabled_versions_not_judged
        ),
        (15, 16, 17, 18, 19)
    );
    let got: BTreeMap<RuleId, u64> = d.rules.iter().map(|(r, c)| (r.clone(), c.judged)).collect();
    assert_eq!(got, judged);
}

fn cert(seed: &str, ca: Option<bool>, version: u8, self_signed: bool) -> D {
    d(
        Payload::Certificate(Certificate {
            sha256: Digest256::of(seed.as_bytes()),
            format: CertFormat::Pem,
            not_before: Timestamp::new("2020-01-01T00:00:00Z").expect("time"),
            not_after: Timestamp::new("2035-06-30T23:59:59Z").expect("time"),
            basic_constraints: ca.map(|ca| BasicConstraints { ca, path_len: None }),
            self_issued: true,
            mtc_proof: false,
            mtc_authority: false,
            version: Some(version),
            self_signed: Some(self_signed),
        }),
        UsageContext::X509Pki,
    )
}

fn cert_use(seed: &str, role: Role, field: &str) -> D {
    let hex = Digest256::of(seed.as_bytes()).to_hex();
    d(
        Payload::CryptoUse(use_(
            "rsa",
            role,
            &[("cert-sha256", text(&hex)), ("cert-field", text(field))],
        )),
        UsageContext::X509Pki,
    )
}

/// ADR-0009 §3's "Judges" column at its edges, counted by hand.
#[test]
fn judged_counts_follow_the_judges_column_at_its_edges() {
    let mut facts = file(
        "etc/ipsec.conf",
        PathClass::Prod,
        false,
        vec![
            d(
                Payload::CryptoUse(use_("dh", Role::KeyEstablishment, &[])),
                UsageContext::Ipsec,
            ),
            // A hybrid group outside TLS: weak-groups judges it, hybrid does not.
            d(
                Payload::CryptoUse(use_("x25519mlkem768", Role::KeyEstablishment, &[])),
                UsageContext::Ipsec,
            ),
        ],
    );
    facts.extend(file(
        "etc/tls.conf",
        PathClass::Prod,
        false,
        vec![
            setting(Setting::MinVersion, &[ProtocolVersion::Tls12], &[], "ssl_min"),
            setting(Setting::DisabledVersions, &[ProtocolVersion::Tls10], &[], "ssl_off"),
        ],
    ));
    facts.extend(file(
        "pki/certs.pem",
        PathClass::Prod,
        false,
        vec![
            // A key rollover: a self-issued CA another key signed. A CA, not a root.
            cert("rollover", Some(true), 3, false),
            cert_use("rollover", Role::KeyEstablishment, "subject-public-key"),
            cert_use("rollover", Role::DigitalSignature, "signature"),
            // A version 1 root without basicConstraints: a CA and a root (A-49).
            cert("v1", None, 1, true),
            cert_use("v1", Role::DigitalSignature, "subject-public-key"),
            cert_use("v1", Role::DigitalSignature, "signature"),
            // A self-signed leaf: not a CA.
            cert("leaf", Some(false), 3, true),
            cert_use("leaf", Role::DigitalSignature, "subject-public-key"),
        ],
    ));
    // DSA in test code: its finding is counted as test, beside IPsec DH in production.
    facts.extend(file(
        "tests/sign.conf",
        PathClass::Test,
        false,
        vec![d(
            Payload::CryptoUse(use_("dsa", Role::DigitalSignature, &[])),
            UsageContext::CodeSigning,
        )],
    ));
    facts.sort_by_key(|f| f.id);
    let a = judge(&facts);
    let cnsa = &head(&a).counts.rules[&rule("cnsa-alg-not-approved")].findings;
    assert_eq!(
        cnsa,
        &BTreeMap::from([(
            Compliance::NonCompliant,
            BTreeMap::from([(PathClass::Prod, 1), (PathClass::Test, 1)])
        )])
    );
    let judged: Vec<(&str, u64)> = a.counts.judged.iter().map(|(r, n)| (r.as_str(), *n)).collect();
    assert_eq!(
        judged,
        [
            // Every crypto-use, like cnsa-alg-not-approved.
            ("alg-transition", 8),
            // Five certificate uses, all joined.
            ("cert-alg-not-approved", 5),
            // Two IPsec groups, five certificate uses and the test DSA.
            ("cnsa-alg-not-approved", 8),
            // Its only hybrid group is IPsec.
            ("hybrid-not-rfc10024", 0),
            // The version 1 root's subject key only: not its signature, not
            // the rollover's key, not the leaf's.
            ("root-base-below-3k-p384", 1),
            // No TLS group at all.
            ("tls-pq-off", 0),
            // min-version; disabled-versions is never judged.
            ("tls-version-below-1.3", 1),
            // The rollover CA and the version 1 root, not the leaf.
            ("trust-anchor-stale", 2),
            // The two IPsec groups; the rollover's key establishes keys, but in x509-pki.
            ("weak-groups-offered", 2),
        ]
    );
    assert_eq!(a.counts.disabled_versions_not_judged, 1);
}

// ---- cbom.cdx.json and results.sarif (A-09) ----

fn cbom(facts: &[Fact]) -> (Value, CbomCounts, Vec<u8>) {
    let mut out = Vec::new();
    let counts = write_cbom(&mut out, "0.1.0", facts.iter().cloned().map(Ok::<_, Infallible>)).expect("cbom");
    assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 1, "compact, one newline");
    assert!(out.ends_with(b"\n"));
    (serde_json::from_slice(&out).expect("json"), counts, out)
}

fn components(v: &Value) -> Vec<&Value> {
    v["components"].as_array().expect("components").iter().collect()
}

fn component<'a>(v: &'a Value, bom_ref: &str) -> &'a Value {
    components(v)
        .into_iter()
        .find(|c| c["bom-ref"] == bom_ref)
        .unwrap_or_else(|| panic!("no component {bom_ref}"))
}

/// Writes `bytes` to `$FX_A09_OUT/name` when set, for the official
/// validators (`ferrolith-workbench/tools/oracle-a09.py`).
#[expect(
    clippy::disallowed_methods,
    reason = "a test switch for where to write, never part of a report"
)]
fn dump(name: &str, bytes: &[u8]) {
    if let Some(dir) = std::env::var_os("FX_A09_OUT") {
        std::fs::write(std::path::Path::new(&dir).join(name), bytes).expect("dump");
    }
}

#[test]
fn cbom_lists_each_asset_once_with_every_occurrence() {
    let facts = scan();
    let (v, counts, bytes) = cbom(&facts);
    dump("fixture.cdx.json", &bytes);
    assert_eq!(v["bomFormat"], "CycloneDX");
    assert_eq!(v["specVersion"], "1.7");
    assert_eq!(v["version"], 1);
    assert_eq!(v["metadata"]["tools"]["components"][0]["name"], "ferrolith");
    assert!(
        v["metadata"].get("timestamp").is_none() && v.get("serialNumber").is_none(),
        "D6"
    );
    let hex = Digest256::of(ROOT_SEED.as_bytes()).to_hex();
    let refs: Vec<&str> = components(&v)
        .iter()
        .map(|c| c["bom-ref"].as_str().expect("ref"))
        .collect();
    assert_eq!(
        refs,
        [
            "algorithm kem x25519mlkem768",
            "algorithm key-agree x25519",
            "algorithm signature dsa",
            "algorithm signature rsa bits=2048",
            "algorithm unknown unresolved",
            &format!("certificate {hex}"),
            &format!("key {hex}"),
            "library cargo rustls 0.23.1",
            "protocol tls1.2",
            "protocol tls1.3",
        ]
    );
    assert_eq!(
        counts,
        CbomCounts {
            algorithms: 5,
            certificates: 1,
            keys: 1,
            protocols: 2,
            libraries: 1,
            occurrences: 10,
            settings_not_listed: 1,
        }
    );
    let listed: usize = components(&v)
        .iter()
        .map(|c| c["evidence"]["occurrences"].as_array().map_or(0, Vec::len))
        .sum();
    assert_eq!(listed, 10, "every occurrence counted is written");

    let x25519 = component(&v, "algorithm key-agree x25519");
    assert_eq!(x25519["type"], "cryptographic-asset");
    assert_eq!(
        x25519["cryptoProperties"],
        serde_json::json!({ "assetType": "algorithm", "algorithmProperties": {
            "primitive": "key-agree", "algorithmFamily": "ECDH",
            "ellipticCurve": "other/Curve25519", "nistQuantumSecurityLevel": 0 } })
    );
    let hybrid = &component(&v, "algorithm kem x25519mlkem768")["cryptoProperties"]["algorithmProperties"];
    assert_eq!(
        hybrid,
        &serde_json::json!({ "primitive": "kem" }),
        "no family or level for a hybrid"
    );

    // RSA from the PEM's text and the DER's bytes: one asset, ordered by file.
    let rsa = component(&v, "algorithm signature rsa bits=2048");
    assert_eq!(rsa["name"], "rsa-2048");
    assert_eq!(
        rsa["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
        "2048"
    );
    let der = find(&facts, |f| f.file.as_str() == "certs/root.der");
    let pem_key = find(&facts, |f| f.file.as_str() == "certs/root.pem" && alg_is(f, "rsa"));
    assert_eq!(
        rsa["evidence"]["occurrences"],
        serde_json::json!([
            { "location": "certs/root.der", "offset": 0, "additionalContext": format!("fact {}", der.id) },
            { "location": "certs/root.pem", "line": 2, "additionalContext": format!("fact {}", pem_key.id) },
        ])
    );

    // The certificate links its subject key, which links its algorithm.
    let cert = &component(&v, &format!("certificate {hex}"))["cryptoProperties"];
    assert_eq!(cert["assetType"], "certificate");
    let props = &cert["certificateProperties"];
    assert_eq!(props["notValidAfter"], "2035-06-30T23:59:59Z");
    assert_eq!(props["certificateFileExtension"], "pem");
    assert_eq!(
        props["relatedCryptographicAssets"],
        serde_json::json!([{ "type": "publicKey", "ref": format!("key {hex}") }])
    );
    let key = &component(&v, &format!("key {hex}"))["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(
        key,
        &serde_json::json!({ "type": "public-key", "size": 2048,
            "relatedCryptographicAssets": [{ "type": "algorithm", "ref": "algorithm signature rsa bits=2048" }] })
    );

    let tls12 = component(&v, "protocol tls1.2");
    assert_eq!(tls12["name"], "TLS 1.2");
    assert_eq!(
        tls12["cryptoProperties"]["protocolProperties"],
        serde_json::json!({ "type": "tls", "version": "1.2" })
    );
    let occ = &tls12["evidence"]["occurrences"][0];
    assert_eq!(occ["symbol"], "ssl_protocols");
    assert!(
        occ["additionalContext"]
            .as_str()
            .expect("text")
            .starts_with("versions; fact ")
    );
    let lib = component(&v, "library cargo rustls 0.23.1");
    assert_eq!(
        (&lib["type"], &lib["name"], &lib["version"]),
        (&Value::from("library"), &Value::from("rustls"), &Value::from("0.23.1"))
    );
    assert_eq!(
        component(&v, "algorithm signature dsa")["evidence"]["occurrences"][0]["symbol"],
        "-oops"
    );
}

#[test]
fn cbom_refuses_facts_out_of_order() {
    let mut facts = scan();
    facts.swap(0, 1);
    let mut out = Vec::new();
    let err = write_cbom(&mut out, "0.1.0", facts.into_iter().map(Ok::<_, Infallible>)).expect_err("unsorted");
    assert!(matches!(err, ReportError::Unsorted { what: "fact", .. }), "{err}");
}

/// Every registered algorithm in every role it may play: a primitive for
/// each, and the families, curves and quantum levels exactly where the
/// standards give one. A new registry entry fails here until mapped.
#[test]
fn every_registered_algorithm_maps_to_an_asset() {
    let drafts = ALGORITHMS
        .iter()
        .flat_map(|a| {
            a.roles
                .iter()
                .map(|r| d(Payload::CryptoUse(use_(a.id, *r, &[])), UsageContext::Custom))
        })
        .collect();
    let mut facts = file("all.rs", PathClass::Prod, false, drafts);
    facts.sort_by_key(|f| f.id);
    let (v, counts, bytes) = cbom(&facts);
    dump("all-algorithms.cdx.json", &bytes);
    let mut no_family = BTreeSet::new();
    let mut primitives: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut curves = BTreeMap::new();
    let mut levels = BTreeMap::new();
    let mut sets = BTreeMap::new();
    for c in components(&v) {
        let id = c["name"].as_str().expect("name");
        let p = &c["cryptoProperties"]["algorithmProperties"];
        assert_ne!(p["primitive"], "unknown", "{id}");
        primitives
            .entry(id)
            .or_default()
            .insert(p["primitive"].as_str().expect("primitive"));
        if p.get("algorithmFamily").is_none() {
            no_family.insert(id);
        }
        if let Some(curve) = p["ellipticCurve"].as_str() {
            curves.insert(id, curve);
        }
        if let Some(level) = p["nistQuantumSecurityLevel"].as_u64() {
            levels.insert(id, level);
        }
        if let Some(set) = p["parameterSetIdentifier"].as_str() {
            sets.insert(id, set);
        }
    }
    assert_eq!(
        counts.occurrences,
        ALGORITHMS.iter().map(|a| a.roles.len() as u64).sum::<u64>()
    );
    // One asset per primitive: rsa signs and is pke for both key establishment
    // and encryption (+1); blake2b and blake2s hash and mac (+2); blake3
    // hashes, macs and derives keys (+2).
    assert_eq!(counts.algorithms, ALGORITHMS.len() as u64 + 5);
    // Every special case of the role-to-primitive map, and one of each plain case.
    for (id, want) in [
        ("shake128", &["xof"][..]),
        ("sha3-256", &["hash"]),
        ("rc4", &["stream-cipher"]),
        ("chacha20", &["stream-cipher"]),
        ("chacha20-poly1305", &["ae"]),
        ("null-cipher", &["other"]),
        ("aes-128", &["block-cipher"]),
        ("rsa", &["pke", "signature"]),
        ("ml-kem-768", &["kem"]),
        ("mlkem1024nistp384-sha384", &["kem"]),
        ("mlkem768nistp256-sha256", &["kem"]),
        ("mlkem768x25519-sha256", &["kem"]),
        ("x25519mlkem768", &["kem"]),
        ("x25519", &["key-agree"]),
        ("dh", &["key-agree"]),
        ("blake3", &["hash", "kdf", "mac"]),
        ("hmac", &["mac"]),
        ("pbkdf2", &["kdf"]),
        ("ml-dsa-65", &["signature"]),
    ] {
        let got: Vec<&str> = primitives[id].iter().copied().collect();
        assert_eq!(got, want, "{id}");
    }
    assert_eq!(
        no_family.into_iter().collect::<Vec<_>>(),
        [
            "argon2d",
            "argon2i",
            "argon2id",
            "bn254",
            "mlkem1024nistp384-sha384",
            "mlkem768nistp256-sha256",
            "mlkem768x25519-sha256",
            "null-cipher",
            "rsa",
            "scrypt",
            "secp256r1mlkem768",
            "secp384r1mlkem1024",
            "x25519kyber768draft00",
            "x25519mlkem768"
        ]
    );
    let mut want_curves = BTreeMap::new();
    for kind in ["ecdh", "ecdsa"] {
        for (suffix, curve) in [
            ("brainpoolp256r1", "brainpool/brainpoolP256r1"),
            ("brainpoolp384r1", "brainpool/brainpoolP384r1"),
            ("brainpoolp512r1", "brainpool/brainpoolP512r1"),
            ("p256", "nist/P-256"),
            ("p384", "nist/P-384"),
            ("p521", "nist/P-521"),
            ("secp256k1", "secg/secp256k1"),
        ] {
            want_curves.insert(format!("{kind}-{suffix}"), curve);
        }
    }
    for (id, curve) in [
        ("bls12-381", "bls/BLS12-381"),
        ("bn254", "bn/bn254"),
        ("ed25519", "other/Ed25519"),
        ("ed448", "other/Ed448"),
        ("x25519", "other/Curve25519"),
        ("x448", "other/Curve448"),
    ] {
        want_curves.insert(id.to_owned(), curve);
    }
    let got_curves: BTreeMap<String, &str> = curves.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    assert_eq!(got_curves, want_curves);
    // 0 for all Shor breaks; FIPS 203, 204 and 205 categories; AES's.
    let mut want_levels: BTreeMap<&str, u64> = ALGORITHMS
        .iter()
        .filter(|a| a.shor_vulnerable)
        .map(|a| (a.id, 0))
        .collect();
    // rsa's two assets share the name.
    for (id, level) in [
        ("aes-128", 1),
        ("aes-192", 3),
        ("aes-256", 5),
        ("ml-kem-512", 1),
        ("ml-kem-768", 3),
        ("ml-kem-1024", 5),
        ("ml-dsa-44", 2),
        ("ml-dsa-65", 3),
        ("ml-dsa-87", 5),
    ] {
        want_levels.insert(id, level);
    }
    for hash in ["sha2", "shake"] {
        for (bits, level) in [("128", 1), ("192", 3), ("256", 5)] {
            for speed in ["f", "s"] {
                let id = format!("slh-dsa-{hash}-{bits}{speed}");
                let id = ALGORITHMS.iter().find(|a| a.id == id).expect("registered").id;
                want_levels.insert(id, level);
            }
        }
    }
    assert_eq!(levels, want_levels);
    for (id, set) in [
        ("aes-192", "192"),
        ("ml-kem-768", "768"),
        ("ml-dsa-65", "65"),
        ("slh-dsa-shake-256s", "SHAKE-256s"),
        ("slh-dsa-sha2-128f", "SHA2-128f"),
        ("sha-512/224", "512/224"),
        ("sha3-384", "384"),
        ("shake128", "128"),
        ("kmac256", "256"),
        ("ripemd-160", "160"),
    ] {
        assert_eq!(sets.get(id), Some(&set), "{id}");
    }
    for id in ["sha-1", "aes", "ml-kem", "slh-dsa", "rsa", "blake2b"] {
        assert_eq!(sets.get(id), None, "{id}");
    }
}

fn sarif_rules(a: &Assessment) -> Vec<(String, &'static str)> {
    a.counts
        .judged
        .keys()
        .map(|r| {
            (
                r.as_str().to_owned(),
                rule_summary(r.as_str()).expect("every judged rule has a summary"),
            )
        })
        .collect()
}

fn sarif(findings: &[Finding], rules: &[(String, &str)]) -> Result<(Value, Vec<u8>), ReportError> {
    let rules: Vec<SarifRule<'_>> = rules.iter().map(|(id, summary)| SarifRule { id, summary }).collect();
    let packs = fx_packs::builtin().expect("packs");
    let clauses: Vec<_> = packs.iter().flat_map(|p| p.records()).cloned().collect();
    let mut out = Vec::new();
    let n = write_sarif(&mut out, "0.1.0", &rules, &clauses, findings)?;
    assert_eq!(n, findings.len() as u64);
    let v: Value = serde_json::from_slice(&out).expect("json");
    Ok((v, out))
}

#[test]
fn sarif_holds_one_result_per_finding_where_it_is() {
    let a = judge(&scan());
    let rules = sarif_rules(&a);
    let (v, bytes) = sarif(&a.findings, &rules).expect("sarif");
    dump("fixture.sarif", &bytes);
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    assert_eq!(run["columnKind"], "unicodeCodePoints");
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "Ferrolith");
    let ids: Vec<&str> = driver["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids, rules.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>());
    let text = |id: &str| {
        driver["rules"][ids.iter().position(|r| *r == id).expect("listed")]["shortDescription"]["text"].clone()
    };
    assert_eq!(
        text("cnsa-alg-not-approved"),
        "Uses an algorithm that CNSA 2.0 does not approve"
    );
    assert_eq!(
        text("alg-transition"),
        "Uses an algorithm on a dated transition: deprecated, then disallowed"
    );
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), a.findings.len());
    for (r, f) in results.iter().zip(&a.findings) {
        assert_eq!(r["ruleId"], f.rule.as_str());
        assert_eq!(
            ids[usize::try_from(r["ruleIndex"].as_u64().expect("index")).expect("small")],
            f.rule.as_str()
        );
        assert_eq!(r["partialFingerprints"][FINGERPRINT], f.id.to_string());
        assert_eq!(
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
            "SRCROOT"
        );
    }

    // The DSA use in the file whose name tries to start a formula.
    let dsa = a
        .findings
        .iter()
        .find(|f| f.file.as_str().starts_with('='))
        .expect("dsa finding");
    let r = &results[a.findings.iter().position(|f| f.id == dsa.id).expect("index")];
    assert_eq!((&r["kind"], &r["level"]), (&Value::from("fail"), &Value::from("error")));
    let loc = &r["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "=calc,%22x%22.conf");
    assert_eq!(
        loc["region"],
        serde_json::json!({ "startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 7 })
    );
    let text = r["message"]["text"].as_str().expect("text");
    let clause = dsa.requirement[0].as_str();
    assert!(text.starts_with(&format!("Non-compliant with {clause}")), "{text}");
    let packs = fx_packs::builtin().expect("packs");
    let summary = packs
        .iter()
        .flat_map(|p| p.records())
        .find(|c| c.id.as_str() == clause)
        .expect("clause")
        .summary
        .as_str()
        .to_owned();
    assert!(text.ends_with(&summary), "{text}");
    assert_eq!(r["properties"]["pathClass"], "prod");
    assert_eq!(r["properties"]["scorePermille"], dsa.score_permille);

    // A finding in a binary file has no lines: a byte region instead.
    let mut binary = dsa.clone();
    binary.span.lines = None;
    let (v, _) = sarif(std::slice::from_ref(&binary), &rules).expect("sarif");
    assert_eq!(
        v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"],
        serde_json::json!({ "byteOffset": binary.span.start, "byteLength": binary.span.end - binary.span.start })
    );
}

#[test]
fn sarif_kind_and_level_follow_the_verdict() {
    let a = judge(&scan());
    let rules = sarif_rules(&a);
    let one = a.findings[0].clone();
    let verdicts = [
        (Compliance::NonCompliant, "fail", "error", "Non-compliant with "),
        (Compliance::Interim, "fail", "warning", "Interim under "),
        (Compliance::Compliant, "pass", "none", "Compliant with "),
        (Compliance::NotApplicable, "notApplicable", "none", "Not applicable: "),
    ];
    for (compliance, kind, level, words) in verdicts {
        let mut f = one.clone();
        f.compliance = compliance;
        let (v, bytes) = sarif(std::slice::from_ref(&f), &rules).expect("sarif");
        dump(&format!("verdict-{}.sarif", compliance.as_str()), &bytes);
        let r = &v["runs"][0]["results"][0];
        assert_eq!(
            (r["kind"].as_str(), r["level"].as_str()),
            (Some(kind), Some(level)),
            "{compliance:?}"
        );
        assert!(
            r["message"]["text"].as_str().expect("text").starts_with(words),
            "{compliance:?}"
        );
        assert_eq!(r["properties"]["compliance"], compliance.as_str());
    }
}

#[test]
fn cbom_primitive_falls_back_to_the_only_role_the_registry_allows() {
    // Review of #87 (M2): an unresolved role takes the algorithm's only role;
    // an algorithm with several roles stays unknown.
    let unsure = |alg: &str| {
        let mut u = use_(alg, Role::Hash, &[]);
        u.role = unknown(UnresolvedReason::DynamicValue);
        d(Payload::CryptoUse(u), UsageContext::Custom)
    };
    let mut facts = file(
        "src/any.rs",
        PathClass::Prod,
        false,
        vec![unsure("sha-256"), unsure("aes-256"), unsure("rsa")],
    );
    facts.sort_by_key(|f| f.id);
    let (v, _, _) = cbom(&facts);
    let primitive = |r: &str| component(&v, r)["cryptoProperties"]["algorithmProperties"]["primitive"].clone();
    assert_eq!(primitive("algorithm hash sha-256"), "hash");
    assert_eq!(primitive("algorithm block-cipher aes-256"), "block-cipher");
    assert_eq!(primitive("algorithm unknown rsa"), "unknown");
}

#[test]
fn sarif_refuses_an_unknown_clause_wherever_it_sits() {
    // Review of #87 (M4): a finding whose first clause is known and whose
    // second is not is refused too, before a byte is written.
    let a = judge(&scan());
    let rules = sarif_rules(&a);
    let mut f = a.findings[0].clone();
    let known = f.requirement[0].clone();
    let stray = fx_core::ClauseId::new("nsa-pp-26-4956/zz-no-such-clause").expect("clause");
    assert!(known < stray, "the requirement stays sorted");
    f.requirement = vec![known, stray];
    let err = sarif(std::slice::from_ref(&f), &rules).expect_err("unknown second clause");
    assert!(
        matches!(&err, ReportError::Unknown { what: "clause", id, .. } if id == "nsa-pp-26-4956/zz-no-such-clause"),
        "{err}"
    );
    let r: Vec<SarifRule<'_>> = rules.iter().map(|(id, summary)| SarifRule { id, summary }).collect();
    let packs = fx_packs::builtin().expect("packs");
    let clauses: Vec<_> = packs.iter().flat_map(|p| p.records()).cloned().collect();
    let mut out = Vec::new();
    assert!(write_sarif(&mut out, "0.1.0", &r, &clauses, &[f]).is_err());
    assert!(out.is_empty());
}

#[test]
fn sarif_refuses_what_it_cannot_describe() {
    let a = judge(&scan());
    let rules = sarif_rules(&a);
    let mut reversed = a.findings.clone();
    reversed.reverse();
    assert!(matches!(
        sarif(&reversed, &rules),
        Err(ReportError::Unsorted { what: "finding", .. })
    ));
    let mut rules_reversed = rules.clone();
    rules_reversed.reverse();
    assert!(matches!(
        sarif(&a.findings, &rules_reversed),
        Err(ReportError::Unsorted { what: "rule", .. })
    ));
    let without_cnsa: Vec<_> = rules
        .iter()
        .filter(|(id, _)| id != "cnsa-alg-not-approved")
        .cloned()
        .collect();
    assert!(matches!(
        sarif(&a.findings, &without_cnsa),
        Err(ReportError::Unknown { what: "rule", .. })
    ));
    let mut stray = a.findings[0].clone();
    stray.requirement = vec![fx_core::ClauseId::new("nsa-pp-26-4956/no-such-clause").expect("clause")];
    let err = sarif(&[stray], &rules).expect_err("unknown clause");
    assert!(matches!(err, ReportError::Unknown { what: "clause", .. }), "{err}");
    // Nothing is written before the checks pass.
    let r: Vec<SarifRule<'_>> = without_cnsa
        .iter()
        .map(|(id, summary)| SarifRule { id, summary })
        .collect();
    let mut out = Vec::new();
    assert!(write_sarif(&mut out, "0.1.0", &r, &[], &a.findings).is_err());
    assert!(out.is_empty());
}

#[test]
fn sarif_uris_are_percent_encoded_per_rfc_3986() {
    for (path, want) in [
        ("src/main.rs", "src/main.rs"),
        ("a b/c#d%e?.rs", "a%20b/c%23d%25e%3F.rs"),
        ("x:y/z.conf", "x%3Ay/z.conf"),
        ("@scope/pkg(1)/[a]~_-.js", "@scope/pkg(1)/%5Ba%5D~_-.js"),
        ("名前/ü.pem", "%E5%90%8D%E5%89%8D/%C3%BC.pem"),
        ("q\"<>\\^`{|}.txt", "q%22%3C%3E%5C%5E%60%7B%7C%7D.txt"),
    ] {
        assert_eq!(uri(path), want, "{path}");
    }
}

#[test]
fn cbom_modes_map_to_the_enum_or_other() {
    let mut facts = file(
        "src/crypt.rs",
        PathClass::Prod,
        false,
        vec![
            d(
                Payload::CryptoUse(use_("aes-256", Role::SymmetricEncryption, &[("mode", text("GCM"))])),
                UsageContext::Custom,
            ),
            d(
                Payload::CryptoUse(use_("aes-256", Role::SymmetricEncryption, &[("mode", text("gcm"))])),
                UsageContext::Custom,
            ),
            d(
                Payload::CryptoUse(use_("aes-256", Role::SymmetricEncryption, &[("mode", text("xts"))])),
                UsageContext::Custom,
            ),
            d(
                Payload::CryptoUse(use_("aes-128", Role::SymmetricEncryption, &[("mode", text("ccm-8"))])),
                UsageContext::Custom,
            ),
            d(
                Payload::CryptoUse(use_("aes-128", Role::SymmetricEncryption, &[("mode", text("cbc"))])),
                UsageContext::Custom,
            ),
        ],
    );
    facts.sort_by_key(|f| f.id);
    let (v, counts, _) = cbom(&facts);
    assert_eq!(counts.algorithms, 4, "a mode is part of the asset; GCM and gcm are one");
    // CycloneDX 1.7: "authenticated encryption (ae, e.g. AES-GCM)".
    let gcm = component(&v, "algorithm ae aes-256 mode=gcm");
    assert_eq!(gcm["name"], "aes-256-gcm");
    assert_eq!(gcm["cryptoProperties"]["algorithmProperties"]["primitive"], "ae");
    assert_eq!(
        component(&v, "algorithm ae aes-128 mode=ccm-8")["cryptoProperties"]["algorithmProperties"]["primitive"],
        "ae"
    );
    assert_eq!(
        component(&v, "algorithm block-cipher aes-128 mode=cbc")["cryptoProperties"]["algorithmProperties"]["mode"],
        "cbc"
    );
    let p = &gcm["cryptoProperties"]["algorithmProperties"];
    assert_eq!(
        (&p["mode"], &p["parameterSetIdentifier"], &p["nistQuantumSecurityLevel"]),
        (&Value::from("gcm"), &Value::from("256"), &Value::from(5))
    );
    assert_eq!(
        component(&v, "algorithm block-cipher aes-256 mode=xts")["cryptoProperties"]["algorithmProperties"]["mode"],
        "other"
    );
}

#[test]
fn cbom_links_certificates_only_to_what_was_read() {
    let hex = Digest256::of(ROOT_SEED.as_bytes()).to_hex();
    let absent = Digest256::of(b"absent").to_hex();
    let key = |alg: &str, field: &str, cert: &str, bits: u64| {
        d(
            Payload::CryptoUse(use_(
                alg,
                Role::DigitalSignature,
                &[
                    ("cert-sha256", text(cert)),
                    ("cert-field", text(field)),
                    ("key-bits", ParamValue::Int(bits)),
                ],
            )),
            UsageContext::X509Pki,
        )
    };
    let mut facts = file(
        "certs/chain.pem",
        PathClass::Prod,
        false,
        vec![
            root(),
            key("rsa", "subject-public-key", &hex, 2048),
            // A second read of the same key disagrees on its size.
            key("rsa", "subject-public-key", &hex, 4096),
            key("ecdsa-p384", "signature", &hex, 384),
            // A use whose certificate was not read links nothing.
            key("rsa", "subject-public-key", &absent, 2048),
            setting(Setting::DisabledVersions, &[ProtocolVersion::Tls10], &[], "ssl_off"),
            setting(Setting::MinVersion, &[ProtocolVersion::Tls12], &[], "ssl_min"),
        ],
    );
    facts.sort_by_key(|f| f.id);
    let (v, counts, bytes) = cbom(&facts);
    dump("links.cdx.json", &bytes);
    assert_eq!((counts.keys, counts.protocols, counts.settings_not_listed), (1, 1, 1));
    assert!(
        components(&v)
            .iter()
            .all(|c| !c["bom-ref"].as_str().expect("ref").contains(&absent))
    );
    assert!(
        components(&v).iter().all(|c| c["bom-ref"] != "protocol tls1.0"),
        "disabled-versions enables nothing"
    );
    let cert = &component(&v, &format!("certificate {hex}"))["cryptoProperties"]["certificateProperties"];
    assert_eq!(
        cert["relatedCryptographicAssets"],
        serde_json::json!([
            { "type": "algorithm", "ref": "algorithm signature ecdsa-p384 bits=384" },
            { "type": "publicKey", "ref": format!("key {hex}") },
        ])
    );
    let key = &component(&v, &format!("key {hex}"))["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert!(key.get("size").is_none(), "two sizes read: none claimed");
    assert_eq!(
        key["relatedCryptographicAssets"],
        serde_json::json!([
            { "type": "algorithm", "ref": "algorithm signature rsa bits=2048" },
            { "type": "algorithm", "ref": "algorithm signature rsa bits=4096" },
        ])
    );
    assert_eq!(
        component(&v, "protocol tls1.2")["evidence"]["occurrences"][0]["additionalContext"]
            .as_str()
            .map(|s| s.starts_with("min-version; fact ")),
        Some(true)
    );
}
