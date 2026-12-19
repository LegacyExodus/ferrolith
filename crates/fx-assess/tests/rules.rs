//! Probe pairs for every rule (ADR-0009 §6, R1): each rule fires on its
//! positive facts, and stays silent or compliant on its negative ones. The
//! facts are hand-made, because no extractor emits certificates or TLS
//! settings yet (B-01, B-02a).

use fx_assess::{AssessError, Assessment, IMPLEMENTED, WAITING, assess};
use fx_core::{
    AlgorithmId, BasicConstraints, ByteRange, CertFormat, Certificate, Compliance, Confidence, CryptoUse, Date,
    Digest256, DraftStep, Fact, FactDraft, FactSink, FileInput, Finding, ParamName, ParamText, ParamValue, PathClass,
    Payload, ProfileId, ProtocolSetting, ProtocolVersion, RelPath, Resolved, Role, Route, Setting, Severity, StepId,
    Symbol, Timestamp, UnresolvedReason, UsageContext, Via,
};
use fx_packs::Pack;
use std::collections::BTreeSet;
use std::convert::Infallible;

const AS_OF: &str = "2026-12-04";
const NOT_PROVEN: Confidence = Confidence::Unresolved {
    reason: UnresolvedReason::NotProven,
};

// ---- building facts ----

fn known<T>(value: T) -> Resolved<T> {
    Resolved::known(value, Via::Literal, Confidence::Proven).expect("known")
}

fn unknown<T>() -> Resolved<T> {
    Resolved::unknown(UnresolvedReason::DynamicValue)
}

fn int(n: u64) -> ParamValue {
    ParamValue::Int(n)
}

fn text(s: &str) -> ParamValue {
    ParamValue::Text(ParamText::new(s).expect("text"))
}

/// One fact to be: what it says, its context and its confidence.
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

fn use_(alg: &str, role: Role, params: &[(&str, ParamValue)]) -> Payload {
    Payload::CryptoUse(CryptoUse {
        algorithm: known(AlgorithmId::new(alg).expect("alg")),
        role: known(role),
        params: params
            .iter()
            .map(|(k, v)| (ParamName::new(*k).expect("name"), known(v.clone())))
            .collect(),
        provider: unknown(),
        symbol: None,
    })
}

fn group(alg: &str, position: Option<u64>) -> D {
    let params: Vec<(&str, ParamValue)> = position.map(|p| ("position", int(p))).into_iter().collect();
    d(use_(alg, Role::KeyEstablishment, &params), UsageContext::Tls)
}

/// A group in an OpenSSL tuple (`/` separates them; 1-based).
fn group_in(alg: &str, position: Option<u64>, tuple: u64) -> D {
    in_tuple(group(alg, position), tuple)
}

fn in_tuple(mut g: D, tuple: u64) -> D {
    if let Payload::CryptoUse(u) = &mut g.payload {
        u.params
            .insert(ParamName::new("tuple").expect("name"), known(int(tuple)));
    }
    g
}

/// A group after OpenSSL `DEFAULT`: B-02a leaves its `position` unresolved.
fn group_after_default(alg: &str) -> D {
    let mut g = group(alg, None);
    if let Payload::CryptoUse(u) = &mut g.payload {
        u.params.insert(ParamName::new("position").expect("name"), unknown());
    }
    g
}

/// A version 3 certificate's fact and its fingerprint in hex. A self-issued
/// one is self-signed here; [`cert_as`] separates the two.
fn cert(seed: &str, ca: bool, self_issued: bool, not_after: &str) -> (D, String) {
    cert_as(seed, Some(ca), Some(3), self_issued, Some(self_issued), not_after)
}

/// Any certificate fact: `ca` is `None` without basicConstraints, and
/// `version` and `self_signed` are `None` in a 1.1 record.
fn cert_as(
    seed: &str,
    ca: Option<bool>,
    version: Option<u8>,
    self_issued: bool,
    self_signed: Option<bool>,
    not_after: &str,
) -> (D, String) {
    let sha256 = Digest256::of(seed.as_bytes());
    let hex = sha256.to_hex();
    let payload = Payload::Certificate(Certificate {
        sha256,
        format: CertFormat::Pem,
        not_before: Timestamp::new("2020-01-01T00:00:00Z").expect("time"),
        not_after: Timestamp::new(not_after).expect("time"),
        basic_constraints: ca.map(|ca| BasicConstraints { ca, path_len: None }),
        self_issued,
        mtc_proof: false,
        mtc_authority: false,
        version,
        self_signed,
    });
    (d(payload, UsageContext::X509Pki), hex)
}

/// One algorithm of a certificate (Q-E8): `field` is `subject-public-key` or `signature`.
fn cert_use(hex: &str, field: &str, alg: &str, bits: Option<u64>) -> D {
    cert_use_as(hex, field, alg, Role::DigitalSignature, bits)
}

fn cert_use_as(hex: &str, field: &str, alg: &str, role: Role, bits: Option<u64>) -> D {
    let mut params = vec![("cert-sha256", text(hex)), ("cert-field", text(field))];
    params.extend(bits.map(|b| ("key-bits", int(b))));
    d(use_(alg, role, &params), UsageContext::X509Pki)
}

fn setting(setting: Setting, versions: &[ProtocolVersion]) -> D {
    let items = if setting == Setting::CipherSelector {
        vec![ParamText::new("HIGH").expect("token")]
    } else {
        Vec::new()
    };
    let payload = Payload::ProtocolSetting(ProtocolSetting {
        protocol: UsageContext::Tls,
        setting,
        versions: versions.to_vec(),
        items,
        symbol: Symbol::new("ssl_protocols").expect("symbol"),
    });
    d(payload, UsageContext::Tls)
}

/// The facts of one file, one per line, in the order given: one directive.
fn file(path: &str, class: PathClass, drafts: Vec<D>) -> Vec<Fact> {
    lists(path, class, vec![drafts])
}

/// The facts of one file, one per line, each inner list one directive: as
/// `fx-config` writes them, the first derivation step spans the directive,
/// the second the fact's own value.
fn lists(path: &str, class: PathClass, lists: Vec<Vec<D>>) -> Vec<Fact> {
    let at = |n: usize| u64::try_from(n).expect("small");
    let mut raw = String::new();
    let mut placed = Vec::new();
    for list in lists {
        let first = raw.len();
        let mut ranges = Vec::new();
        for draft in list {
            let start = raw.len();
            raw.push_str(&format!("line {}\n", placed.len() + ranges.len()));
            ranges.push((draft, ByteRange::new(at(start), at(raw.len() - 1)).expect("range")));
        }
        let directive = ByteRange::new(at(first), at(raw.len().saturating_sub(1).max(first))).expect("range");
        placed.extend(ranges.into_iter().map(|(d, r)| (d, r, directive)));
    }
    let path = RelPath::new(path).expect("path");
    let input = FileInput::text(&path, class, raw.as_bytes());
    let mut sink = FactSink::new(&input);
    for (draft, range, directive) in placed {
        sink.push(FactDraft {
            range,
            payload: draft.payload,
            context: draft.context,
            confidence: draft.confidence,
            derivation: vec![
                DraftStep {
                    step: StepId::new("probe.directive").expect("step"),
                    range: Some(directive),
                },
                DraftStep {
                    step: StepId::new("probe.value").expect("step"),
                    range: Some(range),
                },
            ],
        })
        .expect("push");
    }
    sink.finish().expect("finish")
}

fn prod(drafts: Vec<D>) -> Vec<Fact> {
    file("src/app.conf", PathClass::Prod, drafts)
}

// ---- running ----

fn nsa() -> Vec<Pack> {
    fx_packs::builtin().expect("builtin packs")
}

fn run_with(facts: &[Fact], packs: &[Pack], as_of: &str) -> Assessment {
    let date = Date::new(as_of).expect("date");
    assess(|| facts.iter().cloned().map(Ok::<_, Infallible>), packs, &date).expect("assess")
}

fn run(facts: &[Fact]) -> Assessment {
    run_with(facts, &nsa(), AS_OF)
}

fn of<'a>(a: &'a Assessment, rule: &str) -> Vec<&'a Finding> {
    a.findings.iter().filter(|f| f.rule.as_str() == rule).collect()
}

/// The one finding of `rule`.
fn one(a: &Assessment, rule: &str) -> Finding {
    let found = of(a, rule);
    assert_eq!(found.len(), 1, "{rule}: {:#?}", a.findings);
    found[0].clone()
}

fn none(a: &Assessment, rule: &str) {
    assert!(of(a, rule).is_empty(), "{rule} should not fire: {:#?}", of(a, rule));
}

fn requirement(f: &Finding) -> Vec<String> {
    f.requirement.iter().map(|c| c.as_str().to_owned()).collect()
}

/// A pack of one or more records written as TOML, for dates and merging.
fn pack(records: &str) -> Pack {
    let text = format!("[pack]\nid = \"probe\"\ntitle = \"Probe\"\nversion = \"0.1.0\"\n{records}");
    fx_packs::load("probe.toml", &text).expect("probe pack")
}

fn record(id: &str, rule: &str, algorithms: &str, extra: &str) -> String {
    format!(
        "[[record]]\nid = \"probe/{id}\"\nsummary = \"A probe record.\"\ntests = [\"{rule}\"]\nprofiles = [\"nss\"]\npack_version = \"0.1.0\"\n{extra}\n[record.source]\ndocument = \"Probe\"\nversion = \"1\"\nsection = \"1\"\n[record.applies_to]\nalgorithms = [{algorithms}]\nroles = []\ncontexts = []\n"
    )
}

// ---- the rule ids ----

#[test]
fn every_rule_a_builtin_pack_names_is_implemented_or_waits_on_a_named_item() {
    let named: BTreeSet<String> = nsa()
        .iter()
        .flat_map(Pack::records)
        .flat_map(|r| r.tests.iter().map(|t| t.as_str().to_owned()))
        .collect();
    for rule in &named {
        let waits = WAITING.iter().any(|(w, _)| w == rule);
        assert!(
            IMPLEMENTED.contains(&rule.as_str()) || waits,
            "{rule} is neither implemented nor waiting"
        );
    }
    // Nothing implemented is dead: every id is named by a built-in pack.
    for rule in IMPLEMENTED {
        assert!(named.contains(*rule), "{rule} is implemented but no pack names it");
    }
    let a = run(&[]);
    assert!(a.findings.is_empty());
    assert_eq!(a.counts.facts, 0);
    let waiting: Vec<(&str, &str)> = a.counts.waiting.iter().map(|(r, b)| (r.as_str(), *b)).collect();
    assert_eq!(waiting, WAITING.to_vec(), "the waiting rules are listed, never skipped");
}

#[test]
fn a_rule_that_is_neither_implemented_nor_waiting_is_refused() {
    let p = pack(&record("r", "no-such-rule", "\"dsa\"", ""));
    let date = Date::new(AS_OF).expect("date");
    let none: Vec<Result<Fact, Infallible>> = Vec::new();
    match assess(|| none.clone(), &[p], &date) {
        Err(e @ AssessError::UnknownRule { .. }) => {
            assert_eq!(
                e.to_string(),
                "probe/r names rule no-such-rule, which is not implemented"
            );
        }
        other => panic!("expected UnknownRule, got {other:?}"),
    }
}

#[test]
fn a_read_error_stops_the_assessment() {
    let date = Date::new(AS_OF).expect("date");
    let broken = || vec![Err::<Fact, std::io::Error>(std::io::Error::other("disk"))];
    match assess(broken, &nsa(), &date) {
        Err(e @ AssessError::Read(_)) => assert_eq!(e.to_string(), "reading facts: disk"),
        other => panic!("expected Read, got {other:?}"),
    }
}

// ---- cnsa-alg-not-approved ----

#[test]
fn cnsa_alg_flags_dsa_and_proves_it() {
    let a = run(&prod(vec![d(
        use_("dsa", Role::DigitalSignature, &[]),
        UsageContext::CodeSigning,
    )]));
    let f = one(&a, "cnsa-alg-not-approved");
    assert_eq!(requirement(&f), ["nsa-pp-26-4956/a1-flag-dsa"]);
    assert_eq!(f.compliance, Compliance::NonCompliant);
    assert_eq!(f.confidence, Confidence::Proven);
    assert_eq!(f.route, Route::SourceChange);
    assert_eq!(f.score_permille, 800, "high, non-compliant, proven, production");
    let nss = ProfileId::new("nss").expect("profile");
    assert_eq!(f.severity_by_profile.get(&nss), Some(&Severity::High));
    assert_eq!(f.evidence.facts.len(), 1);
    assert_eq!(f.evidence.derivation[0].step.as_str(), "assess.cnsa-alg-not-approved");
}

#[test]
fn cnsa_alg_leaves_approved_and_unresolved_algorithms_alone() {
    let mut facts = prod(vec![
        d(use_("ecdsa-p384", Role::DigitalSignature, &[]), UsageContext::Jose),
        d(use_("ml-dsa-87", Role::DigitalSignature, &[]), UsageContext::Jose),
        d(
            use_("rsa", Role::DigitalSignature, &[("key-bits", int(2048))]),
            UsageContext::Jose,
        ),
        d(use_("aes-256", Role::SymmetricEncryption, &[]), UsageContext::Jose),
    ]);
    // An unresolved algorithm is never guessed into a match (ADR-0009 §2).
    let mut blind = d(use_("dsa", Role::DigitalSignature, &[]), UsageContext::Jose);
    if let Payload::CryptoUse(u) = &mut blind.payload {
        u.algorithm = unknown();
    }
    facts.extend(file("src/blind.js", PathClass::Prod, vec![blind]));
    let a = run(&facts);
    none(&a, "cnsa-alg-not-approved");
    assert_eq!(a.counts.facts, 5);
    // Counted once, whatever the number of rules; the four resolved uses are not (A-34).
    assert_eq!(a.counts.unresolved_algorithms, 1);
}

#[test]
fn a_generic_curve_is_flagged_but_never_proven() {
    let a = run(&prod(vec![d(
        use_("ecdsa", Role::DigitalSignature, &[]),
        UsageContext::Jose,
    )]));
    let f = one(&a, "cnsa-alg-not-approved");
    assert_eq!(
        f.compliance,
        Compliance::NonCompliant,
        "a generic id is never compliant"
    );
    assert_eq!(f.confidence, NOT_PROVEN, "the curve may be P-384");
    assert_eq!(
        f.route,
        Route::Unknown {
            reason: UnresolvedReason::NotProven
        }
    );
    assert_eq!(f.score_permille, 320);
    assert_eq!(a.counts.generic_ids, 1);
    assert_eq!(a.counts.unknown_key_size, 0);
}

#[test]
fn dh_is_judged_by_its_size_and_an_unknown_size_is_flagged_unresolved() {
    let small = run(&prod(vec![d(
        use_("dh", Role::KeyEstablishment, &[("key-bits", int(2048))]),
        UsageContext::Ssh,
    )]));
    assert_eq!(one(&small, "cnsa-alg-not-approved").confidence, Confidence::Proven);
    let edge = run(&prod(vec![d(
        use_("dh", Role::KeyEstablishment, &[("key-bits", int(3071))]),
        UsageContext::Ssh,
    )]));
    assert_eq!(
        one(&edge, "cnsa-alg-not-approved").confidence,
        Confidence::Proven,
        "max is inclusive"
    );
    let big = run(&prod(vec![d(
        use_("dh", Role::KeyEstablishment, &[("key-bits", int(3072))]),
        UsageContext::Ssh,
    )]));
    none(&big, "cnsa-alg-not-approved");
    let blind = run(&prod(vec![d(
        use_("dh", Role::KeyEstablishment, &[]),
        UsageContext::Ssh,
    )]));
    let f = one(&blind, "cnsa-alg-not-approved");
    assert_eq!(
        f.compliance,
        Compliance::NonCompliant,
        "an unknown never reads as compliant"
    );
    assert_eq!(f.confidence, NOT_PROVEN);
    assert_eq!(blind.counts.unknown_key_size, 1);
}

#[test]
fn confidence_is_the_weakest_fact_and_only_proof_routes_to_a_source_change() {
    let mut fact = d(use_("dsa", Role::DigitalSignature, &[]), UsageContext::Jose);
    fact.confidence = Confidence::Inferred;
    let a = run(&prod(vec![fact]));
    let f = one(&a, "cnsa-alg-not-approved");
    assert_eq!(f.confidence, Confidence::Inferred);
    assert_eq!(
        f.route,
        Route::Unknown {
            reason: UnresolvedReason::NotProven
        }
    );
    assert_eq!(f.score_permille, 640);
    let mut fact = d(use_("dsa", Role::DigitalSignature, &[]), UsageContext::Jose);
    fact.confidence = Confidence::Candidate;
    let f = one(&run(&prod(vec![fact])), "cnsa-alg-not-approved");
    assert_eq!((f.confidence, f.score_permille), (Confidence::Candidate, 480));
}

#[test]
fn test_files_score_lower_and_count_apart() {
    let facts = file(
        "tests/fixture.js",
        PathClass::Test,
        vec![d(use_("dsa", Role::DigitalSignature, &[]), UsageContext::Jose)],
    );
    let a = run(&facts);
    let f = one(&a, "cnsa-alg-not-approved");
    assert_eq!(f.path_class, PathClass::Test);
    assert_eq!(f.score_permille, 240);
    let by_class = &a.counts.findings[&f.rule];
    assert_eq!(by_class.get(&PathClass::Test), Some(&1));
    assert_eq!(by_class.get(&PathClass::Prod), None);
}

// ---- weak-groups-offered ----

#[test]
fn weak_groups_fire_in_tls_and_ipsec_only() {
    let tls = run(&prod(vec![group("x25519", Some(0))]));
    assert_eq!(
        requirement(&one(&tls, "weak-groups-offered")),
        ["nsa-pp-26-4956/a2-weak-ec-groups"]
    );
    let ssh = run(&prod(vec![d(
        use_("x25519", Role::KeyEstablishment, &[]),
        UsageContext::Ssh,
    )]));
    none(&ssh, "weak-groups-offered");
    one(&ssh, "cnsa-alg-not-approved");
    let p384 = run(&prod(vec![group("ecdh-p384", Some(0))]));
    none(&p384, "weak-groups-offered");
    let mut lost = group("x25519", Some(0));
    lost.context = unknown();
    none(&run(&prod(vec![lost])), "weak-groups-offered");
    let ike = run(&prod(vec![d(
        use_("dh", Role::KeyEstablishment, &[("key-bits", int(2048))]),
        UsageContext::Ipsec,
    )]));
    assert_eq!(
        requirement(&one(&ike, "weak-groups-offered")),
        ["nsa-pp-26-4956/a2-deprecated-dh"]
    );
}

// ---- cert-alg-not-approved ----

#[test]
fn a_certificate_key_is_judged_joined_to_its_certificate() {
    let (c, hex) = cert("leaf", false, false, "2030-01-01T00:00:00Z");
    let facts = file(
        "certs/leaf.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "subject-public-key", "ecdsa-p256", None)],
    );
    let a = run(&facts);
    let f = one(&a, "cert-alg-not-approved");
    assert_eq!(requirement(&f), ["nsa-pp-26-4956/a4-reissue"]);
    assert_eq!(f.evidence.facts.len(), 2, "the use and its certificate");
    let use_id = facts[1].id;
    assert_eq!(f.span, facts[1].span, "the finding points at the algorithm");
    assert!(f.evidence.facts.contains(&use_id));
    none(&a, "root-base-below-3k-p384");
}

/// GA-11 and GA-12 (A-48): an RSA key below 3072 bits is flagged whatever it
/// does, and MD5 and SHA-1 signature hashes are flagged under Actions 1 and 4.
#[test]
fn rsa_in_every_role_and_md5_and_sha1_hashes_are_flagged() {
    for role in [
        Role::KeyEstablishment,
        Role::DigitalSignature,
        Role::AsymmetricEncryption,
    ] {
        let (c, hex) = cert("rsa", false, false, "2030-01-01T00:00:00Z");
        let a = run(&file(
            "certs/a.pem",
            PathClass::Prod,
            vec![c, cert_use_as(&hex, "subject-public-key", "rsa", role, Some(2048))],
        ));
        assert_eq!(
            requirement(&one(&a, "cert-alg-not-approved")),
            ["nsa-pp-26-4956/a4-reissue-rsa"],
            "{}",
            role.as_str()
        );
    }
    for hash in ["md5", "sha-1"] {
        let (c, hex) = cert("hash", false, false, "2030-01-01T00:00:00Z");
        let a = run(&file(
            "certs/a.pem",
            PathClass::Prod,
            vec![c, cert_use_as(&hex, "signature", hash, Role::Hash, None)],
        ));
        assert_eq!(
            requirement(&one(&a, "cert-alg-not-approved")),
            ["nsa-pp-26-4956/a4-reissue-weak-hash"],
            "{hash}"
        );
        assert_eq!(
            requirement(&one(&a, "cnsa-alg-not-approved")),
            ["nsa-pp-26-4956/a1-flag-weak-hashes"],
            "{hash}"
        );
    }
    // SHA-256 stays unflagged (Q-E37 is open), and an MD5 checksum outside the
    // protocols Action 1 names is no CNSA finding.
    let (c, hex) = cert("sha256", false, false, "2030-01-01T00:00:00Z");
    let a = run(&file(
        "certs/a.pem",
        PathClass::Prod,
        vec![c, cert_use_as(&hex, "signature", "sha-256", Role::Hash, None)],
    ));
    none(&a, "cert-alg-not-approved");
    none(&a, "cnsa-alg-not-approved");
    none(
        &run(&prod(vec![d(use_("md5", Role::Hash, &[]), UsageContext::Custom)])),
        "cnsa-alg-not-approved",
    );
}

#[test]
fn an_rsa_certificate_is_judged_by_its_own_key_size() {
    let (c, hex) = cert("rsa", false, false, "2030-01-01T00:00:00Z");
    let small = run(&file(
        "certs/a.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "subject-public-key", "rsa", Some(2048))],
    ));
    assert_eq!(
        requirement(&one(&small, "cert-alg-not-approved")),
        ["nsa-pp-26-4956/a4-reissue-rsa"]
    );
    let (c, hex) = cert("rsa", false, false, "2030-01-01T00:00:00Z");
    let big = run(&file(
        "certs/a.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "subject-public-key", "rsa", Some(3072))],
    ));
    none(&big, "cert-alg-not-approved");
}

#[test]
fn a_signature_size_belongs_to_the_issuer_and_is_never_guessed() {
    let (c, hex) = cert("signed", false, false, "2030-01-01T00:00:00Z");
    let a = run(&file(
        "certs/a.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "signature", "rsa", None)],
    ));
    none(&a, "cert-alg-not-approved");
    assert_eq!(a.counts.signature_sizes_at_issuer, 1);
    assert_eq!(a.counts.unknown_key_size, 0);
}

#[test]
fn a_signature_algorithm_that_is_not_approved_is_flagged() {
    let (c, hex) = cert("dsa-signed", false, false, "2030-01-01T00:00:00Z");
    let a = run(&file(
        "certs/a.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "signature", "dsa", None)],
    ));
    assert_eq!(one(&a, "cert-alg-not-approved").confidence, Confidence::Proven);
    // ecdsa-with-SHA384 names no curve: the issuer's may be P-384.
    let (c, hex) = cert("ec-signed", false, false, "2030-01-01T00:00:00Z");
    let a = run(&file(
        "certs/a.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "signature", "ecdsa", None)],
    ));
    assert_eq!(one(&a, "cert-alg-not-approved").confidence, NOT_PROVEN);
}

#[test]
fn a_certificate_use_without_its_certificate_is_counted_not_judged() {
    let (c, hex) = cert("elsewhere", false, false, "2030-01-01T00:00:00Z");
    let mut facts = file("certs/a.pem", PathClass::Prod, vec![c]);
    // The use sits in another file: a certificate's uses come from its own file.
    facts.extend(file(
        "certs/b.pem",
        PathClass::Prod,
        vec![cert_use(&hex, "subject-public-key", "ecdsa-p256", None)],
    ));
    let a = run(&facts);
    none(&a, "cert-alg-not-approved");
    assert_eq!(a.counts.unjoined_certificate_uses, 1);
}

#[test]
fn a_joined_use_is_pki_whatever_its_own_context_says() {
    let (c, hex) = cert("ctx", false, false, "2030-01-01T00:00:00Z");
    let mut u = cert_use(&hex, "subject-public-key", "ecdsa-p256", None);
    u.context = unknown();
    let a = run(&file("certs/a.pem", PathClass::Prod, vec![c, u]));
    one(&a, "cert-alg-not-approved");
}

// ---- root-base-below-3k-p384 ----

#[test]
fn root_rules_match_roots_only() {
    let root = |seed: &str, alg: &str, bits: Option<u64>| {
        let (c, hex) = cert(seed, true, true, "2040-01-01T00:00:00Z");
        run(&file(
            "certs/root.pem",
            PathClass::Prod,
            vec![c, cert_use(&hex, "subject-public-key", alg, bits)],
        ))
    };
    assert_eq!(
        requirement(&one(&root("r1", "rsa", Some(2048)), "root-base-below-3k-p384")),
        ["nsa-pp-26-4956/a3-root-rsa-size"]
    );
    none(&root("r2", "rsa", Some(4096)), "root-base-below-3k-p384");
    assert_eq!(
        requirement(&one(&root("r3", "ecdsa-p256", None), "root-base-below-3k-p384")),
        ["nsa-pp-26-4956/a3-root-ec-curve"]
    );
    none(&root("r4", "ecdsa-p384", None), "root-base-below-3k-p384");
    // A CA that another CA issued is no root, and its key still faces a4.
    let (c, hex) = cert("intermediate", true, false, "2040-01-01T00:00:00Z");
    let a = run(&file(
        "certs/ca.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "subject-public-key", "rsa", Some(2048))],
    ));
    none(&a, "root-base-below-3k-p384");
    one(&a, "cert-alg-not-approved");
    // A self-issued certificate that is no CA is no root either.
    let (c, hex) = cert("self-leaf", false, true, "2040-01-01T00:00:00Z");
    let a = run(&file(
        "certs/s.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "subject-public-key", "rsa", Some(2048))],
    ));
    none(&a, "root-base-below-3k-p384");
    // A root's signature is not its base key.
    let (c, hex) = cert("root-sig", true, true, "2040-01-01T00:00:00Z");
    let a = run(&file(
        "certs/r.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "signature", "ecdsa-p256", None)],
    ));
    none(&a, "root-base-below-3k-p384");
}

// ---- trust-anchor-stale ----

#[test]
fn an_expired_ca_is_a_stale_anchor_and_the_day_is_the_boundary() {
    let ca = |not_after: &str| {
        let (c, _) = cert("anchor", true, true, not_after);
        run(&file("certs/ca.pem", PathClass::Prod, vec![c]))
    };
    let f = one(&ca("2025-06-30T12:00:00Z"), "trust-anchor-stale");
    assert_eq!(requirement(&f), ["nsa-pp-26-4956/a4-old-anchors"]);
    assert_eq!(f.score_permille, 500, "medium");
    one(&ca("2026-12-03T23:59:59Z"), "trust-anchor-stale");
    // Q-E33: valid at any time on the `as_of` day, so not stale.
    none(&ca("2026-12-04T00:00:00Z"), "trust-anchor-stale");
    none(&ca("2026-12-04T23:59:59Z"), "trust-anchor-stale");
    none(&ca("2031-01-01T00:00:00Z"), "trust-anchor-stale");
    let (leaf, _) = cert("leaf", false, false, "2020-06-30T00:00:00Z");
    none(
        &run(&file("certs/leaf.pem", PathClass::Prod, vec![leaf])),
        "trust-anchor-stale",
    );
}

/// GA-14 and GA-24, as OpenSSL's `check_ca` reads a certificate (v3_purp.c
/// at fc9cc249): basicConstraints decides when present; without it, only a
/// self-signed version 1 certificate is a CA (`V1_ROOT`). A root is a CA
/// that is self-signed, not merely self-issued (a new key that an old key of
/// the same CA signed: key rollover).
#[test]
fn v1_roots_are_roots_and_a_rolled_over_key_is_not() {
    let expired = "2020-06-30T00:00:00Z";
    let judge = |seed: &str, ca, version, self_issued, self_signed| {
        let (c, hex) = cert_as(seed, ca, version, self_issued, self_signed, expired);
        run(&file(
            "certs/a.pem",
            PathClass::Prod,
            vec![c, cert_use(&hex, "subject-public-key", "rsa", Some(1024))],
        ))
    };
    // A self-signed v1 root: both root rules.
    let a = judge("v1-root", None, Some(1), true, Some(true));
    one(&a, "root-base-below-3k-p384");
    one(&a, "trust-anchor-stale");
    // v1 but another issuer's: no CA, no root.
    let a = judge("v1-leaf", None, Some(1), false, Some(false));
    none(&a, "root-base-below-3k-p384");
    none(&a, "trust-anchor-stale");
    // v1, self-issued, yet not self-signed (the key identifiers differ): no CA.
    let a = judge("v1-other-key", None, Some(1), true, Some(false));
    none(&a, "root-base-below-3k-p384");
    none(&a, "trust-anchor-stale");
    // v3 without basicConstraints, self-signed: no CA (not V1_ROOT).
    let a = judge("v3-no-bc", None, Some(3), true, Some(true));
    none(&a, "root-base-below-3k-p384");
    none(&a, "trust-anchor-stale");
    // Key rollover: a self-issued CA signed by the old key is a CA, stale
    // when expired, but no root.
    let a = judge("rollover", Some(true), Some(3), true, Some(false));
    none(&a, "root-base-below-3k-p384");
    one(&a, "trust-anchor-stale");
    // basicConstraints cA false wins over v1 (a v1 certificate has none, so
    // this one is malformed, and OpenSSL reads basicConstraints first).
    let a = judge("v1-bc-false", Some(false), Some(1), true, Some(true));
    none(&a, "root-base-below-3k-p384");
    none(&a, "trust-anchor-stale");
    // A 1.1 record has no self_signed: self-issued stands in, as in 1.1.
    let a = judge("old-record", Some(true), None, true, None);
    one(&a, "root-base-below-3k-p384");
    one(&a, "trust-anchor-stale");
}

// ---- tls-version-below-1.3 ----

#[test]
fn tls_versions_below_13_are_non_compliant_and_13_only_is_compliant() {
    use ProtocolVersion::{Tls12, Tls13};
    let judge = |s: Setting, v: &[ProtocolVersion]| run(&prod(vec![setting(s, v)]));
    let rule = "tls-version-below-1.3";
    let f = one(&judge(Setting::Versions, &[Tls12, Tls13]), rule);
    assert_eq!((f.compliance, f.score_permille), (Compliance::NonCompliant, 500));
    assert_eq!(requirement(&f), ["nsa-pp-26-4956/a2-tls13"]);
    let f = one(&judge(Setting::Versions, &[Tls13]), rule);
    assert_eq!((f.compliance, f.score_permille), (Compliance::Compliant, 0));
    assert_eq!(
        one(&judge(Setting::MinVersion, &[Tls12]), rule).compliance,
        Compliance::NonCompliant
    );
    assert_eq!(
        one(&judge(Setting::MinVersion, &[Tls13]), rule).compliance,
        Compliance::Compliant
    );
    assert_eq!(
        one(&judge(Setting::MaxVersion, &[Tls12]), rule).compliance,
        Compliance::NonCompliant
    );
    none(&judge(Setting::MaxVersion, &[Tls13]), rule);
    let a = judge(Setting::DisabledVersions, &[ProtocolVersion::Tls10]);
    none(&a, rule);
    assert_eq!(a.counts.disabled_versions_not_judged, 1);
    none(&judge(Setting::CipherSelector, &[]), rule);
}

#[test]
fn a_setting_is_judged_by_its_protocol_not_its_context() {
    let mut s = setting(Setting::Versions, &[ProtocolVersion::Tls10]);
    s.context = unknown();
    one(&run(&prod(vec![s])), "tls-version-below-1.3");
    let ike = Payload::ProtocolSetting(ProtocolSetting {
        protocol: UsageContext::Ipsec,
        setting: Setting::Versions,
        versions: vec![ProtocolVersion::Ikev1],
        items: Vec::new(),
        symbol: Symbol::new("keyexchange").expect("symbol"),
    });
    none(&run(&prod(vec![d(ike, UsageContext::Ipsec)])), "tls-version-below-1.3");
}

// ---- tls-pq-off ----

#[test]
fn tls_pq_off_reads_all_of_a_files_groups_in_preference_order() {
    let rule = "tls-pq-off";
    // One tuple (no `/`): OpenSSL takes a client's X25519 key share
    // whatever the server's order, so ML-KEM first is offered, not enforced.
    // A library that orders the tuple by the server's list would enforce it.
    let first = run(&prod(vec![group("x25519", Some(1)), group("x25519mlkem768", Some(0))]));
    let f = one(&first, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::Interim, NOT_PROVEN));
    assert_eq!(f.evidence.facts.len(), 2, "every group of the file is evidence");
    // `X25519MLKEM768 / X25519`: alone in the first tuple, it is enforced.
    let split = run(&prod(vec![
        group_in("x25519", Some(1), 2),
        group_in("x25519mlkem768", Some(0), 1),
    ]));
    let f = one(&split, rule);
    assert_eq!(
        (f.compliance, f.confidence),
        (Compliance::Compliant, Confidence::Proven),
        "the quantum-safe group is preferred"
    );
    assert_eq!(f.evidence.facts.len(), 2, "every group of the file is evidence");
    let later = run(&prod(vec![group("x25519mlkem768", Some(1)), group("x25519", Some(0))]));
    let f = one(&later, rule);
    assert_eq!(f.compliance, Compliance::Interim, "advertised, not preferred");
    assert_eq!(f.score_permille, 400);
    let off = run(&prod(vec![group("x25519", Some(0)), group("ecdh-p384", Some(1))]));
    let f = one(&off, rule);
    assert_eq!((f.compliance, f.score_permille), (Compliance::NonCompliant, 800));
    assert_eq!(requirement(&f), ["nsa-pp-26-4956/a2-pq-enabled"]);
    // Without positions the preference is not known: present, never preferred.
    let written = run(&prod(vec![group("ml-kem-768", None), group("x25519", None)]));
    let f = one(&written, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::Interim, Confidence::Proven));
    let none_safe = run(&prod(vec![group("x25519", None), group("ecdh-p256", None)]));
    let f = one(&none_safe, rule);
    assert_eq!(
        (f.compliance, f.confidence),
        (Compliance::NonCompliant, Confidence::Proven)
    );
}

#[test]
fn a_list_the_build_completes_is_never_proven_off() {
    let rule = "tls-pq-off";
    // `X25519:DEFAULT`: the build may add ML-KEM, but X25519 stays first.
    let a = run(&prod(vec![group("x25519", Some(1)), group_after_default("ecdh-p256")]));
    let f = one(&a, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::NonCompliant, NOT_PROVEN));
    assert_eq!(a.counts.open_group_lists, 1);
    // `DEFAULT:X25519MLKEM768`: present, and the build decides the preference.
    let a = run(&prod(vec![group_after_default("x25519mlkem768")]));
    let f = one(&a, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::Interim, NOT_PROVEN));
    // `X25519MLKEM768:DEFAULT`: the build adds its groups to the same tuple,
    // where a client's classical key share is taken.
    let a = run(&prod(vec![
        group("x25519mlkem768", Some(1)),
        group_after_default("x25519"),
    ]));
    let f = one(&a, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::Interim, NOT_PROVEN));
    // `X25519MLKEM768 / DEFAULT`: preferred, whatever the build adds after it.
    let a = run(&prod(vec![
        group_in("x25519mlkem768", Some(1), 1),
        in_tuple(group_after_default("x25519"), 2),
    ]));
    let f = one(&a, rule);
    assert_eq!(
        (f.compliance, f.confidence),
        (Compliance::Compliant, Confidence::Proven)
    );
    assert_eq!(a.counts.open_group_lists, 1, "the list is open, whatever its verdict");
    // A closed list counts nothing.
    let a = run(&prod(vec![group("x25519mlkem768", Some(1)), group("x25519", Some(2))]));
    assert_eq!(a.counts.open_group_lists, 0);
}

/// A group-list member this build cannot name (B-02a, #30 review): role
/// known, algorithm unresolved, `position` as given (`None`: unresolved).
fn unknown_member(position: Option<u64>) -> D {
    let mut g = match position {
        Some(p) => group("x25519", Some(p)),
        None => group_after_default("x25519"),
    };
    if let Payload::CryptoUse(u) = &mut g.payload {
        u.algorithm = unknown();
    }
    g.confidence = Confidence::Unresolved {
        reason: UnresolvedReason::ConfigIndirection,
    };
    g
}

#[test]
fn a_member_this_build_cannot_name_keeps_the_list_open() {
    let rule = "tls-pq-off";
    // `X25519:DEFAULT`, with `DEFAULT` itself the only other member: the
    // build may add ML-KEM after X25519, so "off" is not proven.
    let a = run(&prod(vec![group("x25519", Some(1)), unknown_member(None)]));
    let f = one(&a, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::NonCompliant, NOT_PROVEN));
    assert_eq!(f.evidence.facts.len(), 1, "an unnamed member is no evidence");
    assert_eq!(a.counts.open_group_lists, 1);
    // `DEFAULT` alone: no group to judge, but the open list is counted.
    let a = run(&prod(vec![unknown_member(None)]));
    none(&a, rule);
    assert_eq!(a.counts.open_group_lists, 1);
    // An unknown name first: the ML-KEM group after it is not known to be preferred.
    let a = run(&prod(vec![unknown_member(Some(1)), group("x25519mlkem768", Some(2))]));
    let f = one(&a, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::Interim, NOT_PROVEN));
    // An unknown name in the same tuple may be a classical group whose key
    // share the server takes.
    let a = run(&prod(vec![group("x25519mlkem768", Some(1)), unknown_member(Some(2))]));
    let f = one(&a, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::Interim, NOT_PROVEN));
    // In a later tuple it changes nothing.
    let a = run(&prod(vec![
        group_in("x25519mlkem768", Some(1), 1),
        in_tuple(unknown_member(Some(2)), 2),
    ]));
    let f = one(&a, rule);
    assert_eq!(
        (f.compliance, f.confidence),
        (Compliance::Compliant, Confidence::Proven)
    );
    // The earliest unknown place counts, whatever order the facts come in:
    // forwards and reversed, one order sees place 3 last.
    let mut facts = prod(vec![
        unknown_member(Some(1)),
        group("x25519mlkem768", Some(2)),
        unknown_member(Some(3)),
    ]);
    for _ in 0..2 {
        assert_eq!(one(&run(&facts), rule).compliance, Compliance::Interim);
        facts.reverse();
    }
    // Outside TLS, or with another role, an unnamed algorithm opens nothing.
    let mut ssh = unknown_member(Some(1));
    ssh.context = known(UsageContext::Ssh);
    let mut sym = unknown_member(Some(1));
    if let Payload::CryptoUse(u) = &mut sym.payload {
        u.role = known(Role::SymmetricEncryption);
    }
    let a = run(&prod(vec![ssh, sym, group("x25519", Some(2))]));
    assert_eq!(one(&a, rule).confidence, Confidence::Proven);
    assert_eq!(a.counts.open_group_lists, 0);
}

#[test]
fn tls_pq_off_judges_each_file_apart_and_counts_files_without_groups() {
    let mut facts = file(
        "a/nginx.conf",
        PathClass::Prod,
        vec![
            group("x25519", Some(0)),
            setting(Setting::Versions, &[ProtocolVersion::Tls13]),
        ],
    );
    facts.extend(file(
        "b/nginx.conf",
        PathClass::Prod,
        vec![group("x25519mlkem768", Some(0))],
    ));
    facts.extend(file(
        "c/nginx.conf",
        PathClass::Prod,
        vec![setting(Setting::Versions, &[ProtocolVersion::Tls13])],
    ));
    facts.extend(file(
        "d/nginx.conf",
        PathClass::Prod,
        vec![setting(Setting::Versions, &[ProtocolVersion::Tls13])],
    ));
    let a = run(&facts);
    let mut verdicts: Vec<(String, Compliance)> = of(&a, "tls-pq-off")
        .iter()
        .map(|f| (f.file.as_str().to_owned(), f.compliance))
        .collect();
    verdicts.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(
        verdicts,
        [
            ("a/nginx.conf".to_owned(), Compliance::NonCompliant),
            ("b/nginx.conf".to_owned(), Compliance::Compliant)
        ]
    );
    assert_eq!(
        a.counts.tls_files_without_groups, 2,
        "c's and d's defaults depend on the library (B-05); a has groups"
    );
}

/// GA-01 (2026-12-11 blind audit): two server blocks are two group lists.
/// Judged as one file, the ML-KEM block made the P-384 block compliant.
#[test]
fn tls_pq_off_judges_each_group_list_apart() {
    let rule = "tls-pq-off";
    let verdicts = |facts: &[Fact]| {
        let a = run(facts);
        let mut v: Vec<String> = of(&a, rule)
            .iter()
            .map(|f| format!("{:?} {:?} {}", f.compliance, f.confidence, f.evidence.facts.len()))
            .collect();
        v.sort();
        (v, a.counts.open_group_lists)
    };
    // `ssl_ecdh_curve X25519MLKEM768;` and `ssl_ecdh_curve secp384r1;`.
    let mut facts = lists(
        "nginx.conf",
        PathClass::Prod,
        vec![
            vec![group("x25519mlkem768", Some(1))],
            vec![group("ecdh-p384", Some(1))],
        ],
    );
    let want = vec!["Compliant Proven 1".to_owned(), "NonCompliant Proven 1".to_owned()];
    for _ in 0..2 {
        assert_eq!(verdicts(&facts), (want.clone(), 0));
        facts.reverse();
    }
    // The near miss: both groups in one list, ML-KEM first. In one tuple it
    // is offered; alone in the first tuple, enforced.
    let one_list = prod(vec![group("x25519mlkem768", Some(1)), group("ecdh-p384", Some(2))]);
    let unsure = vec!["Interim Unresolved { reason: NotProven } 2".to_owned()];
    assert_eq!(verdicts(&one_list), (unsure, 0));
    let tuples = prod(vec![
        group_in("x25519mlkem768", Some(1), 1),
        group_in("ecdh-p384", Some(2), 2),
    ]);
    assert_eq!(verdicts(&tuples), (vec!["Compliant Proven 2".to_owned()], 0));
    // `ssl_ecdh_curve auto;` in one block opens that list only: the other,
    // P-384 alone, is proven off.
    let facts = lists(
        "nginx.conf",
        PathClass::Prod,
        vec![vec![unknown_member(None)], vec![group("ecdh-p384", Some(1))]],
    );
    assert_eq!(verdicts(&facts), (vec!["NonCompliant Proven 1".to_owned()], 1));
    // And beside an ML-KEM block, the open list gives no finding of its own.
    let facts = lists(
        "nginx.conf",
        PathClass::Prod,
        vec![vec![unknown_member(None)], vec![group("x25519mlkem768", Some(1))]],
    );
    assert_eq!(verdicts(&facts), (vec!["Compliant Proven 1".to_owned()], 1));
}

/// A-35, Q-E32: OpenSSL 3.5+ walks the server's tuples in order. In the first
/// tuple that shares a group with the client, a key share the client sent
/// wins (by the client's order, or the server's with server preference);
/// without one, the server asks for a group of that tuple
/// (`ssl/statem/extensions_srvr.c` 886-990 at fc9cc24). Only a first tuple of
/// quantum-safe groups alone gets every post-quantum client post-quantum.
#[test]
fn tls_pq_off_judges_the_first_openssl_tuple() {
    let rule = "tls-pq-off";
    let judge = |drafts: Vec<D>| {
        let mut facts = prod(drafts);
        let f = one(&run(&facts), rule);
        facts.reverse();
        let g = one(&run(&facts), rule);
        assert_eq!((f.compliance, f.confidence), (g.compliance, g.confidence), "order");
        (f.compliance, f.confidence)
    };
    let proven = |c| (c, Confidence::Proven);
    // `X25519MLKEM768:SecP256r1MLKEM768 / X25519:secp256r1`: on.
    assert_eq!(
        judge(vec![
            group_in("x25519mlkem768", Some(1), 1),
            group_in("secp256r1mlkem768", Some(2), 1),
            group_in("x25519", Some(3), 2),
            group_in("ecdh-p256", Some(4), 2),
        ]),
        proven(Compliance::Compliant)
    );
    // `X25519MLKEM768:MLKEM1024`, no `/`: one tuple, all quantum-safe.
    assert_eq!(
        judge(vec![group("x25519mlkem768", Some(1)), group("ml-kem-1024", Some(2))]),
        proven(Compliance::Compliant)
    );
    // `X25519 / X25519MLKEM768`: every client with X25519 gets it.
    assert_eq!(
        judge(vec![
            group_in("x25519", Some(1), 1),
            group_in("x25519mlkem768", Some(2), 2)
        ]),
        proven(Compliance::Interim)
    );
    // `X25519:X25519MLKEM768`, one tuple: the client's order decides.
    assert_eq!(
        judge(vec![group("x25519", Some(1)), group("x25519mlkem768", Some(2))]),
        proven(Compliance::Interim)
    );
    // `X25519MLKEM768:X25519`, one tuple: offered first, not enforced by
    // OpenSSL; another library might, so not proven.
    assert_eq!(
        judge(vec![group("x25519mlkem768", Some(1)), group("x25519", Some(2))]),
        (Compliance::Interim, NOT_PROVEN)
    );
    // `X25519:P-256 / P-384`: no quantum-safe group at all.
    assert_eq!(
        judge(vec![
            group_in("x25519", Some(1), 1),
            group_in("ecdh-p256", Some(2), 1),
            group_in("ecdh-p384", Some(3), 2),
        ]),
        proven(Compliance::NonCompliant)
    );
    // `?unknown / X25519MLKEM768 / X25519`: OpenSSL drops a tuple of unknown
    // names; this build cannot tell whether the name is unknown to the
    // build that runs it, so the first tuple stays open.
    assert_eq!(
        judge(vec![
            in_tuple(unknown_member(Some(1)), 1),
            group_in("x25519mlkem768", Some(2), 2),
            group_in("x25519", Some(3), 3),
        ]),
        (Compliance::Interim, NOT_PROVEN)
    );
    // `X25519 / X25519MLKEM768 / DEFAULT`: the first tuple is closed and
    // classical, so nothing `DEFAULT` adds makes it on (the #102 review).
    let later_open = || {
        vec![
            group_in("x25519", Some(1), 1),
            group_in("x25519mlkem768", Some(2), 2),
            in_tuple(unknown_member(Some(3)), 3),
        ]
    };
    let a = run(&prod(later_open()));
    assert_eq!(
        a.counts.open_group_lists, 1,
        "an open list is counted, whatever its verdict"
    );
    assert_eq!(judge(later_open()), proven(Compliance::Interim));
    // `X25519:X25519MLKEM768:DEFAULT`, one tuple: X25519 stays first.
    assert_eq!(
        judge(vec![
            group("x25519", Some(1)),
            group("x25519mlkem768", Some(2)),
            unknown_member(Some(3)),
        ]),
        proven(Compliance::Interim)
    );
    // `DEFAULT:X25519 / X25519MLKEM768`: what comes first is unknown.
    assert_eq!(
        judge(vec![
            in_tuple(unknown_member(Some(1)), 1),
            group_in("x25519", Some(2), 1),
            group_in("x25519mlkem768", Some(3), 2),
        ]),
        (Compliance::Interim, NOT_PROVEN)
    );
    // A first tuple of one unplaced member: still unknown.
    assert_eq!(
        judge(vec![
            in_tuple(unknown_member(None), 1),
            group_in("x25519", Some(1), 2),
            group_in("x25519mlkem768", Some(2), 3),
        ]),
        (Compliance::Interim, NOT_PROVEN)
    );
    // `X25519 / DEFAULT`: the build's list may add a quantum-safe group, so
    // "off" is not proven.
    assert_eq!(
        judge(vec![
            group_in("x25519", Some(1), 1),
            in_tuple(unknown_member(Some(2)), 2),
        ]),
        (Compliance::NonCompliant, NOT_PROVEN)
    );
    // The tuple orders the list before the position does: X25519 is first,
    // not the generic id.
    assert_eq!(
        judge(vec![
            group_in("ml-kem", Some(1), 2),
            group_in("x25519mlkem768", Some(2), 2),
            group_in("x25519", Some(3), 1),
        ]),
        proven(Compliance::Interim)
    );
    // An unplaced classical group alone in a closed first tuple: not on,
    // whatever a later open tuple holds.
    assert_eq!(
        judge(vec![
            group_in("x25519", None, 1),
            group_in("x25519mlkem768", Some(2), 2),
            in_tuple(unknown_member(Some(3)), 3),
        ]),
        proven(Compliance::Interim)
    );
    // A generic id is preferred only before every member this build cannot
    // name: then the finding rests on it, and it is counted (A-35 mutants).
    let a = run(&prod(vec![
        unknown_member(Some(1)),
        group("ml-kem", Some(2)),
        group("x25519mlkem768", Some(3)),
    ]));
    assert_eq!(
        (one(&a, rule).compliance, a.counts.generic_ids),
        (Compliance::Interim, 0)
    );
    let a = run(&prod(vec![
        group("ml-kem", Some(1)),
        unknown_member(Some(2)),
        group("x25519mlkem768", Some(3)),
    ]));
    assert_eq!(
        (one(&a, rule).compliance, a.counts.generic_ids),
        (Compliance::Interim, 1)
    );
    // Tuples need not start at 1 in the facts: the lowest one is first.
    assert_eq!(
        judge(vec![
            group_in("x25519mlkem768", Some(2), 2),
            group_in("x25519", Some(3), 3)
        ]),
        proven(Compliance::Compliant)
    );
}

/// GA-02: pre-standard Kyber is not ML-KEM, and a generic id is never
/// compliant (ADR-0008). ML-KEM-512 turns post-quantum on; whether CNSA 2.0
/// approves it is A-04b's question.
#[test]
fn only_a_standard_resolved_post_quantum_group_turns_pq_on() {
    let rule = "tls-pq-off";
    // `X25519Kyber768Draft00:X25519`: off.
    let a = run(&prod(vec![
        group("x25519kyber768draft00", Some(1)),
        group("x25519", Some(2)),
    ]));
    let f = one(&a, rule);
    assert_eq!(
        (f.compliance, f.confidence),
        (Compliance::NonCompliant, Confidence::Proven)
    );
    // Its near miss, the standard hybrid, and ML-KEM-512 alone: on.
    for safe in ["x25519mlkem768", "ml-kem-512"] {
        let a = run(&prod(vec![group_in(safe, Some(1), 1), group_in("x25519", Some(2), 2)]));
        assert_eq!(one(&a, rule).compliance, Compliance::Compliant, "{safe}");
    }
    // A generic `ml-kem`: interim, unresolved, counted, and the finding sits
    // on the generic group. Preferred, it leaves the verdict unsure even with
    // a standard group after it.
    let cases = [
        ("first", vec![group("ml-kem", Some(1)), group("x25519", Some(2))]),
        (
            "after a classical group",
            vec![group("x25519", Some(1)), group("ml-kem", Some(2))],
        ),
        (
            "before a standard group",
            vec![group("ml-kem", Some(1)), group("x25519mlkem768", Some(2))],
        ),
    ];
    for (case, drafts) in cases {
        let facts = prod(drafts);
        let a = run(&facts);
        let f = one(&a, rule);
        assert_eq!(
            (f.compliance, f.confidence),
            (Compliance::Interim, NOT_PROVEN),
            "{case}"
        );
        assert_eq!(a.counts.generic_ids, 1, "{case}");
        let generic = facts
            .iter()
            .find(|x| matches!(&x.payload, Payload::CryptoUse(u) if u.algorithm.value.as_ref().is_some_and(|v| v.as_str() == "ml-kem")))
            .expect("the generic fact");
        assert_eq!(f.span, generic.span, "generic {case}");
    }
    // A generic id in a later tuple than a preferred standard one changes
    // nothing.
    let a = run(&prod(vec![
        group_in("x25519mlkem768", Some(1), 1),
        group_in("ml-kem", Some(2), 2),
    ]));
    let f = one(&a, rule);
    assert_eq!(
        (f.compliance, f.confidence),
        (Compliance::Compliant, Confidence::Proven)
    );
    assert_eq!(a.counts.generic_ids, 0);
    // In the same tuple, a client may take the generic one: unsure, on it.
    let a = run(&prod(vec![group("x25519mlkem768", Some(1)), group("ml-kem", Some(2))]));
    let f = one(&a, rule);
    assert_eq!((f.compliance, f.confidence), (Compliance::Interim, NOT_PROVEN));
    assert_eq!(a.counts.generic_ids, 1);
}

// ---- hybrid-not-rfc10024 ----

#[test]
fn only_rfc_10024_hybrids_are_compliant() {
    let rule = "hybrid-not-rfc10024";
    let draft = run(&prod(vec![group("x25519kyber768draft00", Some(0))]));
    let f = one(&draft, rule);
    assert_eq!((f.compliance, f.score_permille), (Compliance::NonCompliant, 500));
    for ok in ["x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"] {
        assert_eq!(
            one(&run(&prod(vec![group(ok, Some(0))])), rule).compliance,
            Compliance::Compliant,
            "{ok}"
        );
    }
    none(&run(&prod(vec![group("ml-kem-768", Some(0))])), rule);
    let ssh = d(
        use_("x25519kyber768draft00", Role::KeyEstablishment, &[]),
        UsageContext::Ssh,
    );
    none(&run(&prod(vec![ssh])), rule);
    for id in [
        "mlkem768nistp256-sha256",
        "mlkem1024nistp384-sha384",
        "mlkem768x25519-sha256",
    ] {
        let ssh_hybrid = d(use_(id, Role::KeyEstablishment, &[]), UsageContext::Ssh);
        let facts = prod(vec![ssh_hybrid]);
        assert!(
            run(&facts).findings.is_empty(),
            "builtin packs (NSA+NIST) must not flag RFC 10042 SSH hybrid {id} at {AS_OF}"
        );
        assert!(
            run_with(&facts, &nsa(), "2036-01-01").findings.is_empty(),
            "builtin packs (NSA+NIST) must not flag RFC 10042 SSH hybrid {id} after 2035"
        );
    }
}

// ---- dates, merging, order ----

#[test]
fn the_latest_milestone_reached_decides_interim() {
    let dates = "[[record.dates]]\ndate = \"2030-01-01\"\neffect = \"deprecated\"\n[[record.dates]]\ndate = \"2035-01-01\"\neffect = \"disallowed\"\n";
    let p = pack(&record("dated", "cnsa-alg-not-approved", "\"dsa\"", dates));
    let facts = prod(vec![d(use_("dsa", Role::DigitalSignature, &[]), UsageContext::Jose)]);
    let on = |day: &str| {
        one(
            &run_with(&facts, std::slice::from_ref(&p), day),
            "cnsa-alg-not-approved",
        )
        .compliance
    };
    assert_eq!(on("2026-12-04"), Compliance::Interim, "no milestone reached yet");
    assert_eq!(on("2030-01-01"), Compliance::Interim, "deprecated");
    assert_eq!(on("2034-12-31"), Compliance::Interim);
    assert_eq!(on("2035-01-01"), Compliance::NonCompliant, "disallowed from that day");
}

#[test]
fn records_on_the_same_facts_merge_into_one_finding() {
    let sized = record("a-sized", "cnsa-alg-not-approved", "\"dsa\"", "").replace(
        "contexts = []\n",
        "contexts = []\n[record.applies_to.key_bits]\nmax = 1023\n",
    );
    let dated = record(
        "dated",
        "cnsa-alg-not-approved",
        "\"dsa\"",
        "[[record.dates]]\ndate = \"2020-01-01\"\neffect = \"deprecated\"\n",
    );
    let p = pack(&format!("{sized}{dated}"));
    let facts = prod(vec![d(use_("dsa", Role::DigitalSignature, &[]), UsageContext::Jose)]);
    let a = run_with(&facts, &[p], AS_OF);
    let f = one(&a, "cnsa-alg-not-approved");
    assert_eq!(requirement(&f), ["probe/a-sized", "probe/dated"]);
    assert_eq!(f.compliance, Compliance::NonCompliant, "the worse verdict wins");
    assert_eq!(
        f.confidence, NOT_PROVEN,
        "only the unsure record says non-compliant: the sure interim one cannot prove it"
    );
    assert_eq!(a.counts.unknown_key_size, 1, "the unsure record still counts its fact");
    // A sure record with the same worst verdict does make it proven.
    let plain = record("b-plain", "cnsa-alg-not-approved", "\"dsa\"", "");
    let f = one(
        &run_with(&facts, &[pack(&format!("{sized}{plain}"))], AS_OF),
        "cnsa-alg-not-approved",
    );
    assert_eq!(f.compliance, Compliance::NonCompliant);
    assert_eq!(
        f.confidence,
        Confidence::Proven,
        "a sure non-compliant record proves it"
    );
    // The worse verdict wins whichever record comes first.
    let later = record("z-plain", "cnsa-alg-not-approved", "\"dsa\"", "");
    let p = pack(&format!("{dated}{later}"));
    let f = one(&run_with(&facts, &[p], AS_OF), "cnsa-alg-not-approved");
    assert_eq!(requirement(&f), ["probe/dated", "probe/z-plain"]);
    assert_eq!(f.compliance, Compliance::NonCompliant);
}

#[test]
fn a_record_bounds_roles_and_the_lowest_size() {
    let strong = record("strong", "cnsa-alg-not-approved", "\"rsa\"", "").replace(
        "roles = []
contexts = []
",
        "roles = [\"digital-signature\"]
contexts = []
[record.applies_to.key_bits]
min = 4096
",
    );
    let p = pack(&strong);
    let rsa = |role: Role, bits: u64| {
        let facts = prod(vec![d(
            use_("rsa", role, &[("key-bits", int(bits))]),
            UsageContext::Jose,
        )]);
        run_with(&facts, std::slice::from_ref(&p), AS_OF)
    };
    one(&rsa(Role::DigitalSignature, 4096), "cnsa-alg-not-approved");
    none(&rsa(Role::DigitalSignature, 2048), "cnsa-alg-not-approved");
    none(&rsa(Role::AsymmetricEncryption, 4096), "cnsa-alg-not-approved");
}

#[test]
fn a_finding_is_as_sure_as_its_weakest_fact() {
    let (mut c, hex) = cert("weak", false, false, "2030-01-01T00:00:00Z");
    c.confidence = Confidence::Inferred;
    let a = run(&file(
        "certs/a.pem",
        PathClass::Prod,
        vec![c, cert_use(&hex, "subject-public-key", "ecdsa-p256", None)],
    ));
    let f = one(&a, "cert-alg-not-approved");
    assert_eq!(f.confidence, Confidence::Inferred, "the certificate is only inferred");
    assert_eq!(
        f.route,
        Route::Unknown {
            reason: UnresolvedReason::NotProven
        }
    );
}

#[test]
fn the_result_does_not_depend_on_the_order_of_the_facts() {
    let (c, hex) = cert("order", true, true, "2025-01-01T00:00:00Z");
    // The same certificate twice in one file: the join keeps the lower id.
    let (twin, _) = cert("order", true, true, "2025-01-01T00:00:00Z");
    let mut facts = file(
        "certs/bundle.pem",
        PathClass::Prod,
        vec![
            c,
            cert_use(&hex, "subject-public-key", "rsa", Some(2048)),
            twin,
            cert_use(&hex, "signature", "rsa", None),
        ],
    );
    facts.extend(prod(vec![
        group("x25519", Some(1)),
        group("x25519mlkem768", Some(0)),
        setting(Setting::Versions, &[ProtocolVersion::Tls12]),
        d(use_("ecdsa", Role::DigitalSignature, &[]), UsageContext::Jose),
    ]));
    let forward = run(&facts);
    assert!(forward.findings.len() >= 6, "{:#?}", forward.findings);
    let ids: Vec<_> = forward.findings.iter().map(|f| f.id).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "findings are sorted by id");
    facts.reverse();
    assert_eq!(run(&facts), forward);
    facts.rotate_left(3);
    assert_eq!(run(&facts), forward);
}

// ---- A-59: survivors of cargo-mutants (GA-31) ----

/// `record` with its contexts set.
fn record_in(id: &str, rule: &str, algorithms: &str, contexts: &str) -> String {
    record(id, rule, algorithms, "").replace("contexts = []", &format!("contexts = [{contexts}]"))
}

#[test]
fn a_context_only_record_judges_only_its_context() {
    let below = || {
        prod(vec![setting(
            Setting::Versions,
            &[ProtocolVersion::Tls12, ProtocolVersion::Tls13],
        )])
    };
    let tls = run_with(
        &below(),
        &[pack(&record_in("v", "tls-version-below-1.3", "", "\"tls\""))],
        AS_OF,
    );
    assert_eq!(one(&tls, "tls-version-below-1.3").compliance, Compliance::NonCompliant);
    // A record for SSH alone says nothing of TLS settings.
    let ssh = run_with(
        &below(),
        &[pack(&record_in("v", "tls-version-below-1.3", "", "\"ssh\""))],
        AS_OF,
    );
    none(&ssh, "tls-version-below-1.3");
    // A record that lists algorithms speaks of those, not of a context.
    let algs = run_with(
        &below(),
        &[pack(&record_in("v", "tls-version-below-1.3", "\"rsa\"", ""))],
        AS_OF,
    );
    none(&algs, "tls-version-below-1.3");
}

#[test]
fn tls_pq_off_reads_only_the_groups_its_record_names() {
    let groups = || prod(vec![group("x25519", Some(0)), group("x25519mlkem768", Some(1))]);
    let nsa_view = one(&run(&groups()), "tls-pq-off");
    assert_eq!(nsa_view.compliance, Compliance::Interim, "the hybrid is second");
    // A record naming the hybrid alone sees only the hybrid, first in its list.
    let only = run_with(
        &groups(),
        &[pack(&record_in("g", "tls-pq-off", "\"x25519mlkem768\"", ""))],
        AS_OF,
    );
    assert_eq!(one(&only, "tls-pq-off").compliance, Compliance::Compliant);
    // A record for SSH alone sees no TLS group.
    let ssh = run_with(&groups(), &[pack(&record_in("g", "tls-pq-off", "", "\"ssh\""))], AS_OF);
    none(&ssh, "tls-pq-off");
}

#[test]
fn an_unsure_finding_keeps_the_reason_its_evidence_already_gives() {
    // An open list makes the finding unsure; its only group is unresolved
    // already, so that reason stands rather than `not-proven`.
    let mut g = group("x25519", Some(0));
    g.confidence = Confidence::Unresolved {
        reason: UnresolvedReason::Ambiguous,
    };
    let a = run(&prod(vec![g, unknown_member(Some(1))]));
    let f = one(&a, "tls-pq-off");
    assert_eq!(
        f.confidence,
        Confidence::Unresolved {
            reason: UnresolvedReason::Ambiguous
        }
    );
}

#[test]
fn a_certificate_found_twice_in_a_file_is_joined_by_its_first_fact_id() {
    let (c1, hex) = cert("twice", false, false, "2030-01-01T00:00:00Z");
    let (c2, _) = cert("twice", false, false, "2030-01-01T00:00:00Z");
    let facts = file(
        "certs/bundle.pem",
        PathClass::Prod,
        vec![c1, c2, cert_use(&hex, "subject-public-key", "ecdsa-p256", None)],
    );
    let certs: Vec<_> = facts
        .iter()
        .filter(|f| matches!(f.payload, Payload::Certificate(_)))
        .map(|f| f.id)
        .collect();
    assert_eq!(certs.len(), 2);
    let (first, second) = (certs[0].min(certs[1]), certs[0].max(certs[1]));
    assert_ne!(first, second, "two places, two facts");
    for order in [facts.clone(), facts.iter().rev().cloned().collect()] {
        let f = one(&run(&order), "cert-alg-not-approved");
        assert!(f.evidence.facts.contains(&first), "the lower id joins");
        assert!(!f.evidence.facts.contains(&second));
    }
}

// ---- alg-transition: the NIST packs (A-04) ----

fn nist_only(facts: &[Fact], as_of: &str) -> Assessment {
    let packs: Vec<Pack> = nsa().into_iter().filter(|p| p.id().starts_with("nist-")).collect();
    assert_eq!(packs.len(), 2, "nist-ir-8547 and nist-sp-800-131a");
    run_with(facts, &packs, as_of)
}

fn one_use(alg: &str, role: Role, bits: Option<u64>, context: UsageContext) -> Vec<Fact> {
    let params: Vec<(&str, ParamValue)> = bits.map(|b| vec![("key-bits", int(b))]).unwrap_or_default();
    prod(vec![d(use_(alg, role, &params), context)])
}

#[test]
fn every_quantum_vulnerable_registry_id_has_ir_8547_dates_and_no_pq_id_does() {
    let packs = nsa();
    let ir = packs.iter().find(|p| p.id() == "nist-ir-8547").expect("present");
    let dated: BTreeSet<&str> = ir
        .records()
        .iter()
        .filter(|r| r.id.as_str().starts_with("nist-ir-8547/qv-"))
        .flat_map(|r| r.applies_to.algorithms.iter().map(AlgorithmId::as_str))
        .collect();
    let shor: BTreeSet<&str> = fx_core::ALGORITHMS
        .iter()
        .filter(|a| a.shor_vulnerable)
        .map(|a| a.id)
        .collect();
    assert_eq!(dated, shor, "IR 8547 §4 dates every quantum-vulnerable public-key id");
    // ML-KEM-512 included: IR 8547 allows every FIPS 203 parameter set.
    for r in packs
        .iter()
        .filter(|p| p.id().starts_with("nist-"))
        .flat_map(Pack::records)
    {
        for alg in &r.applies_to.algorithms {
            let id = alg.as_str();
            assert!(
                shor.contains(id) || ["3des", "sha-1"].contains(&id),
                "{} names {id}",
                r.id
            );
        }
    }
}

#[test]
fn a_curve_is_interim_until_2035_and_disallowed_from_2036() {
    let p256 = one_use("ecdsa-p256", Role::DigitalSignature, None, UsageContext::Jose);
    for (day, want) in [
        ("2026-12-13", Compliance::Interim),
        ("2031-01-01", Compliance::Interim),
        ("2035-12-31", Compliance::Interim),
        ("2036-01-01", Compliance::NonCompliant),
    ] {
        let f = one(&nist_only(&p256, day), "alg-transition");
        assert_eq!(f.compliance, want, "{day}");
        assert_eq!(requirement(&f), ["nist-ir-8547/qv-curves"]);
        assert_eq!(f.confidence, Confidence::Proven);
        let profiles: Vec<(&str, Severity)> = f.severity_by_profile.iter().map(|(p, s)| (p.as_str(), *s)).collect();
        assert_eq!(
            profiles,
            [("nist", Severity::High)],
            "Q-E14: high, as cnsa-alg-not-approved"
        );
    }
    let x25519 = one_use("x25519", Role::KeyEstablishment, None, UsageContext::Tls);
    assert_eq!(
        one(&nist_only(&x25519, "2036-01-01"), "alg-transition").compliance,
        Compliance::NonCompliant
    );
}

#[test]
fn rsa_under_2048_bits_is_disallowed_now_and_2048_waits_for_2036() {
    let at = |bits: Option<u64>| {
        let facts = one_use("rsa", Role::DigitalSignature, bits, UsageContext::X509Pki);
        one(&nist_only(&facts, "2026-12-13"), "alg-transition")
    };
    let weak = at(Some(2047));
    assert_eq!(
        requirement(&weak),
        ["nist-ir-8547/qv-rsa-ffc", "nist-sp-800-131a/below-112"],
        "every size is on the transition; under 2048 bits is disallowed already"
    );
    assert_eq!(weak.compliance, Compliance::NonCompliant);
    assert_eq!(weak.confidence, Confidence::Proven);
    let ok = at(Some(2048));
    assert_eq!(
        requirement(&ok),
        ["nist-ir-8547/qv-rsa-ffc"],
        "the 2047 bound is inclusive"
    );
    assert_eq!(ok.compliance, Compliance::Interim);
    let blind = at(None);
    assert_eq!(
        requirement(&blind),
        ["nist-ir-8547/qv-rsa-ffc", "nist-sp-800-131a/below-112"]
    );
    assert_eq!(
        blind.compliance,
        Compliance::NonCompliant,
        "an unknown size never reads as compliant"
    );
    // The sure Interim of qv-rsa-ffc must not make the unsure NonCompliant proven.
    assert_eq!(blind.confidence, NOT_PROVEN);
    let dh = one_use("dh", Role::KeyEstablishment, Some(1024), UsageContext::Tls);
    assert_eq!(
        requirement(&one(&nist_only(&dh, "2026-12-13"), "alg-transition")),
        ["nist-ir-8547/qv-rsa-ffc", "nist-sp-800-131a/below-112"]
    );
}

#[test]
fn rsa_2048_is_interim_through_2035_and_disallowed_from_2036() {
    let at = |as_of: &str| {
        let facts = one_use("rsa", Role::KeyEstablishment, Some(2048), UsageContext::Tls);
        one(&nist_only(&facts, as_of), "alg-transition").compliance
    };
    for day in ["2030-12-31", "2031-01-01", "2035-12-31"] {
        assert_eq!(at(day), Compliance::Interim, "{day}");
    }
    assert_eq!(at("2036-01-01"), Compliance::NonCompliant);
}

#[test]
fn rsa_and_dsa_certificate_signatures_are_on_the_transition_without_a_size() {
    // The signature names no size (the issuer's key holds it), but no RSA or
    // DSA size escapes IR 8547, so the transition applies; the size question
    // (SP 800-131A under 2048 bits) waits for the issuer's key.
    for alg in ["rsa", "dsa"] {
        let (c, hex) = cert("signed", false, false, "2040-01-01T00:00:00Z");
        let facts = file(
            "certs/a.pem",
            PathClass::Prod,
            vec![c, cert_use(&hex, "signature", alg, None)],
        );
        for (day, want) in [
            ("2035-12-31", Compliance::Interim),
            ("2036-01-01", Compliance::NonCompliant),
        ] {
            let a = nist_only(&facts, day);
            let f = one(&a, "alg-transition");
            assert_eq!(requirement(&f), ["nist-ir-8547/qv-rsa-ffc"], "{alg} {day}");
            assert_eq!(f.compliance, want, "{alg} {day}");
            assert_eq!(f.confidence, Confidence::Proven, "{alg} {day}");
            assert_eq!(
                a.counts.signature_sizes_at_issuer, 1,
                "{alg} {day}: below-112 waits for the issuer"
            );
        }
    }
}

#[test]
fn sha1_and_3des_follow_their_own_schedules() {
    let tls = one_use("sha-1", Role::Hash, None, UsageContext::Tls);
    let f = one(&nist_only(&tls, "2030-12-31"), "alg-transition");
    assert_eq!(
        requirement(&f),
        ["nist-ir-8547/sha1"],
        "outside signatures, only IR 8547"
    );
    assert_eq!(f.compliance, Compliance::Interim);
    assert_eq!(
        one(&nist_only(&tls, "2031-01-01"), "alg-transition").compliance,
        Compliance::NonCompliant
    );
    let signed = one_use("sha-1", Role::Hash, None, UsageContext::CodeSigning);
    let f = one(&nist_only(&signed, "2026-12-13"), "alg-transition");
    assert_eq!(
        requirement(&f),
        ["nist-ir-8547/sha1", "nist-sp-800-131a/sha1-signatures"]
    );
    assert_eq!(f.compliance, Compliance::NonCompliant);
    let tdea = one_use("3des", Role::SymmetricEncryption, None, UsageContext::Tls);
    assert_eq!(
        one(&nist_only(&tdea, "2026-12-13"), "alg-transition").compliance,
        Compliance::NonCompliant
    );
}

#[test]
fn post_quantum_and_strong_symmetric_algorithms_raise_no_transition_finding() {
    for (alg, role) in [
        ("ml-kem-512", Role::KeyEstablishment),
        ("ml-kem-768", Role::KeyEstablishment),
        ("ml-kem-1024", Role::KeyEstablishment),
        ("x25519mlkem768", Role::KeyEstablishment),
        ("ml-dsa-65", Role::DigitalSignature),
        ("aes-256", Role::SymmetricEncryption),
        ("sha-256", Role::Hash),
    ] {
        let facts = one_use(alg, role, None, UsageContext::Tls);
        none(&nist_only(&facts, "2036-01-01"), "alg-transition");
    }
}

#[test]
fn the_nist_packs_leave_the_nsa_findings_unchanged() {
    let facts = prod(vec![
        d(use_("dsa", Role::DigitalSignature, &[]), UsageContext::CodeSigning),
        d(use_("ecdsa-p256", Role::DigitalSignature, &[]), UsageContext::Jose),
        d(
            use_("rsa", Role::KeyEstablishment, &[("key-bits", int(2048))]),
            UsageContext::Tls,
        ),
        d(use_("sha-1", Role::Hash, &[]), UsageContext::X509Pki),
    ]);
    let nsa_only: Vec<Pack> = nsa().into_iter().filter(|p| p.id() == "nsa-pp-26-4956").collect();
    let alone = run_with(&facts, &nsa_only, AS_OF);
    let all = run(&facts);
    for rule in IMPLEMENTED.iter().filter(|r| **r != "alg-transition") {
        assert_eq!(of(&alone, rule), of(&all, rule), "{rule}");
    }
    assert_eq!(of(&all, "alg-transition").len(), 4);
}
