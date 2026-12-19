//! The schema bundle and the Rust types stay in step (ADR-0007), and both are strict.

mod support;

use fx_core::*;
use proptest::prelude::*;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use support::validator::Validator;
use support::{
    Rng, finding, fixed_certificate_fact, fixed_document, fixed_fact, fixed_finding, fixed_protocol_setting_fact,
    fixed_v1_root_fact, pack_record, run, sample,
};

thread_local! {
    static SCHEMA: Validator = Validator::new(schema::BUNDLE).expect("the bundle uses only supported keywords");
}

fn validate(def: &str, v: &Value) -> Result<(), String> {
    SCHEMA.with(|s| s.validate(def, v))
}

/// Schema-valid, serde round-trips to an equal value, and passes `check`.
fn assert_record<T>(def: &str, record: &T, check: impl Fn(&T) -> Result<(), ContractError>) -> Result<(), TestCaseError>
where
    T: serde::Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let json = serde_json::to_value(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
    validate(def, &json).map_err(TestCaseError::fail)?;
    let back: T = serde_json::from_value(json).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_assert_eq!(&back, record);
    check(&back).map_err(|e| TestCaseError::fail(e.to_string()))?;
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn facts_and_findings_match_the_schema(seed in any::<u64>(), lines in 0usize..12, n in 1usize..12, binary in any::<bool>()) {
        let s = sample(seed, lines, n);
        let Ok(facts) = run(&s.path, &s.lf, binary, s.drafts) else { return Ok(()) };
        for f in &facts {
            assert_record("#/$defs/Fact", f, Fact::check)?;
        }
        if !facts.is_empty() {
            let mut rng = Rng::new(seed ^ 0x5EED);
            for _ in 0..3 {
                assert_record("#/$defs/Finding", &finding(&mut rng, &facts), Finding::check)?;
            }
        }
    }

    #[test]
    fn skip_records_match_the_schema(seed in any::<u64>()) {
        let mut rng = Rng::new(seed);
        let reason = *rng.pick(SkipReason::ALL);
        let by_extractor = reason.outcome() == Outcome::Partial || reason == SkipReason::ParserFallback;
        let extractor = by_extractor.then(|| ExtractorId::new("x509").expect("id"));
        let path = rng.pick(&["src/a.ts", "café/�.pem", "a b/c
d"]).to_string();
        let record = SkipRecord::new(path, reason, extractor).map_err(|e| TestCaseError::fail(e.to_string()))?;
        assert_record("#/$defs/SkipRecord", &record, SkipRecord::check)?;
    }

    #[test]
    fn pack_records_match_the_schema(seed in any::<u64>()) {
        let record = pack_record(&mut Rng::new(seed));
        assert_record("#/$defs/PackRecord", &record, PackRecord::check)?;
    }
}

#[test]
fn the_validator_refuses_keywords_it_does_not_implement() {
    let unknown = r#"{"$defs": {"A": {"type": "string", "format": "date"}}}"#;
    assert!(Validator::new(unknown).is_err_and(|e| e.contains("format")));
    let dangling = r##"{"$defs": {"A": {"$ref": "#/$defs/Missing"}}}"##;
    assert!(Validator::new(dangling).is_err());
}

fn wire<T: Copy>(all: &[T], name: fn(T) -> &'static str) -> Vec<String> {
    all.iter().map(|v| name(*v).to_owned()).collect()
}

#[test]
fn every_vocabulary_matches_the_schema() {
    let bundle: Value = serde_json::from_str(schema::BUNDLE).expect("json");
    let list = |def: &str| -> Vec<String> {
        bundle["$defs"][def]["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("{def} has an enum"))
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_owned())
            .collect()
    };
    assert_eq!(list("PathClass"), wire(PathClass::ALL, PathClass::as_str));
    assert_eq!(list("UsageContext"), wire(UsageContext::ALL, UsageContext::as_str));
    assert_eq!(list("Via"), wire(Via::ALL, Via::as_str));
    assert_eq!(list("Role"), wire(Role::ALL, Role::as_str));
    assert_eq!(list("Ecosystem"), wire(Ecosystem::ALL, Ecosystem::as_str));
    assert_eq!(list("CertFormat"), wire(CertFormat::ALL, CertFormat::as_str));
    assert_eq!(list("Setting"), wire(Setting::ALL, Setting::as_str));
    assert_eq!(
        list("ProtocolVersion"),
        wire(ProtocolVersion::ALL, ProtocolVersion::as_str)
    );
    assert_eq!(list("Compliance"), wire(Compliance::ALL, Compliance::as_str));
    assert_eq!(list("Severity"), wire(Severity::ALL, Severity::as_str));
    assert_eq!(list("Effect"), wire(Effect::ALL, Effect::as_str));
    assert_eq!(
        list("UnresolvedReason"),
        wire(UnresolvedReason::ALL, UnresolvedReason::as_str)
    );
    assert_eq!(list("Outcome"), wire(Outcome::ALL, Outcome::as_str));
    assert_eq!(list("SkipReason"), wire(SkipReason::ALL, SkipReason::as_str));
    let registry: Vec<String> = ALGORITHMS.iter().map(|a| a.id.to_owned()).collect();
    assert_eq!(
        list("AlgorithmId"),
        registry,
        "schema enum = algorithm registry (ADR-0008)"
    );

    let branches = |def: &str, key: &str| -> Vec<String> {
        bundle["$defs"][def]["oneOf"]
            .as_array()
            .unwrap_or_else(|| panic!("{def} has oneOf"))
            .iter()
            .map(|b| b["properties"][key]["const"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    let tag = |v: Value, key: &str| v[key].as_str().unwrap_or_default().to_owned();
    let confidences: Vec<String> = all_confidences()
        .into_iter()
        .map(|c| tag(serde_json::to_value(c).expect("json"), "state"))
        .collect();
    assert_eq!(branches("Confidence", "state"), confidences);
    let routes: Vec<String> = all_routes()
        .into_iter()
        .map(|r| tag(serde_json::to_value(r).expect("json"), "kind"))
        .collect();
    assert_eq!(branches("Route", "kind"), routes);
}

/// Adding a variant breaks the `match` below, which is the reminder to add it
/// to the list and to the schema.
fn all_confidences() -> Vec<Confidence> {
    let all = vec![
        Confidence::Proven,
        Confidence::Inferred,
        Confidence::Candidate,
        Confidence::Unresolved {
            reason: UnresolvedReason::Ambiguous,
        },
        Confidence::Observed,
    ];
    for c in &all {
        match c {
            Confidence::Proven
            | Confidence::Inferred
            | Confidence::Candidate
            | Confidence::Unresolved { .. }
            | Confidence::Observed => {}
        }
    }
    all
}

fn all_routes() -> Vec<Route> {
    let all = vec![
        Route::NetworkPolicy,
        Route::SourceChange,
        Route::ProviderUpdate,
        Route::HardwareRefresh,
        Route::Unknown {
            reason: UnresolvedReason::NoDeploymentEvidence,
        },
    ];
    for r in &all {
        match r {
            Route::NetworkPolicy
            | Route::SourceChange
            | Route::ProviderUpdate
            | Route::HardwareRefresh
            | Route::Unknown { .. } => {}
        }
    }
    all
}

/// Whether the Rust side refuses a record: serde first, then `check`.
fn rust_refuses<T: DeserializeOwned>(v: &Value, check: impl Fn(&T) -> Result<(), ContractError>) -> bool {
    match serde_json::from_value::<T>(v.clone()) {
        Err(_) => true,
        Ok(t) => check(&t).is_err(),
    }
}

/// Whether fx-core refuses a fact for its content: serde first, then `check`
/// on the fact with its honest id. Without the new id, a mutation of an
/// identity field is refused for the id alone, and a broken content check
/// goes unnoticed (found by `mutate-core-1.1.mjs`).
fn fx_core_refuses_content(v: &Value) -> bool {
    match serde_json::from_value::<Fact>(v.clone()) {
        Err(_) => true,
        Ok(f) => Fact {
            id: Fact::compute_id(&f.file, &f.span.digest, f.occurrence, &f.payload),
            ..f
        }
        .check()
        .is_err(),
    }
}

/// Removes each payload field in turn: the schema and fx-core both refuse
/// the fact, unless the field is optional, and then both accept it.
fn each_payload_field_is_required(good: &Value, optional: &[&str]) {
    let fields: Vec<String> = good["payload"]
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    assert!(fields.len() > optional.len(), "the payload has fields");
    for field in fields {
        let mut bad = good.clone();
        if let Some(o) = bad["payload"].as_object_mut() {
            o.remove(&field);
        }
        let refused = !optional.contains(&field.as_str());
        assert_eq!(
            validate("#/$defs/Fact", &bad).is_err(),
            refused,
            "schema, without {field}"
        );
        assert_eq!(fx_core_refuses_content(&bad), refused, "fx-core, without {field}");
    }
}

type Mutation = (&'static str, fn(&mut Value));

#[test]
fn bad_facts_are_refused_by_both_the_schema_and_fx_core() {
    let good = serde_json::to_value(fixed_fact()).expect("json");
    assert_eq!(validate("#/$defs/Fact", &good), Ok(()));
    assert!(!rust_refuses::<Fact>(&good, Fact::check));

    let mutations: &[Mutation] = &[
        ("unknown field", |v| v["extra"] = json!(1)),
        ("unknown payload field", |v| v["payload"]["extra"] = json!(1)),
        ("unknown confidence field", |v| v["confidence"]["extra"] = json!(1)),
        ("unknown span field", |v| v["span"]["extra"] = json!(1)),
        ("missing field", |v| {
            v.as_object_mut().map(|o| o.remove("occurrence"));
        }),
        ("bad enum value", |v| v["path_class"] = json!("production")),
        ("bad kind", |v| v["payload"]["kind"] = json!("crypto")),
        ("bad confidence state", |v| {
            v["confidence"] = json!({"state": "certain"})
        }),
        ("uppercase id", |v| v["id"] = json!("ABCDEF0123456789ABCDEF0123456789")),
        ("short digest", |v| v["span"]["digest"] = json!("abcd")),
        ("dot-dot path", |v| v["file"] = json!("src/../etc/passwd")),
        ("absolute path", |v| v["file"] = json!("/etc/passwd")),
        ("backslash path", |v| v["file"] = json!("src\\a.ts")),
        ("uppercase algorithm", |v| {
            v["payload"]["algorithm"]["value"] = json!("RSA")
        }),
        ("unregistered algorithm", |v| {
            v["payload"]["algorithm"]["value"] = json!("ecdsa-p-256")
        }),
        ("whitespace in symbol", |v| {
            v["payload"]["symbol"] = json!("create Sign")
        }),
        ("negative offset", |v| v["span"]["start"] = json!(-1)),
        ("line zero", |v| v["span"]["lines"]["start"]["line"] = json!(0)),
        ("other schema version", |v| v["schema_version"] = json!("2.0")),
        ("span without file in a step", |v| {
            v["derivation"][0].as_object_mut().map(|o| o.remove("file"));
        }),
        ("unresolved without reason", |v| {
            v["confidence"] = json!({"state": "unresolved"})
        }),
        ("reason on a proven confidence", |v| {
            v["confidence"] = json!({"state": "proven", "reason": "ambiguous"})
        }),
        ("unknown field in a resolved confidence", |v| {
            v["context"]["confidence"]["extra"] = json!(1)
        }),
    ];
    for (name, mutate) in mutations {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(validate("#/$defs/Fact", &bad).is_err(), "schema accepted: {name}");
        assert!(rust_refuses::<Fact>(&bad, Fact::check), "fx-core accepted: {name}");
    }
}

/// Each skip reason has one outcome, and only fx-core knows which (the
/// schema cannot). Pinned for every reason, so none moves between skipped,
/// partial and scanned unnoticed; `unsupported-encoding` is new in 1.2,
/// `parser-fallback` in 1.4.
#[test]
fn every_skip_reason_has_its_outcome() {
    use Outcome::{Partial, Scanned, Skipped};
    let want = [
        ("symlink", Skipped),
        ("not-regular-file", Skipped),
        ("vcs-metadata", Skipped),
        ("too-large", Skipped),
        ("too-deep", Skipped),
        ("unreadable", Skipped),
        ("unrepresentable-path", Skipped),
        ("normalization-collision", Skipped),
        ("case-collision", Scanned),
        ("changed-during-scan", Skipped),
        ("limit-exceeded", Partial),
        ("malformed", Partial),
        ("contract-violation", Partial),
        ("unsupported-encoding", Skipped),
        ("parser-fallback", Scanned),
    ];
    let got: Vec<(&str, Outcome)> = SkipReason::ALL.iter().map(|r| (r.as_str(), r.outcome())).collect();
    assert_eq!(got, want);
}

/// Q-E8: the certificate kind is as strict as the others.
#[test]
fn bad_certificates_are_refused_by_both_the_schema_and_fx_core() {
    let good = serde_json::to_value(fixed_certificate_fact()).expect("json");
    assert_eq!(validate("#/$defs/Fact", &good), Ok(()));
    assert!(!rust_refuses::<Fact>(&good, Fact::check));
    let v1 = serde_json::to_value(fixed_v1_root_fact()).expect("json");
    assert_eq!(v1["payload"]["version"], json!(1));
    assert_eq!(v1["payload"]["self_signed"], json!(true));
    assert_eq!(validate("#/$defs/Fact", &v1), Ok(()));
    assert!(!rust_refuses::<Fact>(&v1, Fact::check));

    let mutations: &[Mutation] = &[
        ("unknown certificate field", |v| v["payload"]["subject"] = json!("CN=x")),
        // Schema 1.2 (GA-14, GA-24): X.509 versions are 1, 2 and 3.
        ("version 0", |v| v["payload"]["version"] = json!(0)),
        ("version 4", |v| v["payload"]["version"] = json!(4)),
        ("version as text", |v| v["payload"]["version"] = json!("1")),
        ("self_signed as text", |v| v["payload"]["self_signed"] = json!("true")),
        ("unknown basic-constraints field", |v| {
            v["payload"]["basic_constraints"]["critical"] = json!(true)
        }),
        ("missing not_after", |v| {
            v["payload"].as_object_mut().map(|o| o.remove("not_after"));
        }),
        ("missing self_issued", |v| {
            v["payload"].as_object_mut().map(|o| o.remove("self_issued"));
        }),
        ("missing ca", |v| {
            v["payload"]["basic_constraints"]
                .as_object_mut()
                .map(|o| o.remove("ca"));
        }),
        ("bad format", |v| v["payload"]["format"] = json!("PEM")),
        ("uppercase fingerprint", |v| {
            v["payload"]["sha256"] = json!("AB".repeat(32))
        }),
        ("short fingerprint", |v| v["payload"]["sha256"] = json!("ab")),
        ("date without time", |v| v["payload"]["not_after"] = json!("2049-12-31")),
        ("offset instead of Z", |v| {
            v["payload"]["not_after"] = json!("2049-12-31T23:59:59+00:00")
        }),
        ("fractional seconds", |v| {
            v["payload"]["not_before"] = json!("2024-02-29T00:00:00.5Z")
        }),
        ("hour 24", |v| {
            v["payload"]["not_before"] = json!("2024-02-29T24:00:00Z")
        }),
        // One case per part of the pattern, so each part is shown to refuse.
        ("minute 60", |v| {
            v["payload"]["not_after"] = json!("2049-12-31T23:60:00Z")
        }),
        ("second 61", |v| {
            v["payload"]["not_after"] = json!("2049-12-31T23:59:61Z")
        }),
        ("month 13", |v| {
            v["payload"]["not_after"] = json!("2049-13-01T00:00:00Z")
        }),
        ("day 32", |v| v["payload"]["not_after"] = json!("2049-12-32T00:00:00Z")),
        ("lowercase z", |v| {
            v["payload"]["not_after"] = json!("2049-12-31T23:59:59z")
        }),
        ("space for T", |v| {
            v["payload"]["not_after"] = json!("2049-12-31 23:59:59Z")
        }),
        ("flag as a string", |v| v["payload"]["self_issued"] = json!("true")),
        ("flag as a number", |v| v["payload"]["mtc_proof"] = json!(0)),
        ("negative path length", |v| {
            v["payload"]["basic_constraints"]["path_len"] = json!(-1)
        }),
        ("path length over u32", |v| {
            v["payload"]["basic_constraints"]["path_len"] = json!(4_294_967_296_u64)
        }),
        ("certificate fields on a crypto-use", |v| {
            v["payload"]["kind"] = json!("crypto-use")
        }),
    ];
    for (name, mutate) in mutations {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(validate("#/$defs/Fact", &bad).is_err(), "schema accepted: {name}");
        assert!(fx_core_refuses_content(&bad), "fx-core accepted: {name}");
    }
    each_payload_field_is_required(&good, &["basic_constraints"]);

    // Calendar days and ids that match content: fx-core only.
    let only_fx_core: &[Mutation] = &[
        ("no such day", |v| {
            v["payload"]["not_after"] = json!("2049-02-30T00:00:00Z")
        }),
        ("not a leap year", |v| {
            v["payload"]["not_before"] = json!("2023-02-29T00:00:00Z")
        }),
        ("id that does not match content", |v| {
            v["payload"]["self_issued"] = json!(false)
        }),
    ];
    for (name, mutate) in only_fx_core {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(rust_refuses::<Fact>(&bad, Fact::check), "fx-core accepted: {name}");
    }
}

/// Q-E30: the protocol-setting kind is as strict as the others.
#[test]
fn bad_protocol_settings_are_refused_by_both_the_schema_and_fx_core() {
    let good = serde_json::to_value(fixed_protocol_setting_fact()).expect("json");
    assert_eq!(validate("#/$defs/Fact", &good), Ok(()));
    assert!(!rust_refuses::<Fact>(&good, Fact::check));

    let mutations: &[Mutation] = &[
        ("protocol ssh", |v| v["payload"]["protocol"] = json!("ssh")),
        ("protocol code-signing", |v| {
            v["payload"]["protocol"] = json!("code-signing")
        }),
        ("unknown field", |v| v["payload"]["value"] = json!("TLSv1.2")),
        ("unknown setting", |v| v["payload"]["setting"] = json!("protocols")),
        ("version tls1.4", |v| v["payload"]["versions"] = json!(["tls1.4"])),
        ("version as written", |v| v["payload"]["versions"] = json!(["TLSv1.2"])),
        ("whitespace in an item", |v| {
            v["payload"]["items"] = json!(["HIGH !aNULL"])
        }),
        ("empty item", |v| v["payload"]["items"] = json!([""])),
        ("missing symbol", |v| {
            v["payload"].as_object_mut().map(|o| o.remove("symbol"));
        }),
        ("missing items", |v| {
            v["payload"].as_object_mut().map(|o| o.remove("items"));
        }),
        ("missing versions", |v| {
            v["payload"].as_object_mut().map(|o| o.remove("versions"));
        }),
        ("setting fields on a dependency", |v| {
            v["payload"]["kind"] = json!("dependency")
        }),
        // No version to disagree with, so only the protocol check can refuse.
        ("an ssh selector", |v| {
            v["payload"]["protocol"] = json!("ssh");
            v["payload"]["setting"] = json!("cipher-selector");
            v["payload"]["versions"] = json!([]);
            v["payload"]["items"] = json!(["HIGH"]);
        }),
    ];
    for (name, mutate) in mutations {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(validate("#/$defs/Fact", &bad).is_err(), "schema accepted: {name}");
        assert!(fx_core_refuses_content(&bad), "fx-core accepted: {name}");
    }
    each_payload_field_is_required(&good, &[]);

    // Which list is filled, and versions of the right protocol: fx-core only.
    // Each mutation keeps the id honest, so `check` refuses the shape itself.
    let only_fx_core: &[Mutation] = &[
        ("min-version with two versions", |v| {
            v["payload"]["setting"] = json!("min-version")
        }),
        ("versions with none", |v| v["payload"]["versions"] = json!([])),
        ("versions with an item", |v| v["payload"]["items"] = json!(["HIGH"])),
        ("disabled-versions with none", |v| {
            v["payload"]["setting"] = json!("disabled-versions");
            v["payload"]["versions"] = json!([]);
        }),
        ("disabled-versions with an item", |v| {
            v["payload"]["setting"] = json!("disabled-versions");
            v["payload"]["items"] = json!(["HIGH"]);
        }),
        ("cipher-selector with versions", |v| {
            v["payload"]["setting"] = json!("cipher-selector");
            v["payload"]["items"] = json!(["HIGH"]);
        }),
        ("an ipsec version under tls", |v| {
            v["payload"]["versions"] = json!(["tls1.2", "ikev2"])
        }),
        ("a tls version under ipsec", |v| {
            v["payload"]["protocol"] = json!("ipsec")
        }),
        ("a selector with no items", |v| {
            v["payload"]["setting"] = json!("cipher-selector");
            v["payload"]["versions"] = json!([]);
        }),
    ];
    for (name, mutate) in only_fx_core {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(
            validate("#/$defs/Fact", &bad).is_ok(),
            "the schema refused {name}, so it is not fx-core only"
        );
        let fact: Fact = serde_json::from_value(bad).expect("well-formed");
        let reid = Fact {
            id: Fact::compute_id(&fact.file, &fact.span.digest, fact.occurrence, &fact.payload),
            ..fact
        };
        let err = reid.check().expect_err(name);
        assert_eq!(
            err.what(),
            "ProtocolSetting",
            "{name}: refused for the wrong reason: {err}"
        );
    }

    let mut moved = good.clone();
    moved["payload"]["versions"] = json!(["tls1.2", "tls1.0"]);
    assert!(
        rust_refuses::<Fact>(&moved, Fact::check),
        "fx-core accepted an id that does not match content"
    );
}

/// Q-E30: every protocol-setting value is part of the id, including the order
/// written: a selector's order is its preference.
#[test]
fn every_protocol_setting_value_changes_the_id() {
    let base = fixed_protocol_setting_fact();
    let Payload::ProtocolSetting(s) = &base.payload else {
        panic!("a protocol setting")
    };
    let text = |t: &str| ParamText::new(t).expect("item");
    let changes: Vec<(&str, ProtocolSetting)> = vec![
        (
            "protocol",
            ProtocolSetting {
                protocol: UsageContext::Ipsec,
                versions: vec![ProtocolVersion::Ikev2],
                ..s.clone()
            },
        ),
        (
            "setting",
            ProtocolSetting {
                setting: Setting::MinVersion,
                versions: vec![ProtocolVersion::Tls12],
                ..s.clone()
            },
        ),
        // The same versions turned off, not on: a different fact.
        (
            "disabled",
            ProtocolSetting {
                setting: Setting::DisabledVersions,
                ..s.clone()
            },
        ),
        (
            "version order",
            ProtocolSetting {
                versions: vec![ProtocolVersion::Tls12, ProtocolVersion::Tls10],
                ..s.clone()
            },
        ),
        (
            "one version fewer",
            ProtocolSetting {
                versions: vec![ProtocolVersion::Tls12],
                ..s.clone()
            },
        ),
        (
            "dtls",
            ProtocolSetting {
                versions: vec![ProtocolVersion::Dtls12],
                ..s.clone()
            },
        ),
        (
            "symbol",
            ProtocolSetting {
                symbol: Symbol::new("SSLProtocol").expect("symbol"),
                ..s.clone()
            },
        ),
        (
            "selector",
            ProtocolSetting {
                setting: Setting::CipherSelector,
                versions: vec![],
                items: vec![text("HIGH"), text("!aNULL")],
                ..s.clone()
            },
        ),
        (
            "selector order",
            ProtocolSetting {
                setting: Setting::CipherSelector,
                versions: vec![],
                items: vec![text("!aNULL"), text("HIGH")],
                ..s.clone()
            },
        ),
        // Items are separate fields, so joining two never collides with one.
        (
            "selector joined",
            ProtocolSetting {
                setting: Setting::CipherSelector,
                versions: vec![],
                items: vec![text("HIGH!aNULL")],
                ..s.clone()
            },
        ),
    ];
    let mut seen = std::collections::BTreeSet::from([base.id]);
    for (name, changed) in changes {
        changed
            .check()
            .unwrap_or_else(|e| panic!("{name} is not a valid setting: {e}"));
        let id = Fact::compute_id(
            &base.file,
            &base.span.digest,
            base.occurrence,
            &Payload::ProtocolSetting(changed),
        );
        assert!(seen.insert(id), "changing {name} kept an id already seen");
    }
}

/// Q-E8: every certificate value is part of the fact's identity, so two
/// certificates that differ anywhere never share an id.
#[test]
fn every_certificate_value_changes_the_id() {
    let base = fixed_certificate_fact();
    let Payload::Certificate(c) = &base.payload else {
        panic!("a certificate")
    };
    let changes: Vec<(&str, Certificate)> = vec![
        (
            "sha256",
            Certificate {
                sha256: Digest256::of(b"other"),
                ..c.clone()
            },
        ),
        (
            "format",
            Certificate {
                format: CertFormat::Der,
                ..c.clone()
            },
        ),
        (
            "not_before",
            Certificate {
                not_before: Timestamp::new("2024-02-29T00:00:01Z").expect("t"),
                ..c.clone()
            },
        ),
        (
            "not_after",
            Certificate {
                not_after: Timestamp::new("2049-12-31T23:59:58Z").expect("t"),
                ..c.clone()
            },
        ),
        (
            "no basic constraints",
            Certificate {
                basic_constraints: None,
                ..c.clone()
            },
        ),
        (
            "ca false",
            Certificate {
                basic_constraints: Some(BasicConstraints {
                    ca: false,
                    path_len: Some(1),
                }),
                ..c.clone()
            },
        ),
        (
            "no path length",
            Certificate {
                basic_constraints: Some(BasicConstraints {
                    ca: true,
                    path_len: None,
                }),
                ..c.clone()
            },
        ),
        (
            "path length 0",
            Certificate {
                basic_constraints: Some(BasicConstraints {
                    ca: true,
                    path_len: Some(0),
                }),
                ..c.clone()
            },
        ),
        (
            "self_issued",
            Certificate {
                self_issued: false,
                ..c.clone()
            },
        ),
        (
            "mtc_proof",
            Certificate {
                mtc_proof: true,
                ..c.clone()
            },
        ),
        (
            "mtc_authority",
            Certificate {
                mtc_authority: false,
                ..c.clone()
            },
        ),
    ];
    // Schema 1.2: each value of the two new fields is its own id, and none
    // is the 1.1 record's (absent).
    let mut changes = changes;
    for version in 1..=3 {
        changes.push((
            "version",
            Certificate {
                version: Some(version),
                ..c.clone()
            },
        ));
    }
    for self_signed in [false, true] {
        changes.push((
            "self_signed",
            Certificate {
                self_signed: Some(self_signed),
                ..c.clone()
            },
        ));
    }
    let mut seen = std::collections::BTreeSet::from([base.id]);
    for (name, changed) in changes {
        let id = Fact::compute_id(
            &base.file,
            &base.span.digest,
            base.occurrence,
            &Payload::Certificate(changed),
        );
        assert!(seen.insert(id), "changing {name} kept an id already seen");
    }
}

/// Some rules no JSON Schema can express. fx-core enforces them in `check`.
#[test]
fn what_only_fx_core_can_refuse() {
    let good = serde_json::to_value(fixed_fact()).expect("json");
    let mutations: &[Mutation] = &[
        ("id that does not match content", |v| v["occurrence"] = json!(7)),
        ("null value with a proven confidence", |v| {
            v["payload"]["algorithm"]["value"] = Value::Null
        }),
        ("known value without via", |v| v["payload"]["role"]["via"] = Value::Null),
        ("start after end", |v| v["span"]["start"] = json!(10_000)),
        ("NFD path", |v| v["file"] = json!("src/cafe\u{301}.ts")),
        ("a role the algorithm cannot play", |v| {
            v["payload"]["role"]["value"] = json!("hash")
        }),
    ];
    for (name, mutate) in mutations {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(rust_refuses::<Fact>(&bad, Fact::check), "fx-core accepted: {name}");
    }
}

#[test]
fn bad_findings_are_refused() {
    let good = serde_json::to_value(fixed_finding()).expect("json");
    assert_eq!(validate("#/$defs/Finding", &good), Ok(()));
    assert!(!rust_refuses::<Finding>(&good, Finding::check));
    let both: &[Mutation] = &[
        ("score above 1000", |v| v["score_permille"] = json!(1001)),
        ("fractional score", |v| v["score_permille"] = json!(12.5)),
        ("no facts", |v| v["evidence"]["facts"] = json!([])),
        ("no clause", |v| v["requirement"] = json!([])),
        ("no severity", |v| v["severity_by_profile"] = json!({})),
        ("bad route", |v| v["route"] = json!({"kind": "maybe"})),
        ("unknown route field", |v| {
            v["route"] = json!({"kind": "source-change", "extra": 1})
        }),
        ("reason on a known route", |v| {
            v["route"] = json!({"kind": "source-change", "reason": "not-proven"})
        }),
        ("unknown confidence field", |v| {
            v["confidence"] = json!({"state": "proven", "extra": 1})
        }),
        ("unknown route without reason", |v| {
            v["route"] = json!({"kind": "unknown"})
        }),
        ("bad profile name", |v| {
            v["severity_by_profile"] = json!({"CNSA 2.0": "high"})
        }),
    ];
    for (name, mutate) in both {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(validate("#/$defs/Finding", &bad).is_err(), "schema accepted: {name}");
        assert!(
            rust_refuses::<Finding>(&bad, Finding::check),
            "fx-core accepted: {name}"
        );
    }
    let mut renamed = good.clone();
    renamed["rule"] = json!("another.rule");
    assert!(
        rust_refuses::<Finding>(&renamed, Finding::check),
        "id must follow the rule"
    );
}

#[test]
fn bad_pack_records_are_refused() {
    let mut rng = Rng::new(7);
    let good = serde_json::to_value(pack_record(&mut rng)).expect("json");
    assert_eq!(validate("#/$defs/PackRecord", &good), Ok(()));
    let both: &[Mutation] = &[
        ("no profiles", |v| v["profiles"] = json!([])),
        ("bad date", |v| {
            v["dates"] = json!([{"date": "2030-13-01", "effect": "disallowed"}])
        }),
        ("bad effect", |v| {
            v["dates"] = json!([{"date": "2030-12-01", "effect": "banned"}])
        }),
        ("multi-line summary", |v| v["summary"] = json!("one\ntwo")),
        ("empty key-bits bound", |v| v["applies_to"]["key_bits"] = json!({})),
        ("bad pack version", |v| v["pack_version"] = json!("1.0")),
        ("unknown field", |v| {
            v["notes"] = json!("free text is rejected (ADR-0006)")
        }),
    ];
    for (name, mutate) in both {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(validate("#/$defs/PackRecord", &bad).is_err(), "schema accepted: {name}");
        assert!(
            rust_refuses::<PackRecord>(&bad, PackRecord::check),
            "fx-core accepted: {name}"
        );
    }
    let only_rust: &[Mutation] = &[
        ("unsorted algorithms", |v| {
            v["applies_to"]["algorithms"] = json!(["rsa", "ecdsa"])
        }),
        ("February 30th", |v| {
            v["dates"] = json!([{"date": "2030-02-30", "effect": "disallowed"}])
        }),
        ("min above max", |v| {
            v["applies_to"]["key_bits"] = json!({"min": 4096, "max": 2048})
        }),
        ("a size bound with no algorithms to bound", |v| {
            v["applies_to"]["algorithms"] = json!([]);
            v["applies_to"]["key_bits"] = json!({"max": 3071});
        }),
    ];
    for (name, mutate) in only_rust {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(
            rust_refuses::<PackRecord>(&bad, PackRecord::check),
            "fx-core accepted: {name}"
        );
    }
}

#[test]
fn bad_skip_records_are_refused() {
    let good = serde_json::to_value(SkipRecord::new("deploy/key.pem", SkipReason::Symlink, None).expect("valid"))
        .expect("json");
    assert_eq!(validate("#/$defs/SkipRecord", &good), Ok(()));
    let both: &[Mutation] = &[
        ("empty path", |v| v["path"] = json!("")),
        ("unknown reason", |v| v["reason"] = json!("ignored")),
        ("unknown outcome", |v| v["outcome"] = json!("dropped")),
        ("unknown field", |v| v["note"] = json!("free text")),
        ("bad extractor id", |v| v["extractor"] = json!("X509 Parser")),
    ];
    for (name, mutate) in both {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(validate("#/$defs/SkipRecord", &bad).is_err(), "schema accepted: {name}");
        assert!(
            rust_refuses::<SkipRecord>(&bad, SkipRecord::check),
            "fx-core accepted: {name}"
        );
    }
    let only_rust: &[Mutation] = &[
        ("outcome that does not follow from the reason", |v| {
            v["outcome"] = json!("scanned")
        }),
        ("extractor on a skipped record", |v| v["extractor"] = json!("x509")),
        ("parser-fallback naming no extractor", |v| {
            v["reason"] = json!("parser-fallback");
            v["outcome"] = json!("scanned");
        }),
    ];
    for (name, mutate) in only_rust {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(
            rust_refuses::<SkipRecord>(&bad, SkipRecord::check),
            "fx-core accepted: {name}"
        );
    }
    // A fallback names the extractor that fell back (B-07).
    let id = ExtractorId::new("lang-js").expect("id");
    assert!(SkipRecord::new("a.js", SkipReason::ParserFallback, Some(id)).is_ok());
}

/// Every version this build reads: each minor of its own major, up to its own.
fn versions_read() -> Vec<String> {
    let (major, minor) = SCHEMA_VERSION.split_once('.').expect("MAJOR.MINOR");
    let minor: u64 = minor.parse().expect("minor");
    (0..=minor).map(|m| format!("{major}.{m}")).collect()
}

/// A record's schema definition, the record as JSON, and whether fx-core refuses a JSON value as that kind.
type Kind = (&'static str, Value, fn(&Value) -> bool);

/// One record of each kind.
fn one_of_each() -> Vec<Kind> {
    let skip = SkipRecord::new("deploy/key.pem", SkipReason::Symlink, None).expect("valid");
    vec![
        ("#/$defs/Fact", serde_json::to_value(fixed_fact()).expect("json"), |v| {
            rust_refuses::<Fact>(v, Fact::check)
        }),
        (
            "#/$defs/Finding",
            serde_json::to_value(fixed_finding()).expect("json"),
            |v| rust_refuses::<Finding>(v, Finding::check),
        ),
        ("#/$defs/SkipRecord", serde_json::to_value(skip).expect("json"), |v| {
            rust_refuses::<SkipRecord>(v, SkipRecord::check)
        }),
        (
            "#/$defs/PackRecord",
            serde_json::to_value(pack_record(&mut Rng::new(7))).expect("json"),
            |v| rust_refuses::<PackRecord>(v, PackRecord::check),
        ),
        (
            "#/$defs/FindingsDocument",
            serde_json::to_value(fixed_document()).expect("json"),
            |v| rust_refuses::<FindingsDocument>(v, FindingsDocument::check),
        ),
    ]
}

/// Q-E13: the bundle lists exactly the versions fx-core reads.
#[test]
fn the_schema_reads_the_versions_fx_core_reads() {
    let bundle: Value = serde_json::from_str(schema::BUNDLE).expect("json");
    let listed: Vec<String> = bundle["$defs"]["SchemaVersion"]["enum"]
        .as_array()
        .expect("an enum of versions")
        .iter()
        .map(|v| v.as_str().expect("a string").to_owned())
        .collect();
    assert_eq!(listed, versions_read());
    assert!(listed.iter().all(|v| SchemaVersion::reads(v)));
}

/// Q-E13: a record from an earlier minor reads as it is, keeps its id, and is
/// written back with the current version.
fn reads_as_current<T>(def: &str, record: &T, check: fn(&T) -> Result<(), ContractError>)
where
    T: serde::Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    for version in versions_read() {
        let mut old = serde_json::to_value(record).expect("json");
        old["schema_version"] = json!(version);
        assert_eq!(validate(def, &old), Ok(()), "{def} {version}");
        let back: T = serde_json::from_value(old).unwrap_or_else(|e| panic!("{def} {version}: {e}"));
        assert_eq!(check(&back), Ok(()), "{def} {version}");
        assert_eq!(&back, record, "{def} {version}");
        let written = serde_json::to_value(&back).expect("json");
        assert_eq!(written["schema_version"], json!(SCHEMA_VERSION), "{def} {version}");
    }
}

#[test]
fn an_earlier_minor_reads_keeps_its_id_and_is_written_as_current() {
    assert!(versions_read().len() > 1, "this build has an earlier minor to read");
    // A crypto-use fact, as a 1.0 build wrote it. The certificate and
    // protocol-setting kinds are 1.1 only, so no 1.0 writer produced them.
    let fact = fixed_fact();
    reads_as_current("#/$defs/Fact", &fact, Fact::check);
    let mut old = serde_json::to_value(&fact).expect("json");
    old["schema_version"] = json!("1.0");
    let back: Fact = serde_json::from_value(old).expect("reads");
    assert_eq!(back.id, fact.id);
    assert_eq!(
        Fact::compute_id(&back.file, &back.span.digest, back.occurrence, &back.payload),
        fact.id
    );
    reads_as_current("#/$defs/Finding", &fixed_finding(), Finding::check);
    let skip = SkipRecord::new("deploy/key.pem", SkipReason::Symlink, None).expect("valid");
    reads_as_current("#/$defs/SkipRecord", &skip, SkipRecord::check);
    reads_as_current("#/$defs/PackRecord", &pack_record(&mut Rng::new(7)), PackRecord::check);
}

/// Q-E13: a newer minor, another major, and anything that is not a canonical
/// `MAJOR.MINOR` are refused by the schema and by fx-core, for every record kind.
#[test]
fn other_versions_are_refused_by_both_the_schema_and_fx_core() {
    let (major, minor) = SCHEMA_VERSION.split_once('.').expect("MAJOR.MINOR");
    let next_minor = format!("{major}.{}", minor.parse::<u64>().expect("minor") + 1);
    let next_major = format!("{}.0", major.parse::<u64>().expect("major") + 1);
    let mut refused: Vec<Value> = [
        next_minor.as_str(),
        next_major.as_str(),
        "1.10",
        "0.1",
        "0.9",
        "1",
        "1.",
        ".1",
        "1.1.0",
        "1.0.0",
        "01.1",
        "1.01",
        "1.00",
        "00.0",
        " 1.1",
        "1.1 ",
        "1. 1",
        "",
        "v1.1",
        "+1.1",
        "1.+1",
        "1.-1",
        "-1.1",
        "1,1",
        "1.1a",
        "1.0\n",
        "\u{661}.\u{661}",
        "\u{ff11}.\u{ff11}",
        "1.18446744073709551616",
        "18446744073709551617.0",
    ]
    .iter()
    .map(|v| json!(v))
    .collect();
    refused.extend([json!(1.1), json!(1), json!(null), json!(["1.1"])]);
    for (def, good, fx_core_refuses) in one_of_each() {
        assert_eq!(validate(def, &good), Ok(()), "{def}");
        assert!(!fx_core_refuses(&good), "{def}");
        for version in &refused {
            let mut bad = good.clone();
            bad["schema_version"] = version.clone();
            assert!(validate(def, &bad).is_err(), "schema accepted {def} {version}");
            assert!(fx_core_refuses(&bad), "fx-core accepted {def} {version}");
        }
        let mut missing = good.clone();
        missing.as_object_mut().map(|o| o.remove("schema_version"));
        assert!(
            validate(def, &missing).is_err(),
            "schema accepted {def} without a version"
        );
        assert!(fx_core_refuses(&missing), "fx-core accepted {def} without a version");
    }
}

/// A change to a document, given the fixed finding's rule.
type Change = fn(&mut Value, &str);

/// The path class of a document's first finding: the cell it is counted in.
fn class(v: &Value) -> String {
    v["findings"][0]["path_class"].as_str().expect("a class").to_owned()
}

/// ADR-0010: what the schema refuses in a `findings.json`, fx-core refuses
/// too; what no schema can express, fx-core alone refuses.
#[test]
fn a_findings_document_is_refused_where_adr_0010_says() {
    let good = serde_json::to_value(fixed_document()).expect("json");
    assert_eq!(validate("#/$defs/FindingsDocument", &good), Ok(()));
    let refuses = |v: &Value| rust_refuses::<FindingsDocument>(v, FindingsDocument::check);
    assert!(!refuses(&good));
    let rule = fixed_finding().rule.as_str().to_owned();
    assert_eq!(
        good["counts"]["rules"][&rule]["findings"]["non-compliant"][class(&good)],
        json!(1)
    );
    let both: [(&str, Change); 11] = [
        ("unknown field", |v, _| v["extra"] = json!(1)),
        ("no packs", |v, _| v["packs"] = json!([])),
        ("pack without reviewed", |v, _| {
            v["packs"][0].as_object_mut().map(|o| o.remove("reviewed"));
        }),
        ("pack id with a capital", |v, _| v["packs"][0]["id"] = json!("NSA")),
        ("negative judged", |v, r| v["counts"]["rules"][r]["judged"] = json!(-1)),
        ("a zero cell", |v, r| {
            let c = class(v);
            v["counts"]["rules"][r]["findings"]["non-compliant"][c] = json!(0);
        }),
        ("a compliance that is not one", |v, r| {
            v["counts"]["rules"][r]["findings"]["bad"] = json!({ "prod": 1 });
        }),
        ("a path class that is not one", |v, r| {
            v["counts"]["rules"][r]["findings"]["non-compliant"]["lib"] = json!(1);
        }),
        ("counts without unsure", |v, _| {
            v["counts"].as_object_mut().map(|o| o.remove("unsure"));
        }),
        ("unknown not_judged field", |v, _| {
            v["counts"]["not_judged"]["other"] = json!(0)
        }),
        ("as_of not a date", |v, _| v["as_of"] = json!("2026-02-30x")),
    ];
    for (name, change) in both {
        let mut bad = good.clone();
        change(&mut bad, &rule);
        assert!(
            validate("#/$defs/FindingsDocument", &bad).is_err(),
            "schema accepted: {name}"
        );
        assert!(refuses(&bad), "fx-core accepted: {name}");
    }
    let fx_core_only: [(&str, Change); 6] = [
        ("a finding whose id does not match it", |v, _| {
            v["findings"][0]["id"] = json!("0123456789abcdef0123456789abcdef");
        }),
        ("a cell off by one", |v, r| {
            let c = class(v);
            v["counts"]["rules"][r]["findings"]["non-compliant"][c] = json!(2);
        }),
        ("a finding's rule missing", |v, r| {
            v["counts"]["rules"].as_object_mut().map(|o| o.remove(r));
        }),
        ("a rule judged and waiting", |v, r| {
            v["counts"]["waiting"][r] = json!("B-05")
        }),
        ("a pack twice", |v, _| {
            let p = v["packs"][0].clone();
            if let Some(a) = v["packs"].as_array_mut() {
                a.push(p);
            }
        }),
        ("the same finding twice", |v, r| {
            let f = v["findings"][0].clone();
            if let Some(a) = v["findings"].as_array_mut() {
                a.push(f);
            }
            let c = class(v);
            v["counts"]["rules"][r]["findings"]["non-compliant"][c] = json!(2);
        }),
    ];
    for (name, change) in fx_core_only {
        let mut bad = good.clone();
        change(&mut bad, &rule);
        assert_eq!(
            validate("#/$defs/FindingsDocument", &bad),
            Ok(()),
            "{name}: the schema cannot tell"
        );
        assert!(refuses(&bad), "fx-core accepted: {name}");
    }
}
