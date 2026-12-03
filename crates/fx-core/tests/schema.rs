//! The schema bundle and the Rust types stay in step (ADR-0007), and both are strict.

mod support;

use fx_core::*;
use proptest::prelude::*;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use support::validator::Validator;
use support::{Rng, finding, fixed_fact, fixed_finding, pack_record, run, sample};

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
        let extractor = (reason.outcome() == Outcome::Partial).then(|| ExtractorId::new("x509").expect("id"));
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
    ];
    for (name, mutate) in only_rust {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(
            rust_refuses::<SkipRecord>(&bad, SkipRecord::check),
            "fx-core accepted: {name}"
        );
    }
}
