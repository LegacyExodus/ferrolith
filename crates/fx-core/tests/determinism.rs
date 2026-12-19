//! Determinism of the contract (ADR-0003): same input, same bytes.

mod support;

use fx_core::*;
use proptest::prelude::*;
use support::{
    Rng, fixed_certificate_fact, fixed_fact, fixed_finding, fixed_protocol_setting_fact, fixed_v1_root_fact, ndjson,
    run, sample,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// D2, D3: the order in which an extractor pushes drafts never shows.
    #[test]
    fn push_order_does_not_change_output(seed in any::<u64>(), lines in 0usize..12, n in 0usize..16, shuffle in any::<u64>()) {
        let s = sample(seed, lines, n);
        let mut shuffled = s.drafts.clone();
        Rng::new(shuffle).shuffle(&mut shuffled);
        let a = run(&s.path, &s.lf, false, s.drafts).map(|f| ndjson(&f));
        let b = run(&s.path, &s.lf, false, shuffled).map(|f| ndjson(&f));
        prop_assert_eq!(a, b);
    }

    /// D5: a CRLF checkout gives the same facts, byte for byte, as an LF checkout.
    #[test]
    fn crlf_and_lf_checkouts_give_identical_facts(seed in any::<u64>(), lines in 0usize..12, n in 0usize..16) {
        let s = sample(seed, lines, n);
        let lf = run(&s.path, &s.lf, false, s.drafts.clone()).map(|f| ndjson(&f));
        let crlf = run(&s.path, &s.crlf, false, s.drafts).map(|f| ndjson(&f));
        prop_assert_eq!(lf, crlf);
    }

    /// Facts come out sorted by id, unique, and every id matches its content.
    #[test]
    fn facts_are_sorted_unique_and_self_consistent(seed in any::<u64>(), lines in 0usize..12, n in 0usize..16, binary in any::<bool>()) {
        let s = sample(seed, lines, n);
        if let Ok(facts) = run(&s.path, &s.lf, binary, s.drafts) {
            prop_assert!(facts.windows(2).all(|w| w[0].id < w[1].id));
            for f in &facts {
                prop_assert_eq!(f.check(), Ok(()));
                prop_assert_eq!(f.span.lines.is_some(), !binary);
            }
        }
    }
}

fn draft_at(text: &str, needle: &str, nth: usize) -> FactDraft {
    let at = text
        .match_indices(needle)
        .nth(nth)
        .map(|(i, _)| i as u64)
        .expect("needle");
    let mut d = fixed_fact_draft();
    d.range = ByteRange::new(at, at + needle.len() as u64).expect("range");
    d
}

fn fixed_fact_draft() -> FactDraft {
    let f = fixed_fact();
    FactDraft {
        range: f.span.range(),
        payload: f.payload,
        context: f.context,
        confidence: f.confidence,
        derivation: vec![],
    }
}

/// A-76: the facts of one long list all cite its line. Each range is hashed
/// once and columns are counted from a nearby mark, so 4,000 facts on a
/// 400 KB line take well under a second; hashing the line for each of them
/// took minutes in this profile.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test may time what it tests; D4 is about extractors"
)]
fn facts_that_cite_one_long_line_do_not_cost_its_length_each() {
    let path = RelPath::new("nginx.conf").expect("path");
    let text = format!("{}\n", "a-long-algorithm-name:".repeat(18_000));
    let line = ByteRange::new(0, text.len() as u64 - 1).expect("range");
    let drafts: Vec<FactDraft> = (0..4_000u64)
        .map(|i| {
            let mut d = fixed_fact_draft();
            d.range = ByteRange::new(i * 88, i * 88 + 21).expect("range");
            d.derivation = vec![DraftStep {
                step: StepId::new("config.nginx.directive").expect("step"),
                range: Some(line),
            }];
            d
        })
        .collect();
    let t = std::time::Instant::now();
    let facts = run(&path, text.as_bytes(), false, drafts).expect("facts");
    let took = t.elapsed();
    assert_eq!(facts.len(), 4_000);
    let whole = Span::new(text.as_bytes(), Some(&LineIndex::new(text.as_bytes())), line).expect("span");
    assert!(facts.iter().all(|f| f.derivation[0].span.as_ref() == Some(&whole)));
    assert!(took.as_secs() < 10, "took {took:?}");
}

#[test]
fn an_edit_elsewhere_moves_the_span_but_keeps_the_id() {
    let path = RelPath::new("src/a.ts").expect("path");
    let before = "x = 1;\nsign('RSA');\n";
    let after = "// new comment\nx = 1;\nsign('RSA');\n";
    let a = run(
        &path,
        before.as_bytes(),
        false,
        vec![draft_at(before, "sign('RSA')", 0)],
    )
    .expect("facts");
    let b = run(&path, after.as_bytes(), false, vec![draft_at(after, "sign('RSA')", 0)]).expect("facts");
    assert_eq!(a[0].id, b[0].id, "Q-W3: no id churn from unrelated edits");
    assert_ne!(a[0].span.start, b[0].span.start);
    assert_eq!(a[0].span.digest, b[0].span.digest);
}

#[test]
fn better_resolution_keeps_the_id() {
    let path = RelPath::new("src/a.ts").expect("path");
    let text = "sign('RSA');\n";
    let weak = draft_at(text, "sign('RSA')", 0);
    let mut strong = weak.clone();
    strong.confidence = Confidence::Inferred;
    strong.context = Resolved::known(UsageContext::Jose, Via::Import, Confidence::Inferred).expect("known");
    let a = run(&path, text.as_bytes(), false, vec![weak]).expect("facts");
    let b = run(&path, text.as_bytes(), false, vec![strong]).expect("facts");
    assert_eq!(a[0].id, b[0].id);
    assert_ne!(a[0], b[0]);
}

#[test]
fn identical_uses_are_numbered_by_position_and_never_merged() {
    // R2: two identical calls are two facts.
    let path = RelPath::new("src/a.ts").expect("path");
    let text = "sign('RSA');\nsign('RSA');\n";
    let first = draft_at(text, "sign('RSA')", 0);
    let second = draft_at(text, "sign('RSA')", 1);
    let facts = run(&path, text.as_bytes(), false, vec![second, first]).expect("facts");
    assert_eq!(facts.len(), 2);
    assert_ne!(facts[0].id, facts[1].id);
    let mut by_position: Vec<(u64, u32)> = facts.iter().map(|f| (f.span.start, f.occurrence)).collect();
    by_position.sort();
    assert_eq!(by_position, vec![(0, 0), (13, 1)]);
}

#[test]
fn exact_duplicates_merge_and_conflicting_ones_fail() {
    let path = RelPath::new("src/a.ts").expect("path");
    let text = "sign('RSA');\n";
    let d = draft_at(text, "sign('RSA')", 0);
    let merged = run(&path, text.as_bytes(), false, vec![d.clone(), d.clone()]).expect("facts");
    assert_eq!(merged.len(), 1);
    let mut other = d.clone();
    other.confidence = Confidence::Candidate;
    let conflict = run(&path, text.as_bytes(), false, vec![d, other]);
    assert!(conflict.is_err_and(|e| e.contains("two different crypto-use drafts")));
}

#[test]
fn drafts_outside_the_file_are_refused() {
    let path = RelPath::new("src/a.ts").expect("path");
    let mut d = fixed_fact_draft();
    d.range = ByteRange::new(0, 999).expect("range");
    assert!(run(&path, b"short\n", false, vec![d]).is_err());
}

/// Golden ids. They were cross-checked with an independent Node.js
/// implementation of the ADR-0007 preimage: `node crates/fx-core/tests/golden/check-ids.js`.
/// If this test fails, ids changed: that is a contract change, not a test to
/// update casually.
#[test]
fn golden_ids_do_not_drift() {
    let fact = fixed_fact();
    assert_eq!(fact.span.digest.to_hex(), GOLDEN_SPAN_DIGEST);
    assert_eq!(fact.id.to_hex(), GOLDEN_FACT_ID);
    assert_eq!(fixed_finding().id.to_hex(), GOLDEN_FINDING_ID);
    let cert = fixed_certificate_fact();
    assert_eq!(cert.span.digest.to_hex(), GOLDEN_CERT_SPAN_DIGEST);
    assert_eq!(
        cert.id.to_hex(),
        GOLDEN_CERT_FACT_ID,
        "a 1.1 certificate keeps its id under 1.2"
    );
    assert_eq!(fixed_v1_root_fact().id.to_hex(), GOLDEN_V1_ROOT_FACT_ID);
    assert_eq!(fixed_protocol_setting_fact().id.to_hex(), GOLDEN_SETTING_FACT_ID);
}

const GOLDEN_SPAN_DIGEST: &str = "0624ed9a84760fc46d1712fc1d51e6fc33229157234579870cd2d074ec09929a";
const GOLDEN_FACT_ID: &str = "c4c450de0ba2246c15111171f4bf5ac1";
const GOLDEN_FINDING_ID: &str = "06ff60c229dbce7bebd2f466c25edfc0";
const GOLDEN_CERT_SPAN_DIGEST: &str = "c9b7bf9d834e5a81cabdeb93799e15c517794d75fed3cfaf98b0a11ef3be2924";
const GOLDEN_CERT_FACT_ID: &str = "ce57f391756f5e379f5d3ac5d86c224e";
/// Schema 1.2: a version 1 root, with `version` and `self_signed`.
const GOLDEN_V1_ROOT_FACT_ID: &str = "78298e3fb678c683476d339b79cc271d";
const GOLDEN_SETTING_FACT_ID: &str = "b9b0c35b1097a705eeb44635ccf91630";
