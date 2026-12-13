//! Built-in packs change only with a new version (ADR-0005), and reports print
//! these digests. If this fails, a record changed: bump the pack `version` and
//! the changed records' `pack_version`, note it in RULES-CHANGELOG, then pin
//! the new digest here. Never pin a new digest under a version already on `main`.

use fx_packs::builtin;

/// (pack id, version, digest)
const PINNED: &[(&str, &str, &str)] = &[
    (
        "nist-ir-8547",
        "0.1.0",
        "f5131bd631f66433ea55b181b48fee318fa84dfd4856dbd243491c033e40993b",
    ),
    (
        "nist-sp-800-131a",
        "0.1.0",
        "0da222b26f730cab72e7b70e81ac8f32f692b8804111b4f978772d025bcc2f67",
    ),
    (
        "nsa-pp-26-4956",
        "0.2.0",
        "5924fa19624da77612f4cdce74c5e24c310e529e7477d302c731d97415142baa",
    ),
];

#[test]
fn every_builtin_pack_matches_its_pinned_version_and_digest() {
    let packs = builtin().expect("valid");
    let actual: Vec<(String, String, String)> = packs
        .iter()
        .map(|p| (p.id().to_owned(), p.version().to_string(), p.digest().to_hex()))
        .collect();
    let pinned: Vec<(String, String, String)> = PINNED
        .iter()
        .map(|(a, b, c)| ((*a).to_owned(), (*b).to_owned(), (*c).to_owned()))
        .collect();
    assert_eq!(actual, pinned, "a pack changed; see this file's header");
}

#[test]
fn the_nsa_pack_covers_all_six_actions_and_says_it_is_unreviewed() {
    let packs = builtin().expect("valid");
    let nsa = packs.iter().find(|p| p.id() == "nsa-pp-26-4956").expect("present");
    for action in 1..=6 {
        let prefix = format!("nsa-pp-26-4956/a{action}-");
        assert!(
            nsa.records().iter().any(|r| r.id.as_str().starts_with(&prefix)),
            "Action {action} has records"
        );
    }
    for r in nsa.records() {
        assert!(
            r.source.section.as_str().starts_with("Action "),
            "{} cites its action",
            r.id
        );
    }
    assert!(!nsa.is_reviewed(), "no reviewer yet: reports must say unreviewed");
}
