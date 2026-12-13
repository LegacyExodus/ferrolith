//! Schema and invariant tests for `data/readiness/libraries.toml` (QUEUE B-05).

use fx_core::Ecosystem;
use fx_deps::readiness::{BUILTIN_SCHEMA, BUILTIN_TOML, DefaultState, Feature, PackageRef, ReadinessDb};
use serde_json::Value;
use std::collections::BTreeSet;

/// Minimal strict JSON Schema 2020-12 validator for `data/readiness/readiness.schema.json`.
///
/// Refuses any keyword or pattern it does not explicitly implement so a schema
/// rule can never be silently ignored.
struct SchemaValidator {
    root: Value,
}

const KNOWN_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "$defs",
    "$ref",
    "type",
    "required",
    "additionalProperties",
    "properties",
    "items",
    "minItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "pattern",
    "enum",
];

impl SchemaValidator {
    fn new(raw: &str) -> Result<Self, String> {
        let root: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        let v = Self { root };
        v.audit(&v.root, "#")?;
        Ok(v)
    }

    fn audit(&self, node: &Value, at: &str) -> Result<(), String> {
        if node.is_boolean() {
            return Ok(());
        }
        let obj = node.as_object().ok_or_else(|| format!("{at}: expected object"))?;
        for (k, v) in obj {
            if !KNOWN_KEYWORDS.contains(&k.as_str()) {
                return Err(format!("{at}: unsupported keyword {k:?}"));
            }
            let here = format!("{at}/{k}");
            match k.as_str() {
                "$defs" | "properties" => {
                    for (name, sub) in v.as_object().ok_or_else(|| format!("{here}: expected object"))? {
                        self.audit(sub, &format!("{here}/{name}"))?;
                    }
                }
                "additionalProperties" | "items" => self.audit(v, &here)?,
                "$ref" => {
                    let r = v.as_str().ok_or_else(|| format!("{here}: expected string"))?;
                    self.resolve(r)?;
                }
                "pattern" => {
                    let p = v.as_str().ok_or_else(|| format!("{here}: expected string"))?;
                    check_known_pattern(p, "")?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn resolve(&self, r: &str) -> Result<&Value, String> {
        let ptr = r.strip_prefix('#').ok_or_else(|| format!("non-local $ref {r:?}"))?;
        self.root.pointer(ptr).ok_or_else(|| format!("unresolved $ref {r:?}"))
    }

    fn validate(&self, instance: &Value) -> Result<(), String> {
        self.check(&self.root, instance, "$")
    }

    fn check(&self, schema: &Value, instance: &Value, at: &str) -> Result<(), String> {
        if let Some(b) = schema.as_bool() {
            return if b { Ok(()) } else { Err(format!("{at}: disallowed")) };
        }
        let obj = schema.as_object().ok_or_else(|| format!("{at}: invalid schema"))?;
        if let Some(r) = obj.get("$ref").and_then(Value::as_str) {
            self.check(self.resolve(r)?, instance, at)?;
        }
        if let Some(ty) = obj.get("type").and_then(Value::as_str) {
            let ok = match ty {
                "object" => instance.is_object(),
                "array" => instance.is_array(),
                "string" => instance.is_string(),
                other => return Err(format!("{at}: unsupported type {other:?}")),
            };
            if !ok {
                return Err(format!("{at}: expected {ty}, got {instance}"));
            }
        }
        if let Some(allowed) = obj.get("enum").and_then(Value::as_array)
            && !allowed.contains(instance)
        {
            return Err(format!("{at}: {instance} is not in enum {allowed:?}"));
        }
        if let Some(s) = instance.as_str() {
            let n = u64::try_from(s.chars().count()).unwrap_or(u64::MAX);
            if let Some(min) = obj.get("minLength").and_then(Value::as_u64)
                && n < min
            {
                return Err(format!("{at}: length {n} < minLength {min}"));
            }
            if let Some(max) = obj.get("maxLength").and_then(Value::as_u64)
                && n > max
            {
                return Err(format!("{at}: length {n} > maxLength {max}"));
            }
            if let Some(p) = obj.get("pattern").and_then(Value::as_str)
                && !check_known_pattern(p, s)?
            {
                return Err(format!("{at}: {s:?} does not match pattern {p:?}"));
            }
        }
        if let Some(arr) = instance.as_array() {
            let n = u64::try_from(arr.len()).unwrap_or(u64::MAX);
            if let Some(min) = obj.get("minItems").and_then(Value::as_u64)
                && n < min
            {
                return Err(format!("{at}: {n} items < minItems {min}"));
            }
            if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                for i in 0..arr.len() {
                    for j in (i + 1)..arr.len() {
                        if arr[i] == arr[j] {
                            return Err(format!("{at}: duplicate item {}", arr[i]));
                        }
                    }
                }
            }
            if let Some(item_schema) = obj.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    self.check(item_schema, item, &format!("{at}[{i}]"))?;
                }
            }
        }
        if let Some(map) = instance.as_object() {
            if let Some(req) = obj.get("required").and_then(Value::as_array) {
                for k in req {
                    let key = k.as_str().ok_or_else(|| format!("{at}: non-string required"))?;
                    if !map.contains_key(key) {
                        return Err(format!("{at}: missing required property {key:?}"));
                    }
                }
            }
            let props = obj.get("properties").and_then(Value::as_object);
            let addl = obj.get("additionalProperties");
            for (k, v) in map {
                if let Some(sub) = props.and_then(|p| p.get(k)) {
                    self.check(sub, v, &format!("{at}.{k}"))?;
                } else if let Some(addl_schema) = addl {
                    self.check(addl_schema, v, &format!("{at}.{k}"))?;
                }
            }
        }
        Ok(())
    }
}

fn check_known_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        "^[a-z0-9]+(-[a-z0-9]+)*$" => Ok(!value.is_empty()
            && value
                .split('-')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))),
        r"^(cargo|go|maven|npm|pypi):[^\u0000-\u0020\u007F-\u009F]+$" => {
            let Some((eco, name)) = value.split_once(':') else {
                return Ok(false);
            };
            Ok(matches!(eco, "cargo" | "go" | "maven" | "npm" | "pypi")
                && !name.is_empty()
                && !name.chars().any(|c| c <= ' ' || ('\u{7F}'..='\u{9F}').contains(&c)))
        }
        r"^https://[^\u0000-\u0020\u007F-\u009F]+$" => Ok(value.strip_prefix("https://").is_some_and(|rest| {
            !rest.is_empty() && !rest.chars().any(|c| c <= ' ' || ('\u{7F}'..='\u{9F}').contains(&c))
        })),
        "^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$" => {
            let b = value.as_bytes();
            if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
                return Ok(false);
            }
            if !b[0..4].iter().all(u8::is_ascii_digit)
                || !b[5..7].iter().all(u8::is_ascii_digit)
                || !b[8..10].iter().all(u8::is_ascii_digit)
            {
                return Ok(false);
            }
            let m = (b[5] - b'0') * 10 + (b[6] - b'0');
            let d = (b[8] - b'0') * 10 + (b[9] - b'0');
            Ok((1..=12).contains(&m) && (1..=31).contains(&d))
        }
        r"^[^\u0000-\u0020\u007F-\u009F]+$" => {
            Ok(!value.is_empty() && !value.chars().any(|c| c <= ' ' || ('\u{7F}'..='\u{9F}').contains(&c)))
        }
        r"^[^\u0000-\u001F\u007F-\u009F]+$" => {
            Ok(!value.is_empty() && !value.chars().any(|c| c < ' ' || ('\u{7F}'..='\u{9F}').contains(&c)))
        }
        "^[a-z0-9][a-z0-9./-]*$" => {
            let mut chars = value.chars();
            let Some(first) = chars.next() else {
                return Ok(false);
            };
            Ok((first.is_ascii_lowercase() || first.is_ascii_digit())
                && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '/' | '-')))
        }
        other => Err(format!("unimplemented schema pattern {other:?}")),
    }
}

fn toml_as_json(src: &str) -> Value {
    let tv: toml::Value = toml::from_str(src).expect("valid TOML");
    serde_json::to_value(tv).expect("TOML converts to JSON")
}

#[test]
fn builtin_database_matches_schema_and_rust_validator() {
    let validator = SchemaValidator::new(BUILTIN_SCHEMA).expect("valid schema");
    let json = toml_as_json(BUILTIN_TOML);
    validator
        .validate(&json)
        .expect("data/readiness/libraries.toml must satisfy readiness.schema.json");

    let db = ReadinessDb::builtin().expect("data/readiness/libraries.toml must pass ReadinessDb::builtin");
    assert_eq!(db.libraries().len(), 30, "v0 readiness DB tracks 30 libraries");

    let claim_count: usize = db.libraries().iter().map(|l| l.claims.len()).sum();
    assert!(claim_count >= 70, "expected >= 70 verified claims, got {claim_count}");

    let unique_sources: BTreeSet<&str> = db
        .libraries()
        .iter()
        .flat_map(|l| {
            std::iter::once(l.reviewed_source.as_str())
                .chain(l.claims.iter().flat_map(|c| c.sources.iter().map(String::as_str)))
        })
        .collect();
    assert!(!unique_sources.is_empty());
}

#[test]
fn openssl_default_group_list_tracks_3_5_0_and_4_0_0_from_t1_lib_c() {
    let db = ReadinessDb::builtin().expect("valid builtin DB");
    let openssl = db.by_id("openssl").expect("openssl present");

    let tls_ke: Vec<_> = openssl
        .claims
        .iter()
        .filter(|c| c.feature == Feature::TlsKeyEstablishment)
        .collect();

    // 3.5.0 (below 4.0.0): X25519MLKEM768 preferred; SecP256r1MLKEM768 & SecP384r1MLKEM1024 off.
    let v35_pref = tls_ke
        .iter()
        .find(|c| {
            c.from == "3.5.0" && c.below.as_deref() == Some("4.0.0") && c.default == Some(DefaultState::Preferred)
        })
        .expect("OpenSSL 3.5.0 preferred claim");
    assert_eq!(v35_pref.algorithms.len(), 1);
    assert_eq!(v35_pref.algorithms[0].as_str(), "x25519mlkem768");
    assert!(
        v35_pref
            .sources
            .iter()
            .any(|s| s.contains("openssl-3.5.0/ssl/t1_lib.c")),
        "3.5.0 DEFAULT claim must cite ssl/t1_lib.c at openssl-3.5.0"
    );

    let v35_off = tls_ke
        .iter()
        .find(|c| c.from == "3.5.0" && c.below.as_deref() == Some("4.0.0") && c.default == Some(DefaultState::Off))
        .expect("OpenSSL 3.5.0 off claim");
    let v35_off_algs: Vec<&str> = v35_off.algorithms.iter().map(|a| a.as_str()).collect();
    assert_eq!(v35_off_algs, vec!["secp256r1mlkem768", "secp384r1mlkem1024"]);

    // 4.0.0: X25519MLKEM768 preferred; SecP256r1MLKEM768 offered; SecP384r1MLKEM1024 off.
    let v40_offered = tls_ke
        .iter()
        .find(|c| c.from == "4.0.0" && c.default == Some(DefaultState::Offered))
        .expect("OpenSSL 4.0.0 offered claim for SecP256r1MLKEM768");
    let v40_offered_algs: Vec<&str> = v40_offered.algorithms.iter().map(|a| a.as_str()).collect();
    assert_eq!(v40_offered_algs, vec!["secp256r1mlkem768"]);
    assert!(
        v40_offered
            .sources
            .iter()
            .any(|s| s.contains("openssl-4.0.0/ssl/t1_lib.c")),
        "4.0.0 DEFAULT claim must cite ssl/t1_lib.c at openssl-4.0.0"
    );

    let v40_pref = tls_ke
        .iter()
        .find(|c| c.from == "4.0.0" && c.default == Some(DefaultState::Preferred))
        .expect("OpenSSL 4.0.0 preferred claim");
    assert_eq!(v40_pref.algorithms[0].as_str(), "x25519mlkem768");

    let v40_off = tls_ke
        .iter()
        .find(|c| c.from == "4.0.0" && c.default == Some(DefaultState::Off))
        .expect("OpenSSL 4.0.0 off claim");
    let v40_off_algs: Vec<&str> = v40_off.algorithms.iter().map(|a| a.as_str()).collect();
    assert_eq!(v40_off_algs, vec!["secp384r1mlkem1024"]);
}

#[test]
fn lookup_and_lf_crlf_digest_invariance() {
    let db = ReadinessDb::builtin().expect("valid builtin DB");
    assert_eq!(db.by_id("rustls").map(|l| l.name.as_str()), Some("rustls"));
    assert_eq!(db.by_id("nonexistent"), None);
    assert_eq!(
        db.by_package(Ecosystem::Cargo, "rustls").map(|l| l.id.as_str()),
        Some("rustls")
    );
    assert_eq!(
        db.by_package(Ecosystem::Npm, "jose").map(|l| l.id.as_str()),
        Some("jose")
    );
    assert_eq!(
        db.by_package(Ecosystem::Pypi, "cryptography").map(|l| l.id.as_str()),
        Some("cryptography")
    );
    assert_eq!(
        db.by_package(Ecosystem::Pypi, "Cryptography").map(|l| l.id.as_str()),
        Some("cryptography")
    );
    let pypi_doc = VALID_MINIMAL.replace("cargo:alpha", "pypi:my_pkg.name");
    let pypi_db = ReadinessDb::parse_toml(&pypi_doc).expect("pypi doc");
    assert_eq!(
        pypi_db
            .by_package(Ecosystem::Pypi, "My--Pkg__Name")
            .map(|l| l.id.as_str()),
        Some("alpha")
    );
    assert_eq!(
        db.by_package(Ecosystem::Go, "github.com/cloudflare/circl")
            .map(|l| l.id.as_str()),
        Some("circl")
    );
    assert_eq!(
        db.by_package(Ecosystem::Maven, "org.bouncycastle:bcprov-jdk18on")
            .map(|l| l.id.as_str()),
        Some("bouncy-castle")
    );
    assert_eq!(db.by_package(Ecosystem::Cargo, "not-a-crate"), None);

    let pkg = PackageRef::parse("cargo:rustls").expect("valid ref");
    assert_eq!(pkg.as_wire(), "cargo:rustls");

    let crlf = BUILTIN_TOML.replace('\n', "\r\n");
    let db_crlf = ReadinessDb::parse_toml(&crlf).expect("CRLF parses");
    assert_eq!(db.digest(), db_crlf.digest(), "digest must match across LF and CRLF");
}

const VALID_MINIMAL: &str = r#"
[[library]]
id = "alpha"
name = "Alpha"
packages = ["cargo:alpha"]
reviewed = "1.0.0"
reviewed_source = "https://example.invalid/releases/v1.0.0"
checked = "2026-12-12"

[[library.claim]]
feature = "ml-kem"
algorithms = ["ml-kem-768"]
from = "1.0.0"
sources = ["https://example.invalid/releases/v1.0.0"]
checked = "2026-12-12"
"#;

#[test]
fn valid_minimal_passes_both_schema_and_rust() {
    let validator = SchemaValidator::new(BUILTIN_SCHEMA).expect("valid schema");
    validator
        .validate(&toml_as_json(VALID_MINIMAL))
        .expect("minimal passes schema");
    let db = ReadinessDb::parse_toml(VALID_MINIMAL).expect("minimal passes rust");
    assert_eq!(db.libraries().len(), 1);
    assert_eq!(db.libraries()[0].claims[0].feature.as_str(), "ml-kem");
    assert_eq!(DefaultState::Off.as_str(), "off");
    assert_eq!(DefaultState::Offered.as_str(), "offered");
    assert_eq!(DefaultState::Preferred.as_str(), "preferred");
    assert_eq!(Feature::IkeKeyExchange.as_str(), "ike-key-exchange");
    assert_eq!(Feature::MlDsa.as_str(), "ml-dsa");
    assert_eq!(Feature::SlhDsa.as_str(), "slh-dsa");
    assert_eq!(Feature::SshKeyExchange.as_str(), "ssh-key-exchange");
    assert_eq!(Feature::TlsKeyEstablishment.as_str(), "tls-key-establishment");
    assert_eq!(Feature::TlsSignature.as_str(), "tls-signature");
}

#[test]
fn rejects_claim_without_source_or_date_and_all_malformed_variants() {
    let validator = SchemaValidator::new(BUILTIN_SCHEMA).expect("valid schema");

    // 1. Missing sources on claim -> refused by BOTH schema and Rust.
    let no_sources = VALID_MINIMAL.replace("sources = [\"https://example.invalid/releases/v1.0.0\"]\n", "");
    assert!(validator.validate(&toml_as_json(&no_sources)).is_err());
    assert!(ReadinessDb::parse_toml(&no_sources).is_err());

    // 2. Empty sources array -> refused by BOTH schema and Rust.
    let empty_sources = VALID_MINIMAL.replace(
        "sources = [\"https://example.invalid/releases/v1.0.0\"]",
        "sources = []",
    );
    assert!(validator.validate(&toml_as_json(&empty_sources)).is_err());
    assert!(ReadinessDb::parse_toml(&empty_sources).is_err());

    // 3. Non-HTTPS source URL -> refused by BOTH schema and Rust.
    let http_source = VALID_MINIMAL.replace(
        "sources = [\"https://example.invalid/releases/v1.0.0\"]",
        "sources = [\"http://example.invalid/releases/v1.0.0\"]",
    );
    assert!(validator.validate(&toml_as_json(&http_source)).is_err());
    assert!(ReadinessDb::parse_toml(&http_source).is_err());

    // 4. URL with missing host or whitespace -> refused by Rust (and whitespace by schema).
    let no_host = VALID_MINIMAL.replace(
        "sources = [\"https://example.invalid/releases/v1.0.0\"]",
        "sources = [\"https:///path\"]",
    );
    assert!(ReadinessDb::parse_toml(&no_host).is_err());
    let ws_url = VALID_MINIMAL.replace(
        "sources = [\"https://example.invalid/releases/v1.0.0\"]",
        "sources = [\"https://example.invalid/a b\"]",
    );
    assert!(validator.validate(&toml_as_json(&ws_url)).is_err());
    assert!(ReadinessDb::parse_toml(&ws_url).is_err());

    // 5. Duplicate source URL -> refused by BOTH schema and Rust.
    let dup_source = VALID_MINIMAL.replace(
        "sources = [\"https://example.invalid/releases/v1.0.0\"]",
        "sources = [\"https://example.invalid/releases/v1.0.0\", \"https://example.invalid/releases/v1.0.0\"]",
    );
    assert!(validator.validate(&toml_as_json(&dup_source)).is_err());
    assert!(ReadinessDb::parse_toml(&dup_source).is_err());

    // 6. Missing checked date on claim -> refused by BOTH schema and Rust.
    let idx = VALID_MINIMAL.rfind("checked = \"2026-12-12\"").expect("claim checked");
    let missing_claim_date = format!("{}{}", &VALID_MINIMAL[..idx], &VALID_MINIMAL[idx + 22..]);
    assert!(validator.validate(&toml_as_json(&missing_claim_date)).is_err());
    assert!(ReadinessDb::parse_toml(&missing_claim_date).is_err());

    // 7. Invalid calendar date (Feb 30) -> refused by Rust (`fx_core::Date`).
    let bad_calendar_date = VALID_MINIMAL.replacen("checked = \"2026-12-12\"", "checked = \"2026-02-30\"", 1);
    assert!(ReadinessDb::parse_toml(&bad_calendar_date).is_err());

    // 8. Bad date syntax -> refused by BOTH schema and Rust.
    let bad_date_fmt = VALID_MINIMAL.replacen("checked = \"2026-12-12\"", "checked = \"2026-13-01\"", 1);
    assert!(validator.validate(&toml_as_json(&bad_date_fmt)).is_err());
    assert!(ReadinessDb::parse_toml(&bad_date_fmt).is_err());

    // 9. Unregistered algorithm id -> refused by Rust (ADR-0008).
    let bad_alg = VALID_MINIMAL.replace("algorithms = [\"ml-kem-768\"]", "algorithms = [\"kyber-768\"]");
    assert!(ReadinessDb::parse_toml(&bad_alg).is_err());

    // 10. Empty, unsorted, or duplicate algorithms -> refused by Rust.
    let empty_alg = VALID_MINIMAL.replace("algorithms = [\"ml-kem-768\"]", "algorithms = []");
    assert!(validator.validate(&toml_as_json(&empty_alg)).is_err());
    assert!(ReadinessDb::parse_toml(&empty_alg).is_err());
    let unsorted_alg = VALID_MINIMAL.replace(
        "algorithms = [\"ml-kem-768\"]",
        "algorithms = [\"ml-kem-768\", \"ml-kem-512\"]",
    );
    assert!(ReadinessDb::parse_toml(&unsorted_alg).is_err());
    let dup_alg = VALID_MINIMAL.replace(
        "algorithms = [\"ml-kem-768\"]",
        "algorithms = [\"ml-kem-768\", \"ml-kem-768\"]",
    );
    assert!(validator.validate(&toml_as_json(&dup_alg)).is_err());
    assert!(ReadinessDb::parse_toml(&dup_alg).is_err());

    // 11. Unsorted, duplicate, or malformed library id.
    let unsorted_libs = format!(
        "{VALID_MINIMAL}\n[[library]]\nid = \"aardvark\"\nname = \"Aardvark\"\npackages = []\nreviewed = \"1.0\"\nreviewed_source = \"https://example.invalid/a\"\nchecked = \"2026-12-12\"\n"
    );
    assert!(ReadinessDb::parse_toml(&unsorted_libs).is_err());
    let no_pkg_minimal = VALID_MINIMAL.replace("packages = [\"cargo:alpha\"]", "packages = []");
    let dup_libs = format!("{no_pkg_minimal}\n{no_pkg_minimal}");
    let dup_err = ReadinessDb::parse_toml(&dup_libs).expect_err("duplicate library id must fail");
    assert!(dup_err.to_string().contains("out of order or duplicate"), "{dup_err}");
    for bad_id in ["Alpha", "a__b", "-alpha", "alpha-", ""] {
        let doc = VALID_MINIMAL.replace("id = \"alpha\"", &format!("id = \"{bad_id}\""));
        assert!(validator.validate(&toml_as_json(&doc)).is_err(), "schema {bad_id:?}");
        assert!(ReadinessDb::parse_toml(&doc).is_err(), "rust {bad_id:?}");
    }

    // 12. Invalid package refs (missing ':', unknown ecosystem, unsorted, duplicate across libraries).
    for bad_pkg in ["alpha", "gem:alpha", "cargo:", "cargo:a b"] {
        let doc = VALID_MINIMAL.replace("packages = [\"cargo:alpha\"]", &format!("packages = [\"{bad_pkg}\"]"));
        assert!(validator.validate(&toml_as_json(&doc)).is_err(), "schema {bad_pkg:?}");
        assert!(ReadinessDb::parse_toml(&doc).is_err(), "rust {bad_pkg:?}");
    }
    let unsorted_pkgs = VALID_MINIMAL.replace("packages = [\"cargo:alpha\"]", "packages = [\"npm:z\", \"cargo:a\"]");
    assert!(ReadinessDb::parse_toml(&unsorted_pkgs).is_err());
    let shared_pkg = format!(
        "{VALID_MINIMAL}\n[[library]]\nid = \"beta\"\nname = \"Beta\"\npackages = [\"cargo:alpha\"]\nreviewed = \"1.0\"\nreviewed_source = \"https://example.invalid/b\"\nchecked = \"2026-12-12\"\n"
    );
    assert!(ReadinessDb::parse_toml(&shared_pkg).is_err());
    let pypi_dup_across_libs = format!(
        "{}\n[[library]]\nid = \"beta\"\nname = \"Beta\"\npackages = [\"pypi:foo-bar\"]\nreviewed = \"1.0\"\nreviewed_source = \"https://example.invalid/b\"\nchecked = \"2026-12-12\"\n",
        VALID_MINIMAL.replace("cargo:alpha", "pypi:Foo_Bar")
    );
    assert!(
        ReadinessDb::parse_toml(&pypi_dup_across_libs).is_err(),
        "PEP 503-equivalent PyPI names across libraries must be refused"
    );

    // 13. below == from, empty version, empty condition, control chars, unknown field, empty DB.
    let same_below = VALID_MINIMAL.replace("from = \"1.0.0\"", "from = \"1.0.0\"\nbelow = \"1.0.0\"");
    assert!(ReadinessDb::parse_toml(&same_below).is_err());
    let empty_from = VALID_MINIMAL.replace("from = \"1.0.0\"", "from = \"\"");
    assert!(validator.validate(&toml_as_json(&empty_from)).is_err());
    assert!(ReadinessDb::parse_toml(&empty_from).is_err());
    let blank_cond = VALID_MINIMAL.replace("from = \"1.0.0\"", "from = \"1.0.0\"\ncondition = \"   \"");
    assert!(ReadinessDb::parse_toml(&blank_cond).is_err());
    let ctrl_name = VALID_MINIMAL.replace("name = \"Alpha\"", "name = \"Al\\u0007pha\"");
    assert!(validator.validate(&toml_as_json(&ctrl_name)).is_err());
    assert!(ReadinessDb::parse_toml(&ctrl_name).is_err());
    let unknown_field = format!("{VALID_MINIMAL}extra = \"nope\"\n");
    assert!(validator.validate(&toml_as_json(&unknown_field)).is_err());
    assert!(ReadinessDb::parse_toml(&unknown_field).is_err());
    assert!(ReadinessDb::parse_toml("library = []\n").is_err());
    assert!(validator.validate(&toml_as_json("library = []\n")).is_err());

    // 14. Schema validator refuses unsupported keywords.
    assert!(SchemaValidator::new(r#"{"type":"object","format":"date"}"#).is_err());
}
