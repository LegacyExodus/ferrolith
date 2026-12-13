//! `cbom.cdx.json`: the facts as a CycloneDX 1.7 cryptography bill of
//! materials (A-09). The mapping is in the crate README.

use crate::{ReportError, in_order};
use fx_core::{Algorithm, CertFormat, CryptoUse, Fact, FactId, ParamValue, Payload, ProtocolVersion, Role, Setting};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::{self, Write};

/// The CycloneDX version written.
pub const CBOM_SPEC_VERSION: &str = "1.7";

/// What [`write_cbom`] wrote.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CbomCounts {
    /// Algorithm assets: one per algorithm, primitive, key size and mode.
    pub algorithms: u64,
    /// Certificate assets: one per certificate digest.
    pub certificates: u64,
    /// Public-key assets: one per certificate whose subject key was read.
    pub keys: u64,
    /// Protocol assets: one per protocol version a setting enables or bounds.
    pub protocols: u64,
    /// Library components: one per ecosystem, name and version.
    pub libraries: u64,
    /// Occurrences: one per fact, except the settings below.
    pub occurrences: u64,
    /// `protocol-setting` facts not listed: `disabled-versions` (nothing is
    /// enabled by them) and `cipher-selector` (its algorithms are facts of
    /// their own).
    pub settings_not_listed: u64,
}

/// One component and where it was found.
#[derive(Default)]
struct Asset {
    component: Map<String, Value>,
    /// `(file, start byte, fact id)` sorts the occurrences.
    occurrences: Vec<((String, u64, FactId), Value)>,
}

/// A certificate's links, by its digest: the algorithm refs of its signature
/// and of its subject key, and the subject key's sizes.
#[derive(Default)]
struct CertLinks {
    signature: BTreeSet<String>,
    key: BTreeSet<String>,
    key_bits: BTreeSet<u64>,
}

/// Writes `cbom.cdx.json`: compact JSON, then `\n`. Components are sorted by
/// `bom-ref` and occurrences by file, offset and fact id, so the bytes depend
/// on the facts alone (D3). No timestamp or serial number is written (D6).
///
/// # Errors
///
/// - [`ReportError::Unsorted`] unless the fact ids strictly increase;
/// - [`ReportError::Read`] if a fact cannot be read;
/// - [`ReportError::Io`] if writing fails.
pub fn write_cbom<W, I, E>(mut w: W, engine_version: &str, facts: I) -> Result<CbomCounts, ReportError>
where
    W: Write,
    I: IntoIterator<Item = Result<Fact, E>>,
    E: Into<Box<dyn Error + Send + Sync>>,
{
    let mut counts = CbomCounts::default();
    let mut assets: BTreeMap<String, Asset> = BTreeMap::new();
    let mut certs: BTreeMap<String, CertLinks> = BTreeMap::new();
    let mut previous: Option<FactId> = None;
    for fact in facts {
        let fact = fact.map_err(|e| ReportError::Read(e.into()))?;
        in_order("fact", &mut previous, fact.id)?;
        match &fact.payload {
            Payload::CryptoUse(u) => {
                let (bom_ref, component) = algorithm_asset(u);
                if let Some(hex) = text_param(u, "cert-sha256") {
                    let links = certs.entry(hex.to_owned()).or_default();
                    match text_param(u, "cert-field") {
                        Some("signature") => {
                            links.signature.insert(bom_ref.clone());
                        }
                        Some("subject-public-key") => {
                            links.key.insert(bom_ref.clone());
                            links.key_bits.extend(int_param(u, "key-bits"));
                        }
                        _ => {}
                    }
                }
                let symbol = u.symbol.as_ref().map(|s| s.as_str());
                add(&mut assets, bom_ref, component, &fact, symbol, None);
                counts.occurrences += 1;
            }
            Payload::Certificate(c) => {
                let hex = c.sha256.to_hex();
                let ext = match c.format {
                    CertFormat::Pem => "pem",
                    CertFormat::Der => "der",
                };
                let component = json!({
                    "type": "cryptographic-asset",
                    "name": format!("X.509 certificate {}", &hex[..16]),
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {
                            "certificateFormat": "X.509",
                            "certificateFileExtension": ext,
                            "notValidBefore": c.not_before.as_str(),
                            "notValidAfter": c.not_after.as_str(),
                        },
                    },
                    "properties": [{ "name": "ferrolith:der-sha256", "value": hex }],
                });
                add(&mut assets, format!("certificate {hex}"), component, &fact, None, None);
                counts.occurrences += 1;
            }
            Payload::ProtocolSetting(s) => {
                if !matches!(s.setting, Setting::Versions | Setting::MinVersion | Setting::MaxVersion) {
                    counts.settings_not_listed += 1;
                    continue;
                }
                for v in &s.versions {
                    let (kind, version, name) = protocol(*v);
                    let component = json!({
                        "type": "cryptographic-asset",
                        "name": name,
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": { "type": kind, "version": version },
                        },
                    });
                    let context = s.setting.as_str();
                    let bom_ref = format!("protocol {}", v.as_str());
                    add(
                        &mut assets,
                        bom_ref,
                        component,
                        &fact,
                        Some(s.symbol.as_str()),
                        Some(context),
                    );
                    counts.occurrences += 1;
                }
            }
            Payload::Dependency(d) => {
                let component = json!({
                    "type": "library",
                    "name": d.name.as_str(),
                    "version": d.version.as_str(),
                    "properties": [{ "name": "ferrolith:ecosystem", "value": d.ecosystem.as_str() }],
                });
                let bom_ref = format!(
                    "library {} {} {}",
                    d.ecosystem.as_str(),
                    d.name.as_str(),
                    d.version.as_str()
                );
                add(&mut assets, bom_ref, component, &fact, None, None);
                counts.occurrences += 1;
            }
        }
    }

    // Link each certificate read to its algorithms; a use whose certificate
    // was not read links nothing (no dangling ref).
    for (hex, links) in certs {
        let Some(cert) = assets.get_mut(&format!("certificate {hex}")) else {
            continue;
        };
        let mut related: Vec<Value> = links
            .signature
            .iter()
            .map(|r| json!({ "type": "algorithm", "ref": r }))
            .collect();
        if !links.key.is_empty() {
            let key_ref = format!("key {hex}");
            related.push(json!({ "type": "publicKey", "ref": key_ref }));
            let mut props = json!({
                "type": "public-key",
                "relatedCryptographicAssets": links
                    .key
                    .iter()
                    .map(|r| json!({ "type": "algorithm", "ref": r }))
                    .collect::<Vec<_>>(),
            });
            // A size only when every read agrees.
            if let [bits] = links.key_bits.iter().copied().collect::<Vec<_>>()[..] {
                props["size"] = json!(bits);
            }
            let key = json!({
                "type": "cryptographic-asset",
                "name": format!("Public key of certificate {}", &hex[..16]),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": props,
                },
            });
            if !related.is_empty() {
                let cp = &mut cert.component["cryptoProperties"]["certificateProperties"];
                cp["relatedCryptographicAssets"] = Value::Array(related);
            }
            assets.insert(
                key_ref,
                Asset {
                    component: object(key),
                    occurrences: Vec::new(),
                },
            );
        } else if !related.is_empty() {
            cert.component["cryptoProperties"]["certificateProperties"]["relatedCryptographicAssets"] =
                Value::Array(related);
        }
    }

    for bom_ref in assets.keys() {
        let n = match bom_ref.split_once(' ').map_or("", |(kind, _)| kind) {
            "algorithm" => &mut counts.algorithms,
            "certificate" => &mut counts.certificates,
            "key" => &mut counts.keys,
            "protocol" => &mut counts.protocols,
            _ => &mut counts.libraries,
        };
        *n += 1;
    }

    let json = io::Error::from;
    w.write_all(b"{\"$schema\":\"http://cyclonedx.org/schema/bom-1.7.schema.json\",\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"version\":1,\"metadata\":")?;
    let metadata = json!({
        "tools": { "components": [{ "type": "application", "name": "ferrolith", "version": engine_version }] },
    });
    serde_json::to_writer(&mut w, &metadata).map_err(json)?;
    w.write_all(b",\"components\":[")?;
    for (i, (bom_ref, mut asset)) in assets.into_iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        asset.component.insert("bom-ref".to_owned(), Value::String(bom_ref));
        if !asset.occurrences.is_empty() {
            asset.occurrences.sort_by(|a, b| a.0.cmp(&b.0));
            let occurrences: Vec<Value> = asset.occurrences.into_iter().map(|(_, o)| o).collect();
            asset
                .component
                .insert("evidence".to_owned(), json!({ "occurrences": occurrences }));
        }
        serde_json::to_writer(&mut w, &asset.component).map_err(json)?;
    }
    w.write_all(b"]}\n")?;
    w.flush()?;
    Ok(counts)
}

/// Adds one occurrence of `fact` to the asset `bom_ref`, creating it first.
fn add(
    assets: &mut BTreeMap<String, Asset>,
    bom_ref: String,
    component: Value,
    fact: &Fact,
    symbol: Option<&str>,
    context: Option<&str>,
) {
    let asset = assets.entry(bom_ref).or_insert_with(|| Asset {
        component: object(component),
        occurrences: Vec::new(),
    });
    let file = fact.file.as_str().to_owned();
    let mut o = Map::new();
    o.insert("location".to_owned(), json!(file));
    match &fact.span.lines {
        Some(lines) => o.insert("line".to_owned(), json!(lines.start.line)),
        // A binary file's view is its raw bytes, so the offset is exact.
        None => o.insert("offset".to_owned(), json!(fact.span.start)),
    };
    if let Some(symbol) = symbol {
        o.insert("symbol".to_owned(), json!(symbol));
    }
    let context = match context {
        Some(c) => format!("{c}; fact {}", fact.id),
        None => format!("fact {}", fact.id),
    };
    o.insert("additionalContext".to_owned(), json!(context));
    asset
        .occurrences
        .push(((file, fact.span.start, fact.id), Value::Object(o)));
}

fn object(v: Value) -> Map<String, Value> {
    if let Value::Object(m) = v { m } else { Map::new() }
}

/// The asset of one `crypto-use`: its `bom-ref` and component. Parts are
/// labelled and joined by spaces, which no token holds, so two different
/// assets never share a ref.
fn algorithm_asset(u: &CryptoUse) -> (String, Value) {
    let Some(id) = u.algorithm.value.as_ref() else {
        let component = json!({
            "type": "cryptographic-asset",
            "name": "unresolved algorithm",
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": { "primitive": "unknown" } },
        });
        return ("algorithm unknown unresolved".to_owned(), component);
    };
    let alg = id.info();
    // Lowercased once, so `GCM` and `gcm` are one component.
    let mode = text_param(u, "mode").map(str::to_ascii_lowercase);
    let primitive = primitive(alg, u.role.value, mode.as_deref());
    let bits = int_param(u, "key-bits");
    let mut bom_ref = format!("algorithm {primitive} {}", alg.id);
    let mut name = alg.id.to_owned();
    if let Some(b) = bits {
        bom_ref.push_str(&format!(" bits={b}"));
        name.push_str(&format!("-{b}"));
    }
    if let Some(m) = &mode {
        bom_ref.push_str(&format!(" mode={m}"));
        name.push_str(&format!("-{m}"));
    }
    let mut props = Map::new();
    props.insert("primitive".to_owned(), json!(primitive));
    if let Some(f) = family(alg) {
        props.insert("algorithmFamily".to_owned(), json!(f));
    }
    if let Some(set) = parameter_set(alg.id).or_else(|| bits.map(|b| b.to_string())) {
        props.insert("parameterSetIdentifier".to_owned(), json!(set));
    }
    if let Some(c) = curve(alg.id) {
        props.insert("ellipticCurve".to_owned(), json!(c));
    }
    if let Some(m) = mode {
        let known = ["cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"];
        props.insert(
            "mode".to_owned(),
            json!(if known.contains(&m.as_str()) {
                m.as_str()
            } else {
                "other"
            }),
        );
    }
    if let Some(level) = nist_quantum_level(alg) {
        props.insert("nistQuantumSecurityLevel".to_owned(), json!(level));
    }
    let component = json!({
        "type": "cryptographic-asset",
        "name": name,
        "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": props },
    });
    (bom_ref, component)
}

/// CycloneDX's primitive, from the role the fact gives (or the only role the
/// registry allows), and the mode. A block cipher in an authenticated mode is
/// `ae`: CycloneDX 1.7's own example of `ae` is AES-GCM; CCM is NIST's
/// authenticated-encryption mode (SP 800-38C), `ccm-8` the same with an 8-byte
/// tag; `aead` is what the extractors write for a suite's AEAD.
fn primitive(alg: &Algorithm, role: Option<Role>, mode: Option<&str>) -> &'static str {
    let role = role.or(match alg.roles {
        [only] => Some(*only),
        _ => None,
    });
    match role {
        Some(Role::SymmetricEncryption) => match alg.id {
            "rc4" | "chacha20" => "stream-cipher",
            "chacha20-poly1305" => "ae",
            "null-cipher" => "other",
            _ if matches!(mode, Some("gcm" | "ccm" | "ccm-8" | "aead")) => "ae",
            _ => "block-cipher",
        },
        Some(Role::Hash) if alg.id.starts_with("shake") => "xof",
        Some(Role::Hash) => "hash",
        Some(Role::Mac) => "mac",
        Some(Role::Kdf) => "kdf",
        Some(Role::DigitalSignature) => "signature",
        Some(Role::KeyEstablishment) => match alg.family {
            "ml-kem" | "hybrid-kem" => "kem",
            "rsa" => "pke",
            _ => "key-agree",
        },
        Some(Role::AsymmetricEncryption) => "pke",
        Some(Role::Rng) => "drbg",
        None => "unknown",
    }
}

/// CycloneDX 1.7's `algorithmFamiliesEnum` entry, where one fits. RSA has
/// none without its padding (`RSASSA-PSS`, `RSAES-OAEP`, ...), which facts
/// do not hold.
fn family(alg: &Algorithm) -> Option<&'static str> {
    Some(match (alg.id, alg.family) {
        ("3des", _) => "3DES",
        ("bls12-381", _) => "BLS",
        (_, "aes") => "AES",
        (_, "bcrypt") => "bcrypt",
        (_, "blake2") => "BLAKE2",
        (_, "blake3") => "BLAKE3",
        (_, "blowfish") => "Blowfish",
        (_, "chacha20") => "ChaCha20",
        (_, "cmac") => "CMAC",
        (_, "des") => "DES",
        (_, "dh") => "FFDH",
        (_, "dsa") => "DSA",
        (_, "ecdh" | "xdh") => "ECDH",
        (_, "ecdsa") => "ECDSA",
        (_, "eddsa") => "EdDSA",
        (_, "hkdf") => "HKDF",
        (_, "hmac") => "HMAC",
        (_, "kmac") => "KMAC",
        (_, "lms") => "LMS",
        (_, "md4") => "MD4",
        (_, "md5") => "MD5",
        (_, "ml-dsa") => "ML-DSA",
        (_, "ml-kem") => "ML-KEM",
        (_, "pbkdf2") => "PBKDF2",
        (_, "poly1305") => "Poly1305",
        (_, "rc2") => "RC2",
        (_, "rc4") => "RC4",
        (_, "ripemd") => "RIPEMD",
        (_, "sha1") => "SHA-1",
        (_, "sha2") => "SHA-2",
        (_, "sha3") => "SHA-3",
        (_, "slh-dsa") => "SLH-DSA",
        (_, "xmss") => "XMSS",
        _ => return None,
    })
}

/// The parameter set an id names, in CycloneDX's style: `128` for AES-128,
/// `768` for ML-KEM-768, `SHA2-128s` for SLH-DSA-SHA2-128s.
fn parameter_set(id: &str) -> Option<String> {
    if let Some(rest) = id.strip_prefix("slh-dsa-") {
        let (hash, set) = rest.split_once('-')?;
        return Some(format!("{}-{set}", hash.to_ascii_uppercase()));
    }
    if id == "sha-1" {
        return None;
    }
    [
        "aes-", "ml-kem-", "ml-dsa-", "sha-", "sha3-", "shake", "kmac", "ripemd-",
    ]
    .iter()
    .find_map(|p| id.strip_prefix(p))
    .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    .map(str::to_owned)
}

/// CycloneDX 1.7's `ellipticCurvesEnum` entry for the curve an id names.
fn curve(id: &str) -> Option<&'static str> {
    let suffix = id.rsplit_once('-').map_or(id, |(_, s)| s);
    Some(match (id, suffix) {
        ("ed25519", _) => "other/Ed25519",
        ("ed448", _) => "other/Ed448",
        ("x25519", _) => "other/Curve25519",
        ("x448", _) => "other/Curve448",
        ("bls12-381", _) => "bls/BLS12-381",
        ("bn254", _) => "bn/bn254",
        (_, "p256") if id.starts_with("ec") => "nist/P-256",
        (_, "p384") if id.starts_with("ec") => "nist/P-384",
        (_, "p521") if id.starts_with("ec") => "nist/P-521",
        (_, "brainpoolp256r1") => "brainpool/brainpoolP256r1",
        (_, "brainpoolp384r1") => "brainpool/brainpoolP384r1",
        (_, "brainpoolp512r1") => "brainpool/brainpoolP512r1",
        (_, "secp256k1") => "secg/secp256k1",
        _ => return None,
    })
}

/// The NIST post-quantum security category, where a standard states it:
/// 0 for what Shor's algorithm breaks; ML-KEM (FIPS 203 §8), ML-DSA (FIPS
/// 204 §4) and SLH-DSA (FIPS 205 §11) parameter sets; AES, which defines
/// categories 1, 3 and 5 (NIST's PQC evaluation criteria). Hybrids and
/// generic ids get none: no standard states it.
fn nist_quantum_level(alg: &Algorithm) -> Option<u8> {
    if alg.shor_vulnerable {
        return Some(0);
    }
    if let Some(rest) = alg.id.strip_prefix("slh-dsa-") {
        let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
        return match digits.as_str() {
            "2128" | "128" => Some(1),
            "2192" | "192" => Some(3),
            "2256" | "256" => Some(5),
            _ => None,
        };
    }
    Some(match alg.id {
        "ml-kem-512" | "aes-128" => 1,
        "ml-dsa-44" => 2,
        "ml-kem-768" | "ml-dsa-65" | "aes-192" => 3,
        "ml-kem-1024" | "ml-dsa-87" | "aes-256" => 5,
        _ => return None,
    })
}

/// CycloneDX's protocol type, version and a display name.
const fn protocol(v: ProtocolVersion) -> (&'static str, &'static str, &'static str) {
    match v {
        ProtocolVersion::Ssl2 => ("other", "2.0", "SSL 2.0"),
        ProtocolVersion::Ssl3 => ("other", "3.0", "SSL 3.0"),
        ProtocolVersion::Tls10 => ("tls", "1.0", "TLS 1.0"),
        ProtocolVersion::Tls11 => ("tls", "1.1", "TLS 1.1"),
        ProtocolVersion::Tls12 => ("tls", "1.2", "TLS 1.2"),
        ProtocolVersion::Tls13 => ("tls", "1.3", "TLS 1.3"),
        ProtocolVersion::Dtls10 => ("dtls", "1.0", "DTLS 1.0"),
        ProtocolVersion::Dtls12 => ("dtls", "1.2", "DTLS 1.2"),
        ProtocolVersion::Dtls13 => ("dtls", "1.3", "DTLS 1.3"),
        ProtocolVersion::Ikev1 => ("ike", "1", "IKEv1"),
        ProtocolVersion::Ikev2 => ("ike", "2", "IKEv2"),
    }
}

fn param<'a>(u: &'a CryptoUse, name: &str) -> Option<&'a ParamValue> {
    u.params
        .iter()
        .find(|(k, _)| k.as_str() == name)
        .and_then(|(_, v)| v.value.as_ref())
}

fn int_param(u: &CryptoUse, name: &str) -> Option<u64> {
    match param(u, name) {
        Some(ParamValue::Int(n)) => Some(*n),
        _ => None,
    }
}

fn text_param<'a>(u: &'a CryptoUse, name: &str) -> Option<&'a str> {
    match param(u, name) {
        Some(ParamValue::Text(t)) => Some(t.as_str()),
        _ => None,
    }
}
