//! X.509 certificates (ARCHITECTURE §3, QUEUE B-01a), read from the file's
//! bytes alone: PEM blocks in any text file, and DER files; also those inside
//! PKCS #7 and CMS bundles (QUEUE B-01c, `pkcs7.rs`). Keys, requests
//! and OpenSSH keys are a second extractor, `x509-key` (QUEUE B-01b, `key.rs`
//! and `ssh.rs`), on the same DER and PEM readers.
//!
//! **Facts per certificate** (Q-E8, ADR-0007 §7, ADR-0009 §3), all at the
//! certificate's range (its PEM block, or its DER element; a bundle's at its
//! PEM block, or its own element in a binary bundle) and joined on
//! `cert-sha256`, the lowercase hex SHA-256 of the DER:
//! - one `certificate`: the fingerprint, `pem` or `der`, validity,
//!   basicConstraints, self-issued, and the two MTC flags. Never the subject
//!   or issuer names (personal data; no rule needs them). When the validity
//!   is written in a way RFC 5280 §4.1.2.5 does not allow, there is no
//!   `certificate` fact; the uses below are still written and the file is
//!   listed `malformed` once every certificate in it has been read;
//! - one `crypto-use` for the subject key (`cert-field = subject-public-key`):
//!   `key-bits` for RSA (the modulus) and DSA or DH (p); an EC key's curve
//!   from its namedCurve OID or from explicit parameters equal to that curve's
//!   own, generic `ecdsa` for explicit parameters of any other curve, and
//!   unresolved for a curve OID the registry does not name;
//! - one `crypto-use` for the signature (`cert-field = signature`): `rsa`
//!   with no `key-bits` (the size is the issuer's), generic `ecdsa`, `dsa`,
//!   or the algorithm the OID fixes; plus its hash as a second `crypto-use`
//!   (role `hash`), when the algorithm has a separate one. A **likely
//!   self-signed** certificate (OpenSSL's test, which verifies no signature:
//!   equal names, key identifiers that point back at the certificate, a
//!   signature algorithm of the key's kind) was signed with its own subject
//!   key, so its ECDSA signature is `ecdsa-<curve>`, that key's curve, with
//!   confidence `inferred`.
//!
//! **Roles.** A subject key's role comes from keyUsage (RFC 5280 §4.2.1.3)
//! when the certificate has one: signing bits give `digital-signature`,
//! keyAgreement or keyEncipherment alone gives `key-establishment` (an EC
//! key then becomes `ecdh-<curve>`), dataEncipherment alone gives
//! `asymmetric-encryption`. Without keyUsage, a signature algorithm's key
//! can sign: `digital-signature`, confidence `inferred`. Key-agreement
//! algorithms (X25519, ML-KEM, DH) are `key-establishment` whatever it says.
//!
//! **Unresolved, never dropped:** an OID with no registry id is a use whose
//! algorithm is `unknown-oid`, with the OID as a parameter; a hash with no
//! registry id (`md2`) or an MTC proof is `unsupported-syntax`, with its name.
//!
//! **Budgets** (R12): `max_bytes` before reading; `max_nodes` DER elements
//! per file. The reader never recurses: a certificate's shape is fixed, so
//! nesting is bounded by the code.

mod cert;
mod curves;
mod der;
mod key;
mod name;
mod oids;
mod pem;
mod pkcs7;
mod ssh;

use cert::Cert;
use fx_core::{
    AlgorithmId, BasicConstraints, ByteRange, CertFormat, Certificate, Confidence, CryptoUse, Digest256, DraftStep,
    ExtractError, Extractor, ExtractorId, FactDraft, FactSink, FileInput, LimitKind, Limits, ParamName, ParamText,
    ParamValue, Payload, Resolved, Role, StepId, Timestamp, UnresolvedReason, UsageContext, Via,
};
use oids::{Hash, Key, RsaUse, Signature};
use std::collections::BTreeMap;
use std::ops::Range;

/// Reads X.509 certificates.
#[derive(Clone, Copy, Debug, Default)]
pub struct X509Cert;

/// Reads keys, certification requests and OpenSSH keys (QUEUE B-01b).
#[derive(Clone, Copy, Debug, Default)]
pub struct X509Key;

/// Every extractor in this crate, in a fixed order.
pub static EXTRACTORS: &[&dyn Extractor] = &[&X509Cert, &X509Key];

impl Extractor for X509Key {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("x509-key").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        // 3: the #97 review fixes (spans, long request names, DSA).
        // 4: schema 1.4.
        // 5: short binary keys are no longer taken for text (A-77).
        // 6: schema 1.5 (B-02f).
        6
    }

    /// A text file with a key or request PEM label, or an OpenSSH public key
    /// line; or a binary file named like a key that starts as one.
    fn accepts(&self, file: &FileInput<'_>) -> bool {
        let bytes = file.bytes();
        if file.is_text() {
            return pem::has_label(bytes, &key::LABELS) || ssh::has_public(bytes);
        }
        let name = file_name(file);
        key::KEY_DER_NAMES.iter().any(|ext| name.ends_with(ext)) && key::starts_like_a_key(bytes)
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        key::extract(sink, limits)
    }
}

/// File extensions that hold one DER certificate when the file is binary.
const DER_NAMES: [&str; 4] = [".der", ".cer", ".crt", ".cert"];

impl Extractor for X509Cert {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("x509-cert").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        // 5: certificates inside bundles (B-01c).
        // 6: schema 1.5 (B-02f).
        6
    }

    /// A text file with a certificate or PKCS #7 / CMS PEM label anywhere
    /// (certificates live in `.pem` files, but also in source code and
    /// configuration); a binary file named like a certificate that starts as
    /// DER does; or any binary file that opens as a `signedData` bundle.
    fn accepts(&self, file: &FileInput<'_>) -> bool {
        if file.is_text() {
            return pem::has_label(file.bytes(), &pem::CERT_OR_BUNDLE);
        }
        if pkcs7::starts_like_signed_data(file.bytes()) {
            return true;
        }
        let name = file_name(file);
        DER_NAMES.iter().any(|ext| name.ends_with(ext)) && starts_like_a_certificate(file.bytes())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        if u64::try_from(bytes.len()).map_or(true, |n| n > limits.max_bytes) {
            return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
        }
        let mut budget = limits.max_nodes;
        let max = usize::try_from(limits.max_bytes).unwrap_or(usize::MAX);
        // The first problem in the file, reported once every certificate has
        // been read.
        let mut first_bad: Option<usize> = None;
        let mut note = |at: usize| {
            first_bad = Some(first_bad.map_or(at, |b| b.min(at)));
        };
        if sink.file().is_text() {
            // PEM is ASCII: the file's other bytes, in any encoding, never stop the reader.
            let (blocks, open) = pem::blocks_with(bytes, &pem::CERT_OR_BUNDLE);
            for b in blocks {
                // Every block costs budget, so a file of broken blocks is bounded too.
                budget = budget
                    .checked_sub(1)
                    .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
                let body = bytes.get(b.body.clone()).unwrap_or_default();
                let Some(der) = pem::base64(body, max) else {
                    note(b.whole.start);
                    continue;
                };
                let label = bytes.get(b.label.clone()).unwrap_or_default();
                if pem::BUNDLE_LABELS.iter().any(|l| l.as_bytes() == label) {
                    // Every certificate of the bundle sits at its block.
                    if !bundle(sink, &der, &mut budget, |_| b.whole.clone(), CertFormat::Pem)? {
                        note(b.whole.start);
                    }
                    continue;
                }
                match cert::read(&der, 0..der.len(), &mut budget) {
                    Ok(c) => {
                        if !emit(sink, &der, &c, &b.whole, CertFormat::Pem)? {
                            note(b.whole.start);
                        }
                    }
                    Err(der::Error::Spent(_)) => return Err(ExtractError::LimitExceeded(LimitKind::Nodes)),
                    Err(der::Error::Bad(_)) => note(b.whole.start),
                }
            }
            if let Some(at) = open {
                note(at);
            }
        } else if pkcs7::starts_like_signed_data(bytes) {
            if !bundle(sink, bytes, &mut budget, Clone::clone, CertFormat::Der)? {
                note(0);
            }
        } else {
            match cert::read(bytes, 0..bytes.len(), &mut budget) {
                Ok(c) => {
                    let whole = c.der.clone();
                    if !emit(sink, bytes, &c, &whole, CertFormat::Der)? {
                        note(0);
                    }
                }
                Err(der::Error::Spent(_)) => return Err(ExtractError::LimitExceeded(LimitKind::Nodes)),
                Err(der::Error::Bad(der::Bad(at))) => note(at),
            }
        }
        match first_bad {
            Some(at) => Err(ExtractError::Malformed { at: to_u64(at) }),
            None => Ok(()),
        }
    }
}

/// The file's name, lowercased.
fn file_name(file: &FileInput<'_>) -> String {
    file.path()
        .as_str()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// `Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version or
/// INTEGER serialNumber, …` (RFC 5280 §4.1). A key file named `.der`
/// (PKCS#8 starts with an INTEGER, SubjectPublicKeyInfo with a SEQUENCE
/// holding an OID) is not a certificate: `x509-key` reads keys. Nor is a
/// certification request (RFC 2986), whose INTEGER version is followed by a
/// Name (a SEQUENCE of SETs, or empty); a version 1 certificate's serial
/// number is followed by an AlgorithmIdentifier, which opens with an OID.
///
/// Only the leading tags and length headers are read, not the lengths' end,
/// so a truncated certificate is still accepted, and then listed malformed.
pub(crate) fn starts_like_a_certificate(bytes: &[u8]) -> bool {
    // The size of a SEQUENCE's header at `at`: tag, then a short or long length.
    let header = |at: usize| -> Option<usize> {
        if bytes.get(at) != Some(&der::SEQUENCE) {
            return None;
        }
        match *bytes.get(at + 1)? {
            n @ 0..=0x7f => (n > 0).then_some(2),
            n @ 0x81..=0x84 => Some(2 + usize::from(n & 0x7f)),
            _ => None,
        }
    };
    let Some(outer) = header(0) else { return false };
    let Some(tbs) = header(outer) else { return false };
    let first = outer + tbs;
    match bytes.get(first) {
        Some(0xa0) => true,
        // A serial number is at most 20 octets (§4.1.2.2): a short length.
        Some(0x02) => {
            // Only bytes that show a request's Name refuse the file, so a
            // certificate cut short is still accepted, then listed.
            // A Name of 128 bytes or more has a long length (#97 review).
            let request = bytes.get(first + 1).is_some_and(|&n| {
                let next = first + 2 + usize::from(n);
                n < 0x80
                    && (bytes.get(next..next + 2) == Some(&[der::SEQUENCE, 0][..])
                        || header(next).is_some_and(|h| bytes.get(next + h) == Some(&0x31)))
            });
            !request
        }
        _ => false,
    }
}

fn to_u64(n: usize) -> u64 {
    // usize is at most 64 bits on every target Rust supports.
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Writes one certificate's facts at `at`. Returns false when its validity
/// cannot be read, so no `certificate` fact was written.
/// The certificates of the PKCS #7 / CMS bundle that is the whole of `der`,
/// each at the range `at` gives for its own. False when the bundle, or a
/// certificate in it, does not read: the readable ones are still written.
/// A bundle of another content type (enveloped data) holds no certificate
/// list and gives nothing.
fn bundle(
    sink: &mut FactSink<'_>,
    der: &[u8],
    budget: &mut u64,
    at: impl Fn(&Range<usize>) -> Range<usize>,
    format: CertFormat,
) -> Result<bool, ExtractError> {
    let spent = || ExtractError::LimitExceeded(LimitKind::Nodes);
    let b = match pkcs7::read(der, 0..der.len(), budget) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(true),
        Err(der::Error::Spent(_)) => return Err(spent()),
        Err(der::Error::Bad(_)) => return Ok(false),
    };
    let mut whole = b.end == der.len();
    for r in &b.certificates {
        match cert::read(der, r.clone(), budget) {
            Ok(c) => whole &= emit(sink, der, &c, &at(r), format)?,
            Err(der::Error::Spent(_)) => return Err(spent()),
            Err(der::Error::Bad(_)) => whole = false,
        }
    }
    Ok(whole)
}

fn emit(
    sink: &mut FactSink<'_>,
    der: &[u8],
    c: &Cert,
    at: &Range<usize>,
    format: CertFormat,
) -> Result<bool, ExtractError> {
    let whole = der.get(c.der.clone()).unwrap_or_default();
    let fingerprint = Digest256::of(whole);
    let range = ByteRange::new(to_u64(at.start), to_u64(at.end))?;
    let w = Writer {
        range,
        base: vec![("cert-sha256", fingerprint.to_hex())],
        field: "cert-field",
        step: "x509",
    };

    let times = c
        .not_before
        .as_deref()
        .zip(c.not_after.as_deref())
        .and_then(|(a, b)| Some((Timestamp::new(a).ok()?, Timestamp::new(b).ok()?)));
    let readable = times.is_some();
    if let Some((not_before, not_after)) = times {
        let sig = c.signature.oid.as_str();
        let payload = Payload::Certificate(Certificate {
            sha256: fingerprint,
            format,
            not_before,
            not_after,
            basic_constraints: c
                .basic_constraints
                .map(|(ca, path_len)| BasicConstraints { ca, path_len }),
            self_issued: name::equal(der, &c.issuer, &c.subject),
            mtc_proof: sig == oids::MTC_PROOF,
            mtc_authority: c.mtc_authority,
            version: c.version,
            self_signed: Some(likely_self_signed(der, c) && signed_by_its_own_kind(der, &c.key_alg, &c.signature.oid)),
        });
        w.push(sink, payload, Confidence::Proven, "certificate")?;
    }

    subject_key(sink, &w, der, c)?;
    signature(sink, &w, der, c)?;
    Ok(readable)
}

/// What every fact of one certificate, key or request shares.
pub(crate) struct Writer {
    pub(crate) range: ByteRange,
    /// Parameters every use carries (`cert-sha256`; `key-format`; `csr-sha256`).
    pub(crate) base: Vec<(&'static str, String)>,
    /// The parameter that names the part a use comes from (`cert-field`, `key-field`, `csr-field`).
    pub(crate) field: &'static str,
    /// The derivation step's prefix (`x509`, `key`, `csr`).
    pub(crate) step: &'static str,
}

impl Writer {
    fn push(
        &self,
        sink: &mut FactSink<'_>,
        payload: Payload,
        confidence: Confidence,
        step: &str,
    ) -> Result<(), ExtractError> {
        let step = StepId::new(format!("{}.{step}", self.step)).expect("a valid step id");
        Ok(sink.push(FactDraft {
            range: self.range,
            payload,
            context: Resolved::known(UsageContext::X509Pki, Via::Structure, Confidence::Proven)
                .expect("a proven value is a valid resolution"),
            confidence,
            derivation: vec![DraftStep {
                step,
                range: Some(self.range),
            }],
        })?)
    }

    /// A use: the algorithm (or why it is unknown), its role and its params.
    pub(crate) fn used(
        &self,
        sink: &mut FactSink<'_>,
        field: &str,
        algorithm: Result<&str, (UnresolvedReason, &str, &str)>,
        role: Resolved<Role>,
        key_bits: Option<u64>,
    ) -> Result<(), ExtractError> {
        self.used_as(
            sink,
            field,
            algorithm,
            role,
            Confidence::Proven,
            key_bits.map(Extra::KeyBits),
        )
    }

    /// As [`Writer::used`], with `confidence` for a known algorithm
    /// (`Inferred` when the reader ties the use to a key it did not see sign).
    pub(crate) fn used_as(
        &self,
        sink: &mut FactSink<'_>,
        field: &str,
        algorithm: Result<&str, (UnresolvedReason, &str, &str)>,
        role: Resolved<Role>,
        confidence: Confidence,
        extra: Option<Extra<'_>>,
    ) -> Result<(), ExtractError> {
        let more = match extra {
            Some(Extra::KeyBits(bits)) => vec![("key-bits", known(ParamValue::Int(bits)))],
            Some(Extra::Curve(oid)) => vec![("curve", text(oid))],
            None => Vec::new(),
        };
        self.used_with(sink, field, algorithm, role, confidence, more)
    }

    /// As [`Writer::used_as`], with any parameters beyond the shared ones.
    pub(crate) fn used_with(
        &self,
        sink: &mut FactSink<'_>,
        field: &str,
        algorithm: Result<&str, (UnresolvedReason, &str, &str)>,
        role: Resolved<Role>,
        confidence: Confidence,
        more: Vec<(&str, Resolved<ParamValue>)>,
    ) -> Result<(), ExtractError> {
        let mut params = BTreeMap::new();
        for (k, v) in &self.base {
            params.insert(param(k), text(v));
        }
        params.insert(param(self.field), text(field));
        for (k, v) in more {
            params.insert(param(k), v);
        }
        let (algorithm, confidence) = match algorithm {
            Ok(id) => (
                Resolved::known(
                    AlgorithmId::new(id).map_err(|_| ExtractError::Malformed { at: self.range.start })?,
                    Via::Structure,
                    confidence,
                )
                .map_err(|_| ExtractError::Malformed { at: self.range.start })?,
                confidence,
            ),
            Err((reason, key, value)) => {
                params.insert(param(key), text(value));
                (Resolved::unknown(reason), Confidence::Unresolved { reason })
            }
        };
        // keyUsage may claim a role the key cannot play (Ed25519 with
        // keyEncipherment): the role is then unresolved, never a contract
        // error that would stop the bundle (audit GA-15).
        let role = match (algorithm.value.as_ref(), role.value) {
            (Some(alg), Some(r)) if !alg.info().roles.contains(&r) => Resolved::unknown(UnresolvedReason::Ambiguous),
            _ => role,
        };
        let payload = Payload::CryptoUse(CryptoUse {
            algorithm,
            role,
            params,
            provider: Resolved::unknown(UnresolvedReason::NoContextSignal),
            symbol: None,
        });
        self.push(sink, payload, confidence, field)
    }
}

pub(crate) fn param(name: &str) -> ParamName {
    ParamName::new(name).expect("a valid parameter name")
}

pub(crate) fn text(value: &str) -> Resolved<ParamValue> {
    match ParamText::new(value) {
        Ok(t) => known(ParamValue::Text(t)),
        Err(_) => Resolved::unknown(UnresolvedReason::UnsupportedSyntax),
    }
}

pub(crate) fn known<T>(value: T) -> Resolved<T> {
    Resolved::known(value, Via::Structure, Confidence::Proven).expect("a proven value is a valid resolution")
}

/// keyUsage bits (RFC 5280 §4.2.1.3), bit 0 as the highest of nine.
const DIGITAL_SIGNATURE: u16 = 1 << 8;
const NON_REPUDIATION: u16 = 1 << 7;
const KEY_ENCIPHERMENT: u16 = 1 << 6;
const DATA_ENCIPHERMENT: u16 = 1 << 5;
const KEY_AGREEMENT: u16 = 1 << 4;
const KEY_CERT_SIGN: u16 = 1 << 3;
const CRL_SIGN: u16 = 1 << 2;

/// The role keyUsage gives a key that can sign; `None` without keyUsage.
fn usage_role(key_usage: Option<u16>) -> Option<Option<Role>> {
    let ku = key_usage?;
    Some(
        if ku & (DIGITAL_SIGNATURE | NON_REPUDIATION | KEY_CERT_SIGN | CRL_SIGN) != 0 {
            Some(Role::DigitalSignature)
        } else if ku & (KEY_AGREEMENT | KEY_ENCIPHERMENT) != 0 {
            Some(Role::KeyEstablishment)
        } else if ku & DATA_ENCIPHERMENT != 0 {
            Some(Role::AsymmetricEncryption)
        } else {
            None
        },
    )
}

fn subject_key(sink: &mut FactSink<'_>, w: &Writer, der: &[u8], c: &Cert) -> Result<(), ExtractError> {
    let rsa_bits = match oids::key(&c.key_alg.oid) {
        Some(Key::Rsa(_)) => rsa_modulus_bits(der, &c.key),
        Some(_) | None => None,
    };
    let key = KeyOf {
        alg: &c.key_alg,
        bits: rsa_bits,
        key_usage: c.key_usage,
    };
    key_use(sink, w, "subject-public-key", der, &key, &[])
}

/// A key, from a certificate, a request or a key file.
pub(crate) struct KeyOf<'a> {
    /// Its AlgorithmIdentifier (or the one its format implies).
    pub(crate) alg: &'a cert::Alg,
    /// Its size when the caller read it: an RSA modulus, or a DSA prime
    /// outside the parameters. DSA and DH otherwise take p from `alg`.
    pub(crate) bits: Option<u64>,
    /// keyUsage bits, when a certificate or request states them.
    pub(crate) key_usage: Option<u16>,
}

/// One `crypto-use` for a key: its algorithm, size or curve, and role.
/// `more` goes on the use as it is (a private key's encoding).
pub(crate) fn key_use(
    sink: &mut FactSink<'_>,
    w: &Writer,
    field: &str,
    der: &[u8],
    k: &KeyOf<'_>,
    more: &[(&'static str, Resolved<ParamValue>)],
) -> Result<(), ExtractError> {
    let w = &Extended { w, more };
    let Some(kind) = oids::key(&k.alg.oid) else {
        let role = Resolved::unknown(UnresolvedReason::UnknownOid);
        return w.used(
            sink,
            field,
            Err((UnresolvedReason::UnknownOid, "oid", &k.alg.oid)),
            role,
            None,
        );
    };
    // The role: what keyUsage says, or what the algorithm can do.
    let stated = usage_role(k.key_usage);
    let role_of = |default: Role| match stated {
        Some(Some(r)) => known(r),
        Some(None) => Resolved::unknown(UnresolvedReason::Ambiguous),
        None => Resolved::known(default, Via::Structure, Confidence::Inferred)
            .expect("an inferred value is a valid resolution"),
    };
    // A key whose OID limits it to `may`: keyUsage naming another role is
    // unresolved, as for a role the algorithm cannot play (audit GA-15).
    let within = |may: &[Role], default: Role| match stated {
        Some(Some(r)) if !may.contains(&r) => Resolved::unknown(UnresolvedReason::Ambiguous),
        Some(_) | None => role_of(default),
    };
    match kind {
        Key::Rsa(limit) => {
            let bits = k.bits;
            let role = match limit {
                RsaUse::Any => role_of(Role::DigitalSignature),
                RsaUse::Sign => within(&[Role::DigitalSignature], Role::DigitalSignature),
                RsaUse::Transport => within(
                    &[Role::KeyEstablishment, Role::AsymmetricEncryption],
                    Role::KeyEstablishment,
                ),
            };
            w.used(sink, field, Ok("rsa"), role, bits)
        }
        Key::Dsa => {
            let bits = k
                .bits
                .or_else(|| k.alg.params.as_ref().and_then(|p| first_integer_bits(der, p)));
            w.used(sink, field, Ok("dsa"), role_of(Role::DigitalSignature), bits)
        }
        Key::Dh => {
            let bits = k
                .bits
                .or_else(|| k.alg.params.as_ref().and_then(|p| first_integer_bits(der, p)));
            w.used(sink, field, Ok("dh"), known(Role::KeyEstablishment), bits)
        }
        Key::Ec | Key::EcDh => {
            // id-ecDH is for agreement whatever keyUsage says, as dhpublicnumber is.
            let agreement = kind == Key::EcDh || matches!(stated, Some(Some(Role::KeyEstablishment)));
            let (family, role) = if agreement {
                ("ecdh", known(Role::KeyEstablishment))
            } else {
                ("ecdsa", role_of(Role::DigitalSignature))
            };
            match ec_curve(der, k.alg.params.as_ref()) {
                EcCurve::Registry(curve) => w.used(sink, field, Ok(&format!("{family}-{curve}")), role, None),
                EcCurve::Other => w.used(sink, field, Ok(family), role, None),
                // An SM2-curve key signs with SM2, not ECDSA (GB/T 32918): unresolved.
                EcCurve::UnknownOid(oid) if oid == SM2_CURVE => w.used(
                    sink,
                    field,
                    Err((UnresolvedReason::UnknownOid, "oid", &oid)),
                    role,
                    None,
                ),
                // Any other named curve the registry lacks (secp224r1, P-192,
                // the binary curves): the generic id, which a1-flag-curves
                // judges, never compliant (ADR-0009 §2), with the curve's OID
                // (audit GA-13).
                EcCurve::UnknownOid(oid) => w.used_as(
                    sink,
                    field,
                    Ok(family),
                    role,
                    Confidence::Proven,
                    Some(Extra::Curve(&oid)),
                ),
                EcCurve::Unreadable => w.used(
                    sink,
                    field,
                    Err((UnresolvedReason::UnsupportedSyntax, "name", "ec-parameters")),
                    role,
                    None,
                ),
            }
        }
        Key::Fixed(id) => {
            let only = AlgorithmId::new(id).ok().and_then(|a| match a.info().roles {
                [single] => Some(*single),
                _ => None,
            });
            let role = match only {
                Some(Role::KeyEstablishment) => known(Role::KeyEstablishment),
                Some(r) => role_of(r),
                None => role_of(Role::DigitalSignature),
            };
            w.used(sink, field, Ok(id), role, None)
        }
    }
}

/// A [`Writer`] whose uses all carry `more` too.
struct Extended<'w, 'm> {
    w: &'w Writer,
    more: &'m [(&'static str, Resolved<ParamValue>)],
}

impl Extended<'_, '_> {
    fn used(
        &self,
        sink: &mut FactSink<'_>,
        field: &str,
        algorithm: Result<&str, (UnresolvedReason, &str, &str)>,
        role: Resolved<Role>,
        key_bits: Option<u64>,
    ) -> Result<(), ExtractError> {
        self.used_as(
            sink,
            field,
            algorithm,
            role,
            Confidence::Proven,
            key_bits.map(Extra::KeyBits),
        )
    }

    fn used_as(
        &self,
        sink: &mut FactSink<'_>,
        field: &str,
        algorithm: Result<&str, (UnresolvedReason, &str, &str)>,
        role: Resolved<Role>,
        confidence: Confidence,
        extra: Option<Extra<'_>>,
    ) -> Result<(), ExtractError> {
        let mut more: Vec<(&str, Resolved<ParamValue>)> = self.more.to_vec();
        match extra {
            Some(Extra::KeyBits(bits)) => more.push(("key-bits", known(ParamValue::Int(bits)))),
            Some(Extra::Curve(oid)) => more.push(("curve", text(oid))),
            None => {}
        }
        self.w.used_with(sink, field, algorithm, role, confidence, more)
    }
}

fn signature(sink: &mut FactSink<'_>, w: &Writer, der: &[u8], c: &Cert) -> Result<(), ExtractError> {
    signature_with(sink, w, der, &c.signature, |alg| {
        own_curve(der, c, alg).map(|id| (id, None))
    })
}

/// A signature's uses: the algorithm and, when it has its own, the hash.
/// `own` gives the signing key's id and size when the reader ties the
/// signature to a key it holds (`inferred`, as the signature is not verified).
pub(crate) fn signature_with(
    sink: &mut FactSink<'_>,
    w: &Writer,
    der: &[u8],
    sig: &cert::Alg,
    own: impl Fn(&str) -> Option<(String, Option<u64>)>,
) -> Result<(), ExtractError> {
    const FIELD: &str = "signature";
    let signing = || known(Role::DigitalSignature);
    match oids::signature(&sig.oid) {
        None => w.used(
            sink,
            FIELD,
            Err((UnresolvedReason::UnknownOid, "oid", &sig.oid)),
            signing(),
            None,
        ),
        Some(Signature::MtcProof) => w.used(
            sink,
            FIELD,
            Err((UnresolvedReason::UnsupportedSyntax, "name", "id-alg-mtcProof")),
            signing(),
            None,
        ),
        Some(Signature::Known(alg, hash)) => {
            match own(alg) {
                Some((id, bits)) => w.used_as(
                    sink,
                    FIELD,
                    Ok(&id),
                    signing(),
                    Confidence::Inferred,
                    bits.map(Extra::KeyBits),
                )?,
                None => w.used(sink, FIELD, Ok(alg), signing(), None)?,
            }
            let hashing = || known(Role::Hash);
            match hash {
                Hash::Internal => Ok(()),
                Hash::Known(h) => w.used(sink, FIELD, Ok(h), hashing(), None),
                Hash::Unregistered(name) => w.used(
                    sink,
                    FIELD,
                    Err((UnresolvedReason::UnsupportedSyntax, "name", name)),
                    hashing(),
                    None,
                ),
                Hash::FromPssParams => match pss_hash(der, sig.params.as_ref()) {
                    PssHash::Known(h) => w.used(sink, FIELD, Ok(h), hashing(), None),
                    PssHash::UnknownOid(oid) => w.used(
                        sink,
                        FIELD,
                        Err((UnresolvedReason::UnknownOid, "oid", &oid)),
                        hashing(),
                        None,
                    ),
                    PssHash::Unreadable => w.used(
                        sink,
                        FIELD,
                        Err((UnresolvedReason::ParseError, "name", "rsassa-pss-params")),
                        hashing(),
                        None,
                    ),
                },
            }
        }
    }
}

/// OpenSSL's test for a likely self-signed certificate, which does not verify
/// the signature (`EXFLAG_SS` in `ossl_x509v3_cache_extensions` and
/// `X509_check_akid`, crypto/x509/v3_purp.c at OpenSSL fc9cc249): the subject
/// and issuer names are equal, and each field the authorityKeyIdentifier has
/// points back at this certificate (its keyIdentifier at the
/// subjectKeyIdentifier, when both exist; its serial number at the serial
/// number; its first directoryName at the issuer). The signature algorithm
/// must also match the key ([`own_curve`]). A malformed key identifier, of
/// either kind, makes OpenSSL mark the certificate invalid, so it is never
/// self-signed. Names compare canonically, as OpenSSL compares them
/// ([`name::equal`]).
fn likely_self_signed(der: &[u8], c: &Cert) -> bool {
    let same = |a: &Range<usize>, b: &Range<usize>| der.get(a.clone()) == der.get(b.clone());
    if !name::equal(der, &c.issuer, &c.subject) {
        return false;
    }
    let subject_key_id = match &c.subject_key_id {
        None => None,
        Some(cert::SubjectKeyId::Read(id)) => Some(id),
        Some(cert::SubjectKeyId::Malformed) => return false,
    };
    match &c.authority_key_id {
        None => true,
        Some(cert::AuthorityKeyId::Malformed) => false,
        Some(cert::AuthorityKeyId::Read { key_id, issuer, serial }) => {
            let key_id = match (key_id, subject_key_id) {
                (Some(k), Some(s)) => same(k, s),
                (Some(_) | None, None) | (None, Some(_)) => true,
            };
            key_id
                && serial.as_ref().is_none_or(|s| same(s, &c.serial))
                && issuer.as_ref().is_none_or(|n| name::equal(der, n, &c.issuer))
        }
    }
}

/// The rest of OpenSSL's `EXFLAG_SS` (`check_sig_alg_match`, v3_purp.c at
/// fc9cc249): the signature algorithm is one the subject key's kind makes.
/// An RSA key signs PKCS #1 v1.5 or RSASSA-PSS; a key limited to RSASSA-PSS
/// (id-RSASSA-PSS and the SHAKE OIDs) signs only RSASSA-PSS; EC, DSA and the
/// algorithms whose OID names the key (Ed25519, ML-DSA, …) sign their own.
/// An id-ecDH or RSAES-OAEP key never signs. An EC key on the SM2 curve is
/// OpenSSL's `SM2` key, so it signs SM2-with-SM3 only, which no other key
/// does. Unlike OpenSSL, a key OpenSSL 3.5.9 cannot decode (HSS, XMSS) still
/// counts when the OIDs agree.
pub(crate) fn signed_by_its_own_kind(der: &[u8], key_alg: &cert::Alg, sig: &str) -> bool {
    const PSS: [&str; 3] = ["1.2.840.113549.1.1.10", "1.3.6.1.5.5.7.6.30", "1.3.6.1.5.5.7.6.31"];
    let sm2_key = matches!(oids::key(&key_alg.oid), Some(Key::Ec))
        && ec_curve(der, key_alg.params.as_ref()) == EcCurve::UnknownOid(SM2_CURVE.to_owned());
    if sig == SM2_WITH_SM3 {
        return sm2_key;
    }
    let (Some(Signature::Known(signer, _)), Some(key)) = (oids::signature(sig), oids::key(&key_alg.oid)) else {
        return false;
    };
    match key {
        Key::Rsa(RsaUse::Any) => signer == "rsa",
        Key::Rsa(RsaUse::Sign) => signer == "rsa" && PSS.contains(&sig),
        Key::Ec => signer == "ecdsa" && !sm2_key,
        Key::Dsa => signer == "dsa",
        Key::Fixed(id) => signer == id,
        Key::Rsa(RsaUse::Transport) | Key::EcDh | Key::Dh => false,
    }
}

/// The curve of a likely self-signed certificate's ECDSA signature: its own
/// subject key's, when that key is an EC key on a registry curve. `None`
/// keeps the generic `ecdsa`: another issuer, another kind of key, or a
/// curve the registry does not name.
///
/// Only ECDSA: the pack judges an ECDSA signature by its curve, which a
/// generic id lacks. An RSA or DSA signature's size is judged at the issuer's
/// certificate (ADR-0009 §3), here this certificate's own subject key, so
/// those uses stay as the OID gives them, proven.
fn own_curve(der: &[u8], c: &Cert, signature: &str) -> Option<String> {
    if signature != "ecdsa" || !likely_self_signed(der, c) {
        return None;
    }
    match (oids::key(&c.key_alg.oid)?, ec_curve(der, c.key_alg.params.as_ref())) {
        (Key::Ec, EcCurve::Registry(curve)) => Some(format!("ecdsa-{curve}")),
        (Key::Ec, EcCurve::Other | EcCurve::UnknownOid(_) | EcCurve::Unreadable)
        | (Key::EcDh | Key::Rsa(_) | Key::Dsa | Key::Dh | Key::Fixed(_), _) => None,
    }
}

/// The one parameter a use may carry beyond its certificate and field.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Extra<'a> {
    /// The key's size in bits.
    KeyBits(u64),
    /// A generic EC id's namedCurve, by OID (audit GA-13).
    Curve(&'a str),
}

/// The SM2 curve (GB/T 32918; OpenSSL's `SM2`, objects.txt).
const SM2_CURVE: &str = "1.2.156.10197.1.301";

/// SM2-with-SM3 (GB/T 32918; OpenSSL's `SM2-with-SM3`, obj_xref.txt: sm3, sm2).
const SM2_WITH_SM3: &str = "1.2.156.10197.1.501";

/// An EC key's curve, from its parameters (RFC 5480 §2.1.1).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EcCurve {
    /// A registry curve, by namedCurve or by explicit parameters equal to its own.
    Registry(&'static str),
    /// Explicit parameters of a curve that is none of the registry's: the key
    /// is an EC key, and its curve is certainly not P-256, P-384 or P-521.
    Other,
    /// A namedCurve OID with no registry id (SM2, secp224r1, …): which curve
    /// is known, but not to the registry, so the use is unresolved.
    UnknownOid(String),
    /// Absent, NULL (`implicitlyCA`, which RFC 5480 forbids) or unreadable
    /// parameters, or explicit ones whose generator cannot be compared.
    Unreadable,
}

pub(crate) fn ec_curve(der: &[u8], params: Option<&der::Tlv>) -> EcCurve {
    match params {
        Some(p) if p.tag == der::OID => match der::oid(der.get(p.content.clone()).unwrap_or_default()) {
            Some(oid) => oids::curve(&oid).map_or(EcCurve::UnknownOid(oid), EcCurve::Registry),
            None => EcCurve::Unreadable,
        },
        Some(p) if p.tag == der::SEQUENCE => explicit_curve(der, p),
        _ => EcCurve::Unreadable,
    }
}

/// Lowercase hex of an unsigned big-endian number, without leading zero bytes.
fn number_hex(bytes: &[u8]) -> String {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes
        .get(start..)
        .unwrap_or_default()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `SpecifiedECDomain ::= SEQUENCE { version, fieldID SEQUENCE { prime-field
/// OID, p INTEGER }, curve SEQUENCE { a OCTET STRING, b OCTET STRING, seed
/// BIT STRING OPTIONAL }, base OCTET STRING, order INTEGER, cofactor INTEGER
/// OPTIONAL }` (RFC 3279 §2.3.5, SEC 1 §C.2). A registry curve matches when
/// p, a, b, order and the generator all equal its own (`curves.rs`, from
/// OpenSSL's tables). The generator may be uncompressed (`04 || x || y`),
/// compressed (`02` or `03 || x`) or hybrid (`06` or `07 || x || y`), the
/// last two carrying y's low bit in the first byte (SEC 1 §2.3.3, X9.62).
fn explicit_curve(der: &[u8], params: &der::Tlv) -> EcCurve {
    const PRIME_FIELD: &str = "1.2.840.10045.1.1";
    const CHARACTERISTIC_TWO_FIELD: &str = "1.2.840.10045.1.2";
    let read = || -> Result<(String, String, String, Vec<u8>, String), der::Error> {
        let mut budget = 32;
        let bytes = |t: &der::Tlv| der.get(t.content.clone()).unwrap_or_default();
        let mut r = der::Reader::new(der, params.content.clone(), &mut budget);
        r.expect(der::INTEGER)?;
        let field = r.expect(der::SEQUENCE)?;
        let p = {
            let mut f = r.inside(&field);
            let kind = f.expect(der::OID)?;
            match der::oid(bytes(&kind)).as_deref() {
                Some(PRIME_FIELD) => {}
                // A characteristic-two field: none of the registry's curves.
                Some(CHARACTERISTIC_TWO_FIELD) => {
                    return Ok((String::new(), String::new(), String::new(), Vec::new(), String::new()));
                }
                // Another field type: OpenSSL cannot read the key (GA-10).
                Some(_) | None => return Err(der::Error::Bad(der::Bad(kind.whole.start))),
            }
            number_hex(bytes(&f.expect(der::INTEGER)?))
        };
        let curve = r.expect(der::SEQUENCE)?;
        let (a, b) = {
            let mut cr = r.inside(&curve);
            let a = number_hex(bytes(&cr.expect(der::OCTET_STRING)?));
            let b = number_hex(bytes(&cr.expect(der::OCTET_STRING)?));
            (a, b)
        };
        let base = bytes(&r.expect(der::OCTET_STRING)?).to_vec();
        let order = number_hex(bytes(&r.expect(der::INTEGER)?));
        Ok((p, a, b, base, order))
    };
    let Ok((p, a, b, base, order)) = read() else {
        return EcCurve::Unreadable;
    };
    let Some(curve) = curves::CURVES
        .iter()
        .find(|c| c.p == p && c.a == a && c.b == b && c.order == order)
    else {
        return EcCurve::Other;
    };
    let table: Vec<u8> = (0..curve.generator.len() / 2)
        .filter_map(|i| u8::from_str_radix(curve.generator.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    let half = table.len().saturating_sub(1) / 2;
    let (x, y) = (table.get(1..=half), table.get(1 + half..));
    let parity = |tag: u8| y.and_then(|y| y.last()).is_some_and(|last| last & 1 == tag & 1);
    let same = match (base.first(), base.get(1..)) {
        (Some(0x04), _) => base == table,
        (Some(&tag @ (0x02 | 0x03)), Some(bx)) => Some(bx) == x && parity(tag),
        (Some(&tag @ (0x06 | 0x07)), Some(bxy)) => table.get(1..) == Some(bxy) && parity(tag),
        _ => return EcCurve::Unreadable,
    };
    if same {
        EcCurve::Registry(curve.suffix)
    } else {
        EcCurve::Other
    }
}

/// The hash of an RSASSA-PSS signature.
#[derive(Debug, PartialEq, Eq)]
enum PssHash {
    Known(&'static str),
    UnknownOid(String),
    /// Parameters absent, `NULL` or not readable as RSASSA-PSS-params.
    Unreadable,
}

/// RSASSA-PSS-params `[0] hashAlgorithm` (RFC 4055 §3.1), SHA-1 by default.
/// On a signature the parameters are required (§3.1), so absent or `NULL`
/// ones give no hash: OpenSSL prints them as invalid (audit GA-10).
fn pss_hash(der: &[u8], params: Option<&der::Tlv>) -> PssHash {
    let Some(p) = params.filter(|p| p.tag == der::SEQUENCE) else {
        return PssHash::Unreadable;
    };
    let mut budget = 16;
    let mut r = der::Reader::new(der, p.content.clone(), &mut budget);
    let tagged = match r.optional(0xa0) {
        Ok(Some(tagged)) => tagged,
        Ok(None) => return PssHash::Known("sha-1"),
        Err(_) => return PssHash::Unreadable,
    };
    let mut inner = r.inside(&tagged);
    let oid = inner
        .expect(der::SEQUENCE)
        .ok()
        .and_then(|alg| inner.inside(&alg).expect(der::OID).ok())
        .and_then(|o| der::oid(der.get(o.content).unwrap_or_default()));
    match oid {
        None => PssHash::Unreadable,
        Some(oid) => match oids::hash(&oid) {
            Some(h) => PssHash::Known(h),
            None => PssHash::UnknownOid(oid),
        },
    }
}

/// The size of a positive INTEGER: `None` for zero or a negative one, which
/// no key can have (RFC 8017 §3.1). OpenSSL prints a negative modulus's
/// size as if it were positive; a key with one is not a key (audit GA-28).
pub(crate) fn positive_bits(content: &[u8]) -> Option<u64> {
    if content.first().is_none_or(|&b| b & 0x80 != 0) {
        return None;
    }
    Some(der::unsigned_bits(content)).filter(|&bits| bits > 0)
}

/// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
pub(crate) fn rsa_modulus_bits(der: &[u8], key: &Range<usize>) -> Option<u64> {
    let mut budget = 16;
    let mut r = der::Reader::new(der, key.clone(), &mut budget);
    let seq = r.expect(der::SEQUENCE).ok()?;
    let n = r.inside(&seq).expect(der::INTEGER).ok()?;
    positive_bits(der.get(n.content)?)
}

/// The first INTEGER of a SEQUENCE of parameters: p, for DSA and DH.
pub(crate) fn first_integer_bits(der: &[u8], params: &der::Tlv) -> Option<u64> {
    if params.tag != der::SEQUENCE {
        return None;
    }
    let mut budget = 16;
    let mut r = der::Reader::new(der, params.content.clone(), &mut budget);
    let p = r.expect(der::INTEGER).ok()?;
    positive_bits(der.get(p.content)?)
}

#[cfg(test)]
mod tests {
    /// Every keyUsage bit alone, numbered as RFC 5280 §4.2.1.3 numbers them
    /// (bit 0 first of nine), and the precedence when bits combine (GA-31:
    /// three constants and the encryption test could be broken unseen).
    #[test]
    fn every_key_usage_bit_gives_its_role() {
        use fx_core::Role::{AsymmetricEncryption as Enc, DigitalSignature as Sig, KeyEstablishment as Ke};
        let bit = |n: u16| 1u16 << (8 - n);
        let roles: Vec<Option<fx_core::Role>> = (0..9)
            .map(|n| super::usage_role(Some(bit(n))).expect("stated"))
            .collect();
        // digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment,
        // keyAgreement, keyCertSign, cRLSign, encipherOnly, decipherOnly.
        assert_eq!(
            roles,
            [
                Some(Sig),
                Some(Sig),
                Some(Ke),
                Some(Enc),
                Some(Ke),
                Some(Sig),
                Some(Sig),
                None,
                None
            ]
        );
        assert_eq!(super::usage_role(None), None, "no keyUsage: nothing stated");
        assert_eq!(super::usage_role(Some(0)), Some(None));
        assert_eq!(
            super::usage_role(Some(bit(0) | bit(2))),
            Some(Some(Sig)),
            "signing first"
        );
        assert_eq!(
            super::usage_role(Some(bit(3) | bit(4))),
            Some(Some(Ke)),
            "then key establishment"
        );
        assert_eq!(super::usage_role(Some(bit(7) | bit(8))), Some(None));
    }

    use super::cert::{Alg, AuthorityKeyId, Cert, SubjectKeyId};
    use super::{likely_self_signed, signed_by_its_own_kind};
    use std::ops::Range;

    /// Names, serial numbers and key identifiers as ranges of one buffer:
    /// equal bytes at different places, so only byte equality can match them.
    const BYTES: &[u8] = b"NameNameElse12341234999999KeyKeyOther";
    const SUBJECT: Range<usize> = 0..4;
    const SAME_NAME: Range<usize> = 4..8;
    const OTHER_NAME: Range<usize> = 8..12;
    const SERIAL: Range<usize> = 12..16;
    const SAME_SERIAL: Range<usize> = 16..20;
    const OTHER_SERIAL: Range<usize> = 20..24;
    const SKID: Range<usize> = 26..29;
    const SAME_KEY_ID: Range<usize> = 29..32;
    const OTHER_KEY_ID: Range<usize> = 32..35;

    fn cert(issuer: Range<usize>, skid: Option<Range<usize>>, akid: Option<AuthorityKeyId>) -> Cert {
        let none = || Alg {
            oid: String::new(),
            params: None,
        };
        Cert {
            der: 0..BYTES.len(),
            signature: none(),
            key_alg: none(),
            key: 0..0,
            not_before: None,
            not_after: None,
            issuer,
            serial: SERIAL,
            subject: SUBJECT,
            basic_constraints: None,
            key_usage: None,
            mtc_authority: false,
            subject_key_id: skid.map(SubjectKeyId::Read),
            authority_key_id: akid,
            version: Some(3),
        }
    }

    /// `check_sig_alg_match` (v3_purp.c at fc9cc249): the signature must be
    /// one the key's kind makes; an RSA key also signs RSASSA-PSS, a PSS-only
    /// key signs nothing else, and a key that cannot sign never matches.
    #[test]
    fn a_self_signed_signature_fits_its_key() {
        const RSA: &str = "1.2.840.113549.1.1.1";
        const PSS: &str = "1.2.840.113549.1.1.10";
        const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
        const OAEP: &str = "1.2.840.113549.1.1.7";
        const EC: &str = "1.2.840.10045.2.1";
        const ECDH: &str = "1.3.132.1.12";
        const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
        const DSA: &str = "1.2.840.10040.4.1";
        const DSA_SHA256: &str = "2.16.840.1.101.3.4.3.2";
        const ED25519: &str = "1.3.101.112";
        const ED448: &str = "1.3.101.113";
        let fits = |sig: &str, key: &str| {
            let mut c = cert(SUBJECT, None, None);
            c.signature.oid = sig.into();
            c.key_alg.oid = key.into();
            signed_by_its_own_kind(BYTES, &c.key_alg, &c.signature.oid)
        };
        assert!(fits(RSA_SHA256, RSA));
        assert!(fits(PSS, RSA), "an RSA key signs RSASSA-PSS");
        assert!(fits(PSS, PSS));
        assert!(!fits(RSA_SHA256, PSS), "a PSS-only key signs only PSS");
        assert!(!fits(RSA_SHA256, OAEP), "an OAEP key never signs");
        assert!(fits(ECDSA_SHA256, EC));
        assert!(!fits(ECDSA_SHA256, ECDH), "an id-ecDH key never signs");
        assert!(!fits(ECDSA_SHA256, RSA));
        assert!(!fits(RSA_SHA256, EC));
        assert!(fits(DSA_SHA256, DSA));
        assert!(!fits(ECDSA_SHA256, DSA));
        assert!(fits(ED25519, ED25519));
        assert!(!fits(ED25519, ED448));
        assert!(!fits("1.2.3.4", RSA), "an unknown signature");
        assert!(!fits(RSA_SHA256, "1.2.3.4"), "an unknown key");
    }

    fn akid(
        key_id: Option<Range<usize>>,
        issuer: Option<Range<usize>>,
        serial: Option<Range<usize>>,
    ) -> Option<AuthorityKeyId> {
        Some(AuthorityKeyId::Read { key_id, issuer, serial })
    }

    /// `X509_check_akid` compares the authority's issuer name with
    /// `X509_NAME_cmp`, so a name equal only canonically still matches.
    #[test]
    fn the_authority_issuer_name_compares_canonically() {
        // Four Names of one RDN, O = "MY", "MY", "my", "mz"; then a serial.
        let name = |v: &[u8; 2]| {
            [
                0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x02, v[0], v[1],
            ]
        };
        let bytes: Vec<u8> = [name(b"MY"), name(b"MY"), name(b"my"), name(b"mz")]
            .concat()
            .into_iter()
            .chain(*b"1234")
            .collect();
        let ss = |akid_issuer: Range<usize>| {
            let mut c = cert(15..30, None, akid(None, Some(akid_issuer), Some(60..64)));
            c.subject = 0..15;
            c.serial = 60..64;
            likely_self_signed(&bytes, &c)
        };
        assert!(ss(15..30), "the same bytes");
        assert!(ss(30..45), "equal canonically");
        assert!(!ss(45..60), "another name");
    }

    /// Each condition of OpenSSL's `EXFLAG_SS` test (v3_purp.c, fc9cc249),
    /// alone: every `false` here is a certificate another key may have signed.
    #[test]
    fn likely_self_signed_follows_openssl() {
        let ss = |c: &Cert| likely_self_signed(BYTES, c);
        assert!(ss(&cert(SAME_NAME, None, None)), "same names, no identifiers");
        assert!(!ss(&cert(OTHER_NAME, None, None)), "another issuer name");
        assert!(
            ss(&cert(SAME_NAME, Some(SKID), akid(Some(SAME_KEY_ID), None, None))),
            "keyid = SKID"
        );
        assert!(
            !ss(&cert(SAME_NAME, Some(SKID), akid(Some(OTHER_KEY_ID), None, None))),
            "keyid != SKID: re-keyed"
        );
        assert!(
            ss(&cert(SAME_NAME, None, akid(Some(OTHER_KEY_ID), None, None))),
            "no SKID to compare with"
        );
        assert!(
            ss(&cert(SAME_NAME, Some(SKID), akid(None, None, None))),
            "an empty identifier"
        );
        assert!(
            ss(&cert(SAME_NAME, None, akid(None, None, Some(SAME_SERIAL)))),
            "its own serial"
        );
        assert!(
            !ss(&cert(SAME_NAME, None, akid(None, None, Some(OTHER_SERIAL)))),
            "another serial"
        );
        assert!(
            ss(&cert(SAME_NAME, None, akid(None, Some(SAME_NAME), None))),
            "its own issuer name"
        );
        assert!(
            !ss(&cert(SAME_NAME, None, akid(None, Some(OTHER_NAME), None))),
            "another issuer name in the identifier"
        );
        assert!(
            !ss(&cert(
                SAME_NAME,
                Some(SKID),
                akid(Some(SAME_KEY_ID), Some(SAME_NAME), Some(OTHER_SERIAL))
            )),
            "every field must point back"
        );
        assert!(
            !ss(&cert(SAME_NAME, None, Some(AuthorityKeyId::Malformed))),
            "a malformed authority key identifier"
        );
        let mut malformed = cert(SAME_NAME, None, akid(Some(SAME_KEY_ID), None, None));
        assert!(ss(&malformed), "keyid with no SKID to compare");
        malformed.subject_key_id = Some(SubjectKeyId::Malformed);
        assert!(!ss(&malformed), "a malformed subject key identifier");
    }

    use super::starts_like_a_certificate as starts;
    use super::{EcCurve, PssHash, der, ec_curve};

    /// The curve of explicit parameters in `tests/data`: OpenSSL's P-256
    /// (`openssl ecparam -name prime256v1 -param_enc explicit`) and edits of it
    /// made by `ferrolith-workbench/tools/ec-param-variants.mjs`. OpenSSL's
    /// `ecparam -check_named` says ok for exactly the ones named P-256 here.
    fn explicit(name: &str) -> EcCurve {
        let path = format!("{}/tests/data/{name}.der", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(path).expect("the test data exists");
        let mut budget = 8;
        let tlv = der::Reader::new(&bytes, 0..bytes.len(), &mut budget)
            .expect(der::SEQUENCE)
            .expect("a SEQUENCE");
        ec_curve(&bytes, Some(&tlv))
    }

    #[test]
    fn explicit_parameters_name_their_curve() {
        assert_eq!(
            explicit("p256-explicit-params"),
            EcCurve::Registry("p256"),
            "OpenSSL's own"
        );
        assert_eq!(
            explicit("compressed"),
            EcCurve::Registry("p256"),
            "02/03 || x, y's parity"
        );
        assert_eq!(explicit("hybrid"), EcCurve::Registry("p256"), "06/07 || x || y");
        assert_eq!(explicit("wrong-parity"), EcCurve::Other, "-G is not P-256's generator");
        assert_eq!(explicit("other-b"), EcCurve::Other, "another b is another curve");
        assert_eq!(explicit("other-a"), EcCurve::Other, "another a");
        assert_eq!(explicit("other-p"), EcCurve::Other, "another p");
        assert_eq!(explicit("other-order"), EcCurve::Other, "another order");
        assert_eq!(
            explicit("hybrid-wrong-parity"),
            EcCurve::Other,
            "hybrid, y odd where it is even"
        );
        assert_eq!(explicit("sect233k1-explicit-params"), EcCurve::Other, "a binary field");
    }

    /// A key size is a positive INTEGER's (audit GA-28).
    #[test]
    fn only_a_positive_integer_has_a_size() {
        for (content, bits) in [
            (&[][..], None),
            (&[0], None),
            (&[0, 0], None),
            (&[0x80, 0], None),
            (&[0xff], None),
            (&[1], Some(1)),
            (&[0x7f, 0xff], Some(15)),
            (&[0, 0x80], Some(8)),
        ] {
            assert_eq!(super::positive_bits(content), bits, "{content:02x?}");
        }
    }

    /// RSASSA-PSS-params with every field at its default is an empty
    /// SEQUENCE in DER, and the hash is SHA-1 (RFC 4055 §3.1). On a
    /// signature the parameters are required: absent or `NULL`, no hash.
    #[test]
    fn pss_without_a_hash_is_sha_1() {
        let empty = [der::SEQUENCE, 0x00];
        let tlv = der::Tlv {
            tag: der::SEQUENCE,
            content: 2..2,
            whole: 0..2,
        };
        assert_eq!(super::pss_hash(&empty, Some(&tlv)), PssHash::Known("sha-1"));
        assert_eq!(super::pss_hash(&empty, None), PssHash::Unreadable, "no parameters");
        let null = der::Tlv {
            tag: 0x05,
            content: 2..2,
            whole: 0..2,
        };
        assert_eq!(super::pss_hash(&[0x05, 0x00], Some(&null)), PssHash::Unreadable, "NULL");
        // [0] holding a NULL, not an AlgorithmIdentifier; [0] cut short.
        for (bytes, why) in [
            (&[0x30, 4, 0xa0, 2, 0x05, 0][..], "no OID"),
            (&[0x30, 2, 0xa0, 5], "cut"),
        ] {
            let seq = der::Tlv {
                tag: der::SEQUENCE,
                content: 2..bytes.len(),
                whole: 0..bytes.len(),
            };
            assert_eq!(super::pss_hash(bytes, Some(&seq)), PssHash::Unreadable, "{why}");
        }
    }

    #[test]
    fn named_and_absent_parameters() {
        // OID 1.3.132.0.33 (secp224r1) and 1.2.840.10045.3.1.7 (prime256v1), DER.
        let named = |oid: &[u8]| {
            let mut budget = 4;
            let tlv = der::Reader::new(oid, 0..oid.len(), &mut budget).next().expect("an OID");
            ec_curve(oid, Some(&tlv))
        };
        assert_eq!(
            named(&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21]),
            EcCurve::UnknownOid("1.3.132.0.33".into())
        );
        assert_eq!(
            named(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            EcCurve::Registry("p256")
        );
        assert_eq!(named(&[0x05, 0x00]), EcCurve::Unreadable, "NULL: implicitlyCA");
        assert_eq!(ec_curve(&[], None), EcCurve::Unreadable, "absent");
    }

    /// SEQUENCE, SEQUENCE, then `[0]` version (v2, v3) or INTEGER serial (v1).
    #[test]
    fn der_files_are_accepted_by_their_first_elements() {
        assert!(starts(&[0x30, 0x82, 0x01, 0x00, 0x30, 0x81, 0xf0, 0xa0]), "v3");
        assert!(starts(&[0x30, 0x82, 0x01, 0x00, 0x30, 0x7f, 0x02]), "v1, a short tbs");
        assert!(
            starts(&[0x30, 0x82, 0x01, 0x00, 0x30, 0x7f, 0x02, 0x01, 0x05, 0x30, 0x0d, 0x06]),
            "v1: the serial, then an AlgorithmIdentifier"
        );
        assert!(
            !starts(&[0x30, 0x82, 0x01, 0x00, 0x30, 0x7f, 0x02, 0x01, 0x00, 0x30, 0x1a, 0x31]),
            "a certification request: the version, then a Name"
        );
        assert!(
            !starts(&[0x30, 0x82, 0x01, 0x00, 0x30, 0x7f, 0x02, 0x01, 0x00, 0x30, 0x00, 0x30]),
            "a request with an empty Name"
        );
        assert!(
            !starts(&[0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x00]),
            "PKCS#8: an INTEGER first"
        );
        assert!(
            !starts(&[0x30, 0x82, 0x01, 0x00, 0x30, 0x0d, 0x06]),
            "SubjectPublicKeyInfo: an OID next"
        );
        assert!(
            !starts(&[0x30, 0x82, 0x01, 0x00, 0x04, 0x02, 0x02, 0x01]),
            "the second element is not a SEQUENCE"
        );
        assert!(
            !starts(&[0x30, 0x00, 0x30, 0x03, 0x02, 0x01, 0x00]),
            "an empty SEQUENCE"
        );
        assert!(!starts(&[0x30, 0x80, 0x30, 0x7f, 0x02]), "the indefinite length");
        assert!(
            !starts(&[0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 0x30, 0x7f, 0x02]),
            "a length of five bytes"
        );
    }
}
