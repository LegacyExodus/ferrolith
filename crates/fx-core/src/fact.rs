//! Facts: what the bytes say, before any judgment (ARCHITECTURE §1).

use crate::hash::Preimage;
use crate::{
    AlgorithmId, Confidence, ContractError, Digest256, FactId, PackageName, PackageVersion, ParamName, ParamText,
    ProviderId, RelPath, SchemaVersion, Span, StepId, Symbol, Timestamp, UnresolvedReason,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const FACT_DOMAIN: &str = "ferrolith/fact-id/v1";

kebab_enum! {
    /// Where a file sits. A label, never a filter (R2); production and test
    /// findings are reported apart (R5).
    pub enum PathClass {
        /// Production code or configuration.
        Prod => "prod",
        /// Tests and test fixtures.
        Test => "test",
        /// Vendored third-party code.
        Vendor => "vendor",
        /// Generated code.
        Generated => "generated",
        /// Examples and samples.
        Example => "example",
        /// Documentation.
        Docs => "docs",
    }
}

kebab_enum! {
    /// The protocol a use belongs to (ADR-0006). An unknown context is an
    /// unresolved value, never a guess.
    pub enum UsageContext {
        /// TLS, including HTTPS and QUIC handshakes.
        Tls => "tls",
        /// SSH.
        Ssh => "ssh",
        /// JOSE: JWS, JWE, JWT.
        Jose => "jose",
        /// SAML.
        Saml => "saml",
        /// IPsec and IKE.
        Ipsec => "ipsec",
        /// Certificates and private PKI.
        X509Pki => "x509-pki",
        /// Code and artifact signing.
        CodeSigning => "code-signing",
        /// HPKE.
        Hpke => "hpke",
        /// An in-house protocol.
        Custom => "custom",
    }
}

kebab_enum! {
    /// How an extractor established a value (ADR-0001).
    pub enum Via {
        /// Written at the site.
        Literal => "literal",
        /// A constant in the same file.
        Constant => "constant",
        /// Followed through an import or alias.
        Import => "import",
        /// Read from a configuration key.
        Config => "config",
        /// The provider's documented default.
        LibraryDefault => "library-default",
        /// Decoded from file structure: an OID, a PEM header, a lockfile entry.
        Structure => "structure",
        /// A documented heuristic.
        Heuristic => "heuristic",
        /// Seen at runtime by the oracle (v0.2).
        Runtime => "runtime",
    }
}

kebab_enum! {
    /// What the algorithm does at this site.
    pub enum Role {
        /// Key exchange or encapsulation.
        KeyEstablishment => "key-establishment",
        /// Signing or verifying.
        DigitalSignature => "digital-signature",
        /// Public-key encryption.
        AsymmetricEncryption => "asymmetric-encryption",
        /// Symmetric encryption.
        SymmetricEncryption => "symmetric-encryption",
        /// Hashing.
        Hash => "hash",
        /// Message authentication.
        Mac => "mac",
        /// Key derivation.
        Kdf => "kdf",
        /// Random number generation.
        Rng => "rng",
    }
}

kebab_enum! {
    /// A package ecosystem. More are additive.
    pub enum Ecosystem {
        /// npm, pnpm and yarn.
        Npm => "npm",
        /// Rust crates.
        Cargo => "cargo",
        /// Go modules.
        Go => "go",
        /// Python packages.
        Pypi => "pypi",
        /// Maven artifacts.
        Maven => "maven",
    }
}

/// A value, how it was established, and how sure we are.
///
/// The value is `null` exactly when the confidence is `unresolved`, and so is `via`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolved<T> {
    /// The value, or `null` when unknown.
    pub value: Option<T>,
    /// How it was established, or `null` when unknown.
    pub via: Option<Via>,
    /// How sure we are.
    pub confidence: Confidence,
}

impl<T> Resolved<T> {
    /// A known value. `confidence` must not be unresolved.
    pub fn known(value: T, via: Via, confidence: Confidence) -> Result<Self, ContractError> {
        let r = Self {
            value: Some(value),
            via: Some(via),
            confidence,
        };
        r.check("Resolved")?;
        Ok(r)
    }

    /// An unknown value.
    pub const fn unknown(reason: UnresolvedReason) -> Self {
        Self {
            value: None,
            via: None,
            confidence: Confidence::Unresolved { reason },
        }
    }

    /// Checks the invariant above.
    pub fn check(&self, what: &'static str) -> Result<(), ContractError> {
        let unknown = self.value.is_none();
        if unknown != self.confidence.is_unresolved() {
            return Err(ContractError::new(
                what,
                "the value is null exactly when the confidence is unresolved",
            ));
        }
        if unknown != self.via.is_none() {
            return Err(ContractError::new(what, "via is null exactly when the value is null"));
        }
        Ok(())
    }
}

/// A parameter value: a number or a token.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    /// A number, such as key bits or a position in a list.
    Int(u64),
    /// A token, such as a curve name or a date.
    Text(ParamText),
}

/// A use of a cryptographic algorithm at one place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoUse {
    /// The algorithm.
    pub algorithm: Resolved<AlgorithmId>,
    /// What it does here.
    pub role: Resolved<Role>,
    /// Parameters such as `key-bits`, `curve` or `position`, by name.
    pub params: BTreeMap<ParamName, Resolved<ParamValue>>,
    /// The library, API family or tool.
    pub provider: Resolved<ProviderId>,
    /// The API or directive as written, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<Symbol>,
}

/// A package pinned in a lockfile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// The ecosystem.
    pub ecosystem: Ecosystem,
    /// The name as written.
    pub name: PackageName,
    /// The exact version as written.
    pub version: PackageVersion,
}

kebab_enum! {
    /// How a certificate is stored in its file.
    pub enum CertFormat {
        /// Base64 between `BEGIN CERTIFICATE` and `END CERTIFICATE` lines (RFC 7468).
        Pem => "pem",
        /// The DER bytes themselves.
        Der => "der",
    }
}

/// The `basicConstraints` extension as written (RFC 5280 §4.2.1.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasicConstraints {
    /// The `cA` flag.
    pub ca: bool,
    /// `pathLenConstraint`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_len: Option<u32>,
}

/// One X.509 certificate: what only the certificate as a whole says (Q-E8).
///
/// The algorithms in it are `crypto-use` facts, like any other use: the
/// subject's public key, and the signature by the issuer. Each carries the
/// parameter `cert-sha256` set to [`Certificate::sha256`] and `cert-field`
/// (`subject-public-key` or `signature`), so algorithm rules see them as they
/// see uses in code, and rules about certificates (roots, validity) join the
/// two on the fingerprint.
///
/// - A signature names two algorithms, such as `sha256WithRSAEncryption`:
///   two `crypto-use` facts with `cert-field = signature`, one with role
///   `digital-signature` (RSA) and one with role `hash` (SHA-256).
/// - A certificate whose validity cannot be read as RFC 5280 requires
///   (fractional seconds, UTCTime without seconds, an offset) has no
///   `certificate` fact. Its `crypto-use` facts are still emitted with
///   `cert-sha256`, and the file is listed `malformed` (partial).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    /// SHA-256 over the certificate's DER bytes: the fingerprint that
    /// `openssl x509 -fingerprint -sha256` prints.
    pub sha256: Digest256,
    /// How it is stored.
    pub format: CertFormat,
    /// `notBefore`, in UTC.
    pub not_before: Timestamp,
    /// `notAfter`, in UTC.
    pub not_after: Timestamp,
    /// Absent when the certificate has no `basicConstraints` extension
    /// (version 1 certificates never have one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_constraints: Option<BasicConstraints>,
    /// The subject and issuer names are equal: "self-issued" (RFC 5280 §6.1),
    /// compared as OpenSSL's `X509_NAME_cmp` compares them since schema 1.2.
    /// A self-issued CA may be a new key signed by an old one (key rollover),
    /// so a root is judged on [`Certificate::self_signed`].
    pub self_issued: bool,
    /// The X.509 version, 1 to 3 (a missing `version` field is version 1).
    /// Absent when the field holds another value, and in 1.1 records
    /// (schema 1.2, audit GA-14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    /// OpenSSL's likely-self-signed test (`EXFLAG_SS`): self-issued, the
    /// authority key identifier points back at this certificate, and the
    /// signature algorithm fits the key. The signature is not verified.
    /// Absent in 1.1 records (schema 1.2, audit GA-24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_signed: Option<bool>,
    /// Signed with `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67): a Merkle Tree
    /// Certificate (draft-ietf-plants-merkle-tree-certs-09, assumption A-6).
    pub mtc_proof: bool,
    /// Carries `id-pe-mtcCertificationAuthority-SHA256` (1.3.6.1.5.5.7.1.38),
    /// from the same draft.
    pub mtc_authority: bool,
}

kebab_enum! {
    /// Which setting a `protocol-setting` fact records (Q-E30).
    pub enum Setting {
        /// The versions a configuration enables, such as nginx `ssl_protocols`.
        Versions => "versions",
        /// Versions turned off relative to a default the configuration does
        /// not state, such as HAProxy `no-tlsv10`, Apache `SSLProtocol -TLSv1`
        /// without `all`, or OpenSSL `Protocol -TLSv1.1`. The enabled set
        /// depends on the build, so it is not computed.
        DisabledVersions => "disabled-versions",
        /// The lowest version allowed, such as OpenSSL `MinProtocol`.
        MinVersion => "min-version",
        /// The highest version allowed.
        MaxVersion => "max-version",
        /// A selector that names a set of algorithms by rule, such as the
        /// OpenSSL cipher string `HIGH:!aNULL`: only the library that reads it
        /// resolves the set.
        CipherSelector => "cipher-selector",
    }
}

kebab_enum! {
    /// A protocol version (Q-E30). TLS and DTLS belong to the `tls` protocol,
    /// IKE to `ipsec`.
    pub enum ProtocolVersion {
        /// SSL 2.0.
        Ssl2 => "ssl2",
        /// SSL 3.0.
        Ssl3 => "ssl3",
        /// TLS 1.0.
        Tls10 => "tls1.0",
        /// TLS 1.1.
        Tls11 => "tls1.1",
        /// TLS 1.2.
        Tls12 => "tls1.2",
        /// TLS 1.3.
        Tls13 => "tls1.3",
        /// DTLS 1.0.
        Dtls10 => "dtls1.0",
        /// DTLS 1.2.
        Dtls12 => "dtls1.2",
        /// DTLS 1.3.
        Dtls13 => "dtls1.3",
        /// IKE version 1.
        Ikev1 => "ikev1",
        /// IKE version 2.
        Ikev2 => "ikev2",
    }
}

impl ProtocolVersion {
    /// The protocol the version belongs to.
    pub const fn protocol(self) -> UsageContext {
        match self {
            Self::Ikev1 | Self::Ikev2 => UsageContext::Ipsec,
            Self::Ssl2
            | Self::Ssl3
            | Self::Tls10
            | Self::Tls11
            | Self::Tls12
            | Self::Tls13
            | Self::Dtls10
            | Self::Dtls12
            | Self::Dtls13 => UsageContext::Tls,
        }
    }
}

/// A protocol setting in a configuration that is not one algorithm (Q-E30):
/// which versions are allowed, or a cipher selector. Algorithms a
/// configuration names one by one (groups, curves, TLS 1.3 suites, SSH key
/// exchanges) stay `crypto-use` facts with a `position` parameter (X20).
/// A value the extractor cannot resolve (a variable, an include) is not this
/// kind: it is listed as a `crypto-use` with an unresolved algorithm (Q-E31).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolSetting {
    /// `tls` or `ipsec`.
    pub protocol: UsageContext,
    /// Which setting.
    pub setting: Setting,
    /// For `versions`: the enabled set, in the order written, after the
    /// configuration's own rules (such as Apache's `+` and `-`) are applied.
    /// For `min-version` and `max-version`: exactly one. Empty for a selector.
    pub versions: Vec<ProtocolVersion>,
    /// For `cipher-selector`: its tokens as written, in order, such as
    /// `HIGH`, `!aNULL`. Empty otherwise.
    pub items: Vec<ParamText>,
    /// The directive as written, such as `ssl_protocols` or `MinProtocol`.
    pub symbol: Symbol,
}

impl ProtocolSetting {
    /// Checks what the types cannot: the protocol, and which list is filled.
    pub fn check(&self) -> Result<(), ContractError> {
        let what = "ProtocolSetting";
        if !matches!(self.protocol, UsageContext::Tls | UsageContext::Ipsec) {
            return Err(ContractError::new(what, "the protocol is tls or ipsec"));
        }
        if let Some(v) = self.versions.iter().find(|v| v.protocol() != self.protocol) {
            return Err(ContractError::new(
                what,
                format!("{v} is not a {} version", self.protocol),
            ));
        }
        let (versions, items) = (self.versions.len(), self.items.len());
        let ok = match self.setting {
            Setting::Versions | Setting::DisabledVersions => versions > 0 && items == 0,
            Setting::MinVersion | Setting::MaxVersion => versions == 1 && items == 0,
            Setting::CipherSelector => versions == 0 && items > 0,
        };
        if !ok {
            return Err(ContractError::new(
                what,
                format!(
                    "{} takes {}",
                    self.setting,
                    match self.setting {
                        Setting::Versions | Setting::DisabledVersions => "one or more versions and no items",
                        Setting::MinVersion | Setting::MaxVersion => "exactly one version and no items",
                        Setting::CipherSelector => "one or more items and no versions",
                    }
                ),
            ));
        }
        Ok(())
    }
}

/// What a fact says. The `kind` field selects the shape. New kinds are additive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Payload {
    /// An algorithm used in code, configuration or a certificate.
    CryptoUse(CryptoUse),
    /// A locked package version.
    Dependency(Dependency),
    /// An X.509 certificate (Q-E8).
    Certificate(Certificate),
    /// Allowed protocol versions, or a cipher selector (Q-E30).
    ProtocolSetting(ProtocolSetting),
}

impl Payload {
    /// The `kind` wire name.
    pub const fn kind(&self) -> &'static str {
        match self {
            Payload::CryptoUse(_) => "crypto-use",
            Payload::Dependency(_) => "dependency",
            Payload::Certificate(_) => "certificate",
            Payload::ProtocolSetting(_) => "protocol-setting",
        }
    }

    /// Checks every resolved field.
    pub fn check(&self) -> Result<(), ContractError> {
        if let Payload::ProtocolSetting(s) = self {
            s.check()?;
        }
        if let Payload::Certificate(c) = self
            && c.version.is_some_and(|v| !(1..=3).contains(&v))
        {
            return Err(ContractError::new(
                "Certificate.version",
                "X.509 versions are 1, 2 and 3",
            ));
        }
        if let Payload::CryptoUse(c) = self {
            c.algorithm.check("CryptoUse.algorithm")?;
            c.role.check("CryptoUse.role")?;
            if let (Some(alg), Some(role)) = (&c.algorithm.value, c.role.value)
                && !alg.info().roles.contains(&role)
            {
                return Err(ContractError::new(
                    "CryptoUse",
                    format!("{alg} cannot play the role {role} (ADR-0008)"),
                ));
            }
            c.provider.check("CryptoUse.provider")?;
            for v in c.params.values() {
                v.check("CryptoUse.params")?;
            }
        }
        Ok(())
    }

    /// The values that identify the fact: values only, never how they were
    /// established, so better resolution elsewhere does not churn ids.
    pub(crate) fn identity(&self) -> Vec<u8> {
        let mut p = Preimage::default();
        match self {
            Payload::CryptoUse(c) => {
                p.opt(1, c.algorithm.value.as_ref().map(|v| v.as_str().as_bytes()));
                p.opt(2, c.role.value.map(|r| r.as_str().as_bytes()));
                for (name, value) in &c.params {
                    let mut e = Preimage::default();
                    e.field(1, name.as_str().as_bytes());
                    match &value.value {
                        Some(ParamValue::Int(n)) => e.field(2, &n.to_be_bytes()),
                        Some(ParamValue::Text(t)) => e.field(3, t.as_str().as_bytes()),
                        None => &mut e,
                    };
                    p.field(3, &e.into_bytes());
                }
                p.opt(4, c.provider.value.as_ref().map(|v| v.as_str().as_bytes()));
                p.opt(5, c.symbol.as_ref().map(|s| s.as_str().as_bytes()));
            }
            Payload::Dependency(d) => {
                p.field(1, d.ecosystem.as_str().as_bytes());
                p.field(2, d.name.as_str().as_bytes());
                p.field(3, d.version.as_str().as_bytes());
            }
            Payload::Certificate(c) => {
                p.field(1, c.sha256.as_bytes());
                p.field(2, c.format.as_str().as_bytes());
                p.field(3, c.not_before.as_str().as_bytes());
                p.field(4, c.not_after.as_str().as_bytes());
                if let Some(bc) = &c.basic_constraints {
                    let path_len = bc.path_len.map(u32::to_be_bytes);
                    let mut e = Preimage::default();
                    e.field(1, &[u8::from(bc.ca)]);
                    e.opt(2, path_len.as_ref().map(<[u8; 4]>::as_slice));
                    p.field(5, &e.into_bytes());
                }
                p.field(6, &[u8::from(c.self_issued)]);
                p.field(7, &[u8::from(c.mtc_proof)]);
                p.field(8, &[u8::from(c.mtc_authority)]);
                // Schema 1.2: absent in a 1.1 record, so its id is unchanged.
                p.opt(9, c.version.as_ref().map(core::slice::from_ref));
                p.opt(10, c.self_signed.map(u8::from).as_ref().map(core::slice::from_ref));
            }
            Payload::ProtocolSetting(s) => {
                p.field(1, s.protocol.as_str().as_bytes());
                p.field(2, s.setting.as_str().as_bytes());
                for v in &s.versions {
                    p.field(3, v.as_str().as_bytes());
                }
                for item in &s.items {
                    p.field(4, item.as_str().as_bytes());
                }
                p.field(5, s.symbol.as_str().as_bytes());
            }
        }
        p.into_bytes()
    }
}

/// One step of a derivation: how a fact or finding was established (X1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// The step.
    pub step: StepId,
    /// The file the step looked at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<RelPath>,
    /// Where in that file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
    /// A fact the step relied on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact: Option<FactId>,
}

impl Step {
    /// A span needs its file.
    pub fn check(&self) -> Result<(), ContractError> {
        if let Some(span) = &self.span {
            if self.file.is_none() {
                return Err(ContractError::new("Step", "a span needs a file"));
            }
            span.check()?;
        }
        Ok(())
    }
}

/// A fact. Build facts with [`crate::FactSink`]; it computes ids and occurrences.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    /// Always [`crate::SCHEMA_VERSION`].
    pub schema_version: SchemaVersion,
    /// See [`Fact::compute_id`].
    pub id: FactId,
    /// The file.
    pub file: RelPath,
    /// Where in the file.
    pub span: Span,
    /// 0 for the first fact in the file with this kind, payload and span digest
    /// (in byte order), 1 for the next, and so on.
    pub occurrence: u32,
    /// What the fact says.
    pub payload: Payload,
    /// The protocol it belongs to (ADR-0006).
    pub context: Resolved<UsageContext>,
    /// How sure we are of the fact as a whole.
    pub confidence: Confidence,
    /// How it was established.
    pub derivation: Vec<Step>,
    /// Where the file sits.
    pub path_class: PathClass,
}

impl Fact {
    /// The id: SHA-256/128 over kind, path, span digest, payload values and
    /// occurrence (ADR-0007). It does not depend on byte offsets, so an edit
    /// elsewhere in the file keeps it; nor on confidence, context or
    /// derivation, so better resolution keeps it too.
    pub fn compute_id(file: &RelPath, digest: &Digest256, occurrence: u32, payload: &Payload) -> FactId {
        let mut p = Preimage::default();
        p.field(1, payload.kind().as_bytes())
            .field(2, file.as_str().as_bytes())
            .field(3, digest.as_bytes())
            .field(4, &payload.identity())
            .field(5, &occurrence.to_be_bytes());
        FactId::from_bytes(p.id(FACT_DOMAIN))
    }

    /// Checks every invariant, including that the id matches the content.
    pub fn check(&self) -> Result<(), ContractError> {
        self.span.check()?;
        self.payload.check()?;
        self.context.check("Fact.context")?;
        for step in &self.derivation {
            step.check()?;
        }
        let expected = Self::compute_id(&self.file, &self.span.digest, self.occurrence, &self.payload);
        if expected != self.id {
            return Err(ContractError::new(
                "Fact",
                format!("id {} does not match content ({expected})", self.id),
            ));
        }
        Ok(())
    }
}
