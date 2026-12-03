//! Facts: what the bytes say, before any judgment (ARCHITECTURE §1).

use crate::hash::Preimage;
use crate::{
    AlgorithmId, Confidence, ContractError, Digest256, FactId, PackageName, PackageVersion, ParamName, ParamText,
    ProviderId, RelPath, SchemaVersion, Span, StepId, Symbol, UnresolvedReason,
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

/// What a fact says. The `kind` field selects the shape. New kinds are additive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Payload {
    /// An algorithm used in code, configuration or a certificate.
    CryptoUse(CryptoUse),
    /// A locked package version.
    Dependency(Dependency),
}

impl Payload {
    /// The `kind` wire name.
    pub const fn kind(&self) -> &'static str {
        match self {
            Payload::CryptoUse(_) => "crypto-use",
            Payload::Dependency(_) => "dependency",
        }
    }

    /// Checks every resolved field.
    pub fn check(&self) -> Result<(), ContractError> {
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
