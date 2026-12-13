//! Readiness database loader and validator (QUEUE B-05, ADR-0006).
//!
//! `data/readiness/libraries.toml` records which releases of 30 cryptographic
//! libraries first support NIST post-quantum algorithms (ML-KEM, ML-DSA,
//! SLH-DSA) and post-quantum protocol key establishment / signatures, and
//! whether they are on by default.
//!
//! Every claim carries at least one primary-source HTTPS URL and a calendar
//! `checked` date (ADR-0006 §Consequences: *"Every claim needs a source and a
//! check date, or it is `unknown`."*). Every algorithm id is validated against
//! the `fx-core` algorithm registry (ADR-0008).

use fx_core::{AlgorithmId, Date, Digest256, Ecosystem, lf_view};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt;

/// The built-in readiness database compiled into the binary.
pub const BUILTIN_TOML: &str = include_str!("../../../data/readiness/libraries.toml");

/// The built-in readiness database JSON Schema compiled into the binary.
pub const BUILTIN_SCHEMA: &str = include_str!("../../../data/readiness/readiness.schema.json");

/// A loaded, validated readiness database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessDb {
    libraries: Vec<Library>,
    digest: Digest256,
}

/// One library entry in the readiness database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Library {
    /// Stable lowercase kebab-case identifier, unique and sorted across the DB.
    pub id: String,
    /// Display name of the library.
    pub name: String,
    /// Ecosystem package identifiers (`cargo:rustls`, `npm:jose`, ...), sorted and unique.
    pub packages: Vec<PackageRef>,
    /// Latest release reviewed when checking claims.
    pub reviewed: String,
    /// Primary-source HTTPS URL for the `reviewed` release.
    pub reviewed_source: String,
    /// Calendar date on which the `reviewed` release was checked.
    pub checked: Date,
    /// Post-quantum readiness claims; empty means reviewed up to `reviewed` with no standardized PQ support.
    pub claims: Vec<Claim>,
}

/// A typed `<ecosystem>:<package>` reference linking a library entry to lockfile facts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageRef {
    /// Package ecosystem matching [`fx_core::Ecosystem`].
    pub ecosystem: Ecosystem,
    /// Package name as written in that ecosystem.
    pub name: String,
}

impl PackageRef {
    /// Parses `<ecosystem>:<name>`, where `<ecosystem>` is a [`fx_core::Ecosystem`] wire name.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.chars().count() > 256 {
            return Err(format!("package ref {raw:?} exceeds 256 characters"));
        }
        let Some((eco, name)) = raw.split_once(':') else {
            return Err(format!("package ref {raw:?} is missing ':' ecosystem prefix"));
        };
        let ecosystem = match eco {
            "cargo" => Ecosystem::Cargo,
            "go" => Ecosystem::Go,
            "maven" => Ecosystem::Maven,
            "npm" => Ecosystem::Npm,
            "pypi" => Ecosystem::Pypi,
            _ => {
                return Err(format!(
                    "package ref {raw:?} has unknown ecosystem {eco:?}; expected cargo, go, maven, npm or pypi"
                ));
            }
        };
        if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("package ref {raw:?} has an empty or invalid package name"));
        }
        Ok(Self {
            ecosystem,
            name: name.to_owned(),
        })
    }

    /// Formats back as `<ecosystem>:<name>`.
    #[must_use]
    pub fn as_wire(&self) -> String {
        format!("{}:{}", self.ecosystem.as_str(), self.name)
    }
}

/// The capability category a readiness claim describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Feature {
    /// IKEv2 key exchange.
    IkeKeyExchange,
    /// FIPS 204 ML-DSA primitive API.
    MlDsa,
    /// FIPS 203 ML-KEM primitive API.
    MlKem,
    /// FIPS 205 SLH-DSA primitive API.
    SlhDsa,
    /// SSH key exchange.
    SshKeyExchange,
    /// TLS key establishment / named group.
    TlsKeyEstablishment,
    /// TLS handshake / certificate signature scheme.
    TlsSignature,
}

impl Feature {
    /// Wire string written in `libraries.toml` and `readiness.schema.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IkeKeyExchange => "ike-key-exchange",
            Self::MlDsa => "ml-dsa",
            Self::MlKem => "ml-kem",
            Self::SlhDsa => "slh-dsa",
            Self::SshKeyExchange => "ssh-key-exchange",
            Self::TlsKeyEstablishment => "tls-key-establishment",
            Self::TlsSignature => "tls-signature",
        }
    }
}

/// Whether a protocol feature is enabled by default in the library's stock configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefaultState {
    /// Supported, but disabled unless explicitly configured.
    Off,
    /// Enabled by default, but not the first preference.
    Offered,
    /// Enabled by default and preferred first.
    Preferred,
}

impl DefaultState {
    /// Wire string written in `libraries.toml` and `readiness.schema.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Offered => "offered",
            Self::Preferred => "preferred",
        }
    }
}

/// One dated, sourced readiness claim for a library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    /// Capability category.
    pub feature: Feature,
    /// Registered `fx-core` algorithm ids, non-empty, sorted and unique.
    pub algorithms: Vec<AlgorithmId>,
    /// Earliest release where this claim holds (inclusive).
    pub from: String,
    /// Exclusive upper bound when a later release changes the default or scope.
    pub below: Option<String>,
    /// Default posture for protocol features, when established by the primary source.
    pub default: Option<DefaultState>,
    /// Build, provider, runtime or configuration condition stated by the primary source.
    pub condition: Option<String>,
    /// Non-empty, unique list of primary-source HTTPS URLs.
    pub sources: Vec<String>,
    /// Calendar date on which the primary sources were checked.
    pub checked: Date,
}

/// Error returned when parsing or validating a readiness database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessError {
    message: String,
}

impl ReadinessError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ReadinessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReadinessError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDb {
    library: Vec<RawLibrary>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLibrary {
    id: String,
    name: String,
    packages: Vec<String>,
    reviewed: String,
    reviewed_source: String,
    checked: Date,
    #[serde(default)]
    claim: Vec<RawClaim>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClaim {
    feature: Feature,
    algorithms: Vec<AlgorithmId>,
    from: String,
    #[serde(default)]
    below: Option<String>,
    #[serde(default)]
    default: Option<DefaultState>,
    #[serde(default)]
    condition: Option<String>,
    sources: Vec<String>,
    checked: Date,
}

impl ReadinessDb {
    /// Loads and validates the built-in `data/readiness/libraries.toml`.
    pub fn builtin() -> Result<Self, ReadinessError> {
        Self::parse_toml(BUILTIN_TOML)
    }

    /// Parses and validates a readiness database TOML document.
    pub fn parse_toml(src: &str) -> Result<Self, ReadinessError> {
        let raw: RawDb = toml::from_str(src).map_err(|e| ReadinessError::new(format!("TOML parse error: {e}")))?;
        if raw.library.is_empty() {
            return Err(ReadinessError::new(
                "readiness database must contain at least one [[library]]",
            ));
        }

        let mut libraries = Vec::with_capacity(raw.library.len());
        let mut seen_packages: BTreeSet<(Ecosystem, String)> = BTreeSet::new();
        let mut prev_id: Option<String> = None;

        for lib in raw.library {
            check_library_id(&lib.id)?;
            if let Some(prev) = &prev_id
                && lib.id <= *prev
            {
                return Err(ReadinessError::new(format!(
                    "library id {:?} is out of order or duplicate after {:?}",
                    lib.id, prev
                )));
            }
            check_text(&lib.name, "name", &lib.id)?;
            check_version(&lib.reviewed, "reviewed", &lib.id)?;
            check_https_url(&lib.reviewed_source, "reviewed_source", &lib.id)?;

            let mut packages = Vec::with_capacity(lib.packages.len());
            let mut prev_pkg: Option<String> = None;
            for pkg_raw in lib.packages {
                let parsed = PackageRef::parse(&pkg_raw)
                    .map_err(|e| ReadinessError::new(format!("library {:?}: {e}", lib.id)))?;
                if let Some(prev) = &prev_pkg
                    && pkg_raw <= *prev
                {
                    return Err(ReadinessError::new(format!(
                        "library {:?}: package {pkg_raw:?} is out of order or duplicate after {prev:?}",
                        lib.id
                    )));
                }
                let canonical_pkg = (
                    parsed.ecosystem,
                    if parsed.ecosystem == Ecosystem::Pypi {
                        pep503_normalize(&parsed.name)
                    } else {
                        parsed.name.clone()
                    },
                );
                if !seen_packages.insert(canonical_pkg) {
                    return Err(ReadinessError::new(format!(
                        "library {:?}: package {pkg_raw:?} is already claimed by another library",
                        lib.id
                    )));
                }
                prev_pkg = Some(pkg_raw);
                packages.push(parsed);
            }

            let mut claims = Vec::with_capacity(lib.claim.len());
            for (idx, c) in lib.claim.into_iter().enumerate() {
                let ctx = format!("library {:?} claim #{idx}", lib.id);
                if c.algorithms.is_empty() {
                    return Err(ReadinessError::new(format!("{ctx}: algorithms must not be empty")));
                }
                for pair in c.algorithms.windows(2) {
                    if pair[1].as_str() <= pair[0].as_str() {
                        return Err(ReadinessError::new(format!(
                            "{ctx}: algorithms must be sorted and unique ({:?} after {:?})",
                            pair[1].as_str(),
                            pair[0].as_str()
                        )));
                    }
                }
                check_version(&c.from, "from", &ctx)?;
                if let Some(below) = &c.below {
                    check_version(below, "below", &ctx)?;
                    if below == &c.from {
                        return Err(ReadinessError::new(format!(
                            "{ctx}: below ({below:?}) must differ from from ({:?})",
                            c.from
                        )));
                    }
                }
                if let Some(cond) = &c.condition {
                    check_text(cond, "condition", &ctx)?;
                }
                if c.sources.is_empty() {
                    return Err(ReadinessError::new(format!("{ctx}: sources must not be empty")));
                }
                let mut seen_urls: BTreeSet<&str> = BTreeSet::new();
                for url in &c.sources {
                    check_https_url(url, "sources", &ctx)?;
                    if !seen_urls.insert(url.as_str()) {
                        return Err(ReadinessError::new(format!("{ctx}: duplicate source URL {url:?}")));
                    }
                }
                claims.push(Claim {
                    feature: c.feature,
                    algorithms: c.algorithms,
                    from: c.from,
                    below: c.below,
                    default: c.default,
                    condition: c.condition,
                    sources: c.sources,
                    checked: c.checked,
                });
            }

            prev_id = Some(lib.id.clone());
            libraries.push(Library {
                id: lib.id,
                name: lib.name,
                packages,
                reviewed: lib.reviewed,
                reviewed_source: lib.reviewed_source,
                checked: lib.checked,
                claims,
            });
        }

        let lf = lf_view(src.as_bytes());
        let digest = Digest256::of(&lf);
        Ok(Self { libraries, digest })
    }

    /// Every library in the database, sorted by `id`.
    #[must_use]
    pub fn libraries(&self) -> &[Library] {
        &self.libraries
    }

    /// Looks up a library by its canonical `id`.
    #[must_use]
    pub fn by_id(&self, id: &str) -> Option<&Library> {
        let idx = self.libraries.binary_search_by(|lib| lib.id.as_str().cmp(id)).ok()?;
        self.libraries.get(idx)
    }

    /// Looks up the library owning `(ecosystem, package_name)`, if any.
    ///
    /// For [`Ecosystem::Pypi`], names are compared under PEP 503 normalization
    /// (runs of `-`, `_` and `.` collapsed to `-`, ASCII-lowercased).
    #[must_use]
    pub fn by_package(&self, ecosystem: Ecosystem, name: &str) -> Option<&Library> {
        if ecosystem == Ecosystem::Pypi {
            let want = pep503_normalize(name);
            return self.libraries.iter().find(|lib| {
                lib.packages
                    .iter()
                    .any(|p| p.ecosystem == Ecosystem::Pypi && pep503_normalize(&p.name) == want)
            });
        }
        self.libraries
            .iter()
            .find(|lib| lib.packages.iter().any(|p| p.ecosystem == ecosystem && p.name == name))
    }

    /// SHA-256 digest of the LF-normalized TOML bytes (ADR-0003 D5).
    #[must_use]
    pub const fn digest(&self) -> Digest256 {
        self.digest
    }
}

/// PEP 503 package name normalization: collapse runs of `-`, `_`, `.` into `-`
/// and lowercase ASCII letters (<https://peps.python.org/pep-0503/#normalized-names>).
fn pep503_normalize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_sep = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    out
}

fn check_library_id(id: &str) -> Result<(), ReadinessError> {
    let len = id.chars().count();
    if len == 0 || len > 64 {
        return Err(ReadinessError::new(format!(
            "library id {id:?} length {len} is outside 1..=64"
        )));
    }
    let valid = id
        .split('-')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    if !valid {
        return Err(ReadinessError::new(format!(
            "library id {id:?} must match ^[a-z0-9]+(-[a-z0-9]+)*$"
        )));
    }
    Ok(())
}

fn check_version(value: &str, field: &str, ctx: &str) -> Result<(), ReadinessError> {
    let len = value.chars().count();
    if len == 0 || len > 64 {
        return Err(ReadinessError::new(format!(
            "{ctx}: {field} {value:?} length {len} is outside 1..=64"
        )));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ReadinessError::new(format!(
            "{ctx}: {field} {value:?} contains whitespace or control characters"
        )));
    }
    Ok(())
}

fn check_text(value: &str, field: &str, ctx: &str) -> Result<(), ReadinessError> {
    let len = value.chars().count();
    if len == 0 || len > 512 || value.trim().is_empty() {
        return Err(ReadinessError::new(format!(
            "{ctx}: {field} {value:?} must be non-empty and at most 512 characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(ReadinessError::new(format!(
            "{ctx}: {field} {value:?} contains control characters"
        )));
    }
    Ok(())
}

fn check_https_url(url: &str, field: &str, ctx: &str) -> Result<(), ReadinessError> {
    let len = url.chars().count();
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(ReadinessError::new(format!(
            "{ctx}: {field} URL {url:?} must start with https://"
        )));
    };
    if len > 512 || rest.is_empty() || rest.starts_with('/') {
        return Err(ReadinessError::new(format!(
            "{ctx}: {field} URL {url:?} is missing a host or exceeds 512 characters"
        )));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ReadinessError::new(format!(
            "{ctx}: {field} URL {url:?} contains whitespace or control characters"
        )));
    }
    Ok(())
}
