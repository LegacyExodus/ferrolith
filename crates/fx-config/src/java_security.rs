//! OpenJDK `java.security` configuration extractor (`config-java-security`,
//! ARCHITECTURE §3, QUEUE B-03a), read from the file's bytes alone (ADR-0004).
//!
//! Primary sources (read 2026-12-20):
//! - `java.util.Properties.load(Reader)` / `load(InputStream)` specification
//!   (key/value separators `=`, `:`, whitespace; `#`/`!` comments; odd trailing
//!   `\` line continuations; `\t`, `\r`, `\n`, `\f`, `\uXXXX` escapes).
//! - OpenJDK `conf/security/java.security` and `sun.security.ssl`:
//!   - `jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms`,
//!     `jdk.jar.disabledAlgorithms`, `jdk.disabled.namedCurves`,
//!     `jdk.tls.legacyAlgorithms`: restriction/deprioritization policies.
//!     Disabled TLS/DTLS protocol versions emit `Setting::DisabledVersions`;
//!     disabled or legacy algorithms are NEVER emitted as `crypto-use` with a
//!     known algorithm. `include <property>` entries emit `config-indirection`.
//!   - `jdk.tls.namedGroups` (`sun.security.ssl.SupportedGroupsExtension`):
//!     comma-separated TLS named groups in preference order (optionally quoted).
//!     Note: in stock OpenJDK this is primarily read as a system property
//!     (`-Djdk.tls.namedGroups=...`), and is also read here when placed in a
//!     `java.security` or override properties file.
//!   - `jdk.tls.keyLimits` (`sun.security.ssl.KeyUpdate`): TLS 1.3 key-update
//!     thresholds (policy limit, listed as `unsupported-syntax`, not a cipher
//!     use).
//!   - `securerandom.drbg.config` (NIST SP 800-90Ar1 / OpenJDK `DrbgParameters`):
//!     `Hash_DRBG`, `HMAC_DRBG`, `CTR_DRBG` with explicit underlying hash or
//!     symmetric cipher.
//!   - `securerandom.strongAlgorithms`, `securerandom.source`: `SecureRandom`
//!     provider preference list (`SHA1PRNG` maps to `sha-1`; others listed with
//!     role `rng`) and entropy source URL.
//!   - `keystore.type`: default `KeyStore` format (`pkcs12`, `jks`, `bcfks`,
//!     etc., listed with context `x509-pki`).
//!   - `include` (JDK-8319332): external properties file inclusion, never
//!     followed (R11), listed as `config-indirection`.
//!
//! RHEL/Fedora FIPS `fips.*` prefixed variants are dispatched with the same
//! rules while preserving the full written key as `symbol`. Any unknown key is
//! listed as `unsupported-syntax`, never silently dropped.

use crate::common::{Draft, Use};
use crate::properties::{self, Property};
use crate::tls;
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, ProtocolVersion, Role, Setting,
    Symbol, UnresolvedReason, UsageContext,
};
use std::collections::BTreeSet;
use std::ops::Range;

/// OpenJDK `java.security` configuration extractor (`config-java-security`).
#[derive(Clone, Copy, Debug, Default)]
pub struct JavaSecurityConf;

/// Allowed suffixes after `java.security.` (refusing docs, source and binary
/// extensions, and `.conf`/`.cfg`/`.cnf` owned by other extractors).
const JAVA_SECURITY_SUFFIXES: &[&str] = &[
    ".properties",
    ".override",
    ".fips",
    ".in",
    ".default",
    ".example",
    ".dist",
    ".sample",
    ".template",
    ".bak",
    ".orig",
];

/// Keys unique to `java.security` that identify a `-Djava.security.properties`
/// override `.properties` file.
const IDENTIFYING_PREFIXES: &[&str] = &[
    "jdk.tls.",
    "jdk.certpath.",
    "jdk.jar.",
    "jdk.disabled.namedCurves",
    "securerandom.",
    "keystore.type",
    "security.provider.",
    "crypto.policy",
];

/// Operational `java.security` properties that state no cryptographic
/// algorithm or policy. Sorted and unique (checked by a unit test).
pub const NOT_ALGORITHMS: &[&str] = &[
    "com.sun.security.enableCRLDP",
    "jceks.key.serialFilter",
    "jdk.http.ntlm.transparentAuth",
    "jdk.includeInExceptions",
    "jdk.io.permissionsUseCanonicalPath",
    "jdk.jndi.ldap.object.factoriesFilter",
    "jdk.jndi.object.factoriesFilter",
    "jdk.jndi.rmi.object.factoriesFilter",
    "jdk.security.allowNonCaAnchor",
    "jdk.security.caDistrustPolicies",
    "jdk.serialFilter",
    "jdk.serialFilterFactory",
    "jdk.tls.acknowledgeCloseNotify",
    "jdk.tls.allowLegacyMasterSecret",
    "jdk.tls.allowLegacyResumption",
    "jdk.tls.allowUnsafeServerCertChange",
    "jdk.tls.alpnCharset",
    "jdk.tls.client.enableCAExtension",
    "jdk.tls.client.enableStatusRequestExtension",
    "jdk.tls.client.maxInboundCertificateChainLength",
    "jdk.tls.maxCertificateChainLength",
    "jdk.tls.maxHandshakeMessageSize",
    "jdk.tls.maxInboundCertificateChainLength",
    "jdk.tls.maxOutboundCertificateChainLength",
    "jdk.tls.rejectClientInitiatedRenegotiation",
    "jdk.tls.server.enableStatusRequestExtension",
    "jdk.tls.server.maxInboundCertificateChainLength",
    "jdk.tls.useExtendedMasterSecret",
    "jdk.xml.dsig.secureValidationPolicy",
    "keystore.type.compat",
    "login.configuration.provider",
    "networkaddress.cache.negative.ttl",
    "networkaddress.cache.stale.ttl",
    "networkaddress.cache.ttl",
    "package.access",
    "package.definition",
    "policy.allowSystemProperty",
    "policy.expandProperties",
    "policy.ignoreIdentityScope",
    "policy.provider",
    "security.overridePropertiesFile",
];

/// Operational property prefixes that state no cryptographic algorithm.
const NOT_ALGORITHM_PREFIXES: &[&str] = &[
    "com.sun.security.crl.",
    "com.sun.security.ocsp.",
    "jdk.tls.stapling.",
    "login.config.url.",
    "ocsp.",
    "policy.url.",
    "sun.rmi.",
];

fn is_not_algorithm(key: &str) -> bool {
    NOT_ALGORITHMS.binary_search(&key).is_ok() || NOT_ALGORITHM_PREFIXES.iter().any(|p| key.starts_with(p))
}

fn spend(budget: &mut u64) -> Result<(), ExtractError> {
    *budget = budget
        .checked_sub(1)
        .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
    Ok(())
}

fn safe_symbol(key: &str) -> &str {
    if Symbol::new(key).is_ok() { key } else { "unknown" }
}

fn has_java_security_property(raw: &[u8]) -> bool {
    let bytes = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let mut found_java_sec = false;
    let mut found_spring = false;
    for line in bytes.split(|&b| b == b'\n') {
        let trimmed = trim_prop_ws_bytes(line);
        if trimmed.is_empty() || matches!(trimmed[0], b'#' | b'!') {
            continue;
        }
        let Ok(s) = std::str::from_utf8(trimmed) else {
            continue;
        };
        let key_end = s.find(['=', ':', ' ', '\t', '\x0c', '\r']).unwrap_or(s.len());
        let key = &s[..key_end];
        let lower = key.to_ascii_lowercase();
        if lower.starts_with("server.ssl.") || lower.starts_with("spring.ssl.") {
            found_spring = true;
            break;
        }
        let bare = key.strip_prefix("fips.").unwrap_or(key);
        if IDENTIFYING_PREFIXES.iter().any(|p| bare.starts_with(p)) {
            found_java_sec = true;
        }
    }
    found_java_sec && !found_spring
}

fn trim_prop_ws_bytes(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if matches!(first, b' ' | b'\t' | 0x0c | b'\r') {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

/// Returns `(inner_slice, offset_into_value)` after stripping matching outer
/// ASCII double quotes around the trimmed value.
fn strip_outer_quotes(s: &str) -> (&str, usize) {
    let start = s.len() - s.trim_start().len();
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        (&trimmed[1..trimmed.len() - 1], start + 1)
    } else {
        (trimmed, start)
    }
}

/// Splits `s` on `,` into `(trimmed_part, range_within_orig_value)`.
fn comma_parts(s: &str, base: usize) -> Vec<(&str, Range<usize>)> {
    let mut out = Vec::new();
    let mut pos = 0;
    for part in s.split(',') {
        let part_start = pos;
        pos += part.len() + 1;
        let lead = part.len() - part.trim_start().len();
        let trimmed = part.trim();
        let start = base + part_start + lead;
        let end = start + trimmed.len();
        out.push((trimmed, start..end));
    }
    out
}

fn include_target(entry: &str) -> Option<&str> {
    let mut parts = entry.split_ascii_whitespace();
    let head = parts.next()?;
    let target = parts.next()?;
    (head.eq_ignore_ascii_case("include") && parts.next().is_none()).then_some(target)
}

fn non_empty_trimmed(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}

impl Extractor for JavaSecurityConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-java-security").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        2
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        if !file.is_text() {
            return false;
        }
        let base = file
            .path()
            .as_str()
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if base == "java.security" || base.ends_with(".java.security") {
            return true;
        }
        if let Some(rest) = base.strip_prefix("java.security")
            && JAVA_SECURITY_SUFFIXES.contains(&rest)
        {
            return true;
        }
        base.ends_with(".properties")
            && !base.starts_with("application")
            && !base.starts_with("bootstrap")
            && has_java_security_property(file.bytes())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let raw = sink.file().bytes();
        let mut budget = limits.max_nodes;
        let props = properties::parse(raw, limits, &mut budget)?;

        for prop in &props {
            emit_property(sink, prop, &mut budget)?;
        }
        Ok(())
    }
}

fn emit_property(sink: &mut FactSink<'_>, prop: &Property, budget: &mut u64) -> Result<(), ExtractError> {
    let full_key = prop.key.as_str();
    let key = full_key.strip_prefix("fips.").unwrap_or(full_key);

    if is_not_algorithm(key) {
        return Ok(());
    }

    let sym = safe_symbol(full_key);

    match key {
        "jdk.tls.disabledAlgorithms" => emit_tls_disabled(sink, prop, sym, budget),
        "jdk.certpath.disabledAlgorithms" => emit_disabled_policy(sink, prop, sym, Some(UsageContext::X509Pki), budget),
        "jdk.jar.disabledAlgorithms" => emit_disabled_policy(sink, prop, sym, Some(UsageContext::CodeSigning), budget),
        "jdk.disabled.namedCurves" | "jdk.tls.legacyAlgorithms" => {
            emit_disabled_policy(sink, prop, sym, Some(UsageContext::Tls), budget)
        }
        "jdk.sasl.disabledMechanisms" | "jdk.security.legacyAlgorithms" => {
            emit_disabled_policy(sink, prop, sym, None, budget)
        }
        "jdk.tls.namedGroups" => emit_named_groups(sink, prop, sym, budget),
        "jdk.tls.keyLimits" => emit_key_limits(sink, prop, sym, budget),
        "jdk.tls.ephemeralDHKeySize" => emit_ephemeral_dh_size(sink, prop, sym),
        "jdk.tls.client.protocols" | "jdk.tls.server.protocols" => emit_tls_protocols(sink, prop, sym, budget),
        "securerandom.drbg.config" => emit_drbg_config(sink, prop, sym, budget),
        "securerandom.strongAlgorithms" => emit_strong_algorithms(sink, prop, sym, budget),
        k if k.starts_with("securerandom.") => {
            let d = Draft::new_unscoped("java-security", sym, prop.entry_range.clone());
            d.listed_in_role(
                sink,
                &prop.value_range,
                Role::Rng,
                UnresolvedReason::UnsupportedSyntax,
                non_empty_trimmed(&prop.value),
            )
        }
        "keystore.type" => {
            let d = Draft::new_in(UsageContext::X509Pki, "java-security", sym, prop.entry_range.clone());
            d.listed(
                sink,
                &prop.value_range,
                UnresolvedReason::UnsupportedSyntax,
                non_empty_trimmed(&prop.value),
            )
        }
        "include" => {
            let d = Draft::new_unscoped("java-security", sym, prop.entry_range.clone());
            d.listed(
                sink,
                &prop.value_range,
                UnresolvedReason::ConfigIndirection,
                non_empty_trimmed(&prop.value),
            )
        }
        _ => {
            let d = draft_for_other_key(key, sym, prop.entry_range.clone());
            d.listed(
                sink,
                &prop.value_range,
                UnresolvedReason::UnsupportedSyntax,
                non_empty_trimmed(&prop.value),
            )
        }
    }
}

fn draft_for_other_key<'a>(key: &str, sym: &'a str, directive: Range<usize>) -> Draft<'a> {
    if key.starts_with("jdk.tls.") || key.starts_with("ssl.") {
        Draft::new_in(UsageContext::Tls, "java-security", sym, directive)
    } else if key.starts_with("jdk.certpath.") || key.starts_with("cert.") || key.starts_with("keystore.") {
        Draft::new_in(UsageContext::X509Pki, "java-security", sym, directive)
    } else if key.starts_with("jdk.jar.") {
        Draft::new_in(UsageContext::CodeSigning, "java-security", sym, directive)
    } else {
        Draft::new_unscoped("java-security", sym, directive)
    }
}

/// `jdk.tls.disabledAlgorithms`: emits `Setting::DisabledVersions` for
/// unconditionally disabled TLS/DTLS protocol versions and `config-indirection`
/// for `include <prop>` entries. Never emits a disabled algorithm as a use.
fn emit_tls_disabled(
    sink: &mut FactSink<'_>,
    prop: &Property,
    sym: &str,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new_in(UsageContext::Tls, "java-security", sym, prop.entry_range.clone());
    let (inner, base) = strip_outer_quotes(&prop.value);
    let parts = comma_parts(inner, base);

    let mut versions: Vec<ProtocolVersion> = Vec::new();
    let mut includes: Vec<(&str, Range<usize>)> = Vec::new();
    let mut first_part = true;

    for (entry, sub) in parts {
        if !first_part {
            spend(budget)?;
        }
        first_part = false;
        if entry.is_empty() {
            continue;
        }
        if let Some(target) = include_target(entry) {
            includes.push((target, prop.value_subrange(&sub)));
        } else if let Some(v) = tls::version(entry)
            && !versions.contains(&v)
        {
            versions.push(v);
        }
    }

    let mut emitted = false;
    if !versions.is_empty() {
        d.setting(sink, &prop.value_range, Setting::DisabledVersions, versions, &[])?;
        emitted = true;
    }
    for (inc, at) in includes {
        d.listed(sink, &at, UnresolvedReason::ConfigIndirection, Some(inc))?;
        emitted = true;
    }
    if !emitted {
        d.listed(sink, &prop.value_range, UnresolvedReason::UnsupportedSyntax, None)?;
    }
    Ok(())
}

/// Disabled/legacy policy lists (`jdk.certpath.disabledAlgorithms`,
/// `jdk.jar.disabledAlgorithms`, `jdk.disabled.namedCurves`,
/// `jdk.tls.legacyAlgorithms`): never emit any disabled/legacy algorithm as a
/// use; emit `config-indirection` for `include <prop>` or one
/// `unsupported-syntax` fact for the policy directive.
fn emit_disabled_policy(
    sink: &mut FactSink<'_>,
    prop: &Property,
    sym: &str,
    ctx: Option<UsageContext>,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = match ctx {
        Some(c) => Draft::new_in(c, "java-security", sym, prop.entry_range.clone()),
        None => Draft::new_unscoped("java-security", sym, prop.entry_range.clone()),
    };
    let (inner, base) = strip_outer_quotes(&prop.value);
    let parts = comma_parts(inner, base);

    let mut includes: Vec<(&str, Range<usize>)> = Vec::new();
    let mut first_part = true;
    for (entry, sub) in parts {
        if !first_part {
            spend(budget)?;
        }
        first_part = false;
        if let Some(target) = include_target(entry) {
            includes.push((target, prop.value_subrange(&sub)));
        }
    }
    if includes.is_empty() {
        d.listed(sink, &prop.value_range, UnresolvedReason::UnsupportedSyntax, None)?;
    } else {
        for (inc, at) in includes {
            d.listed(sink, &at, UnresolvedReason::ConfigIndirection, Some(inc))?;
        }
    }
    Ok(())
}

/// `jdk.tls.namedGroups`: enabled TLS key-exchange named groups in preference
/// order (1-based `position`). Unknown names stay in the list as unresolved
/// `key-establishment` members so `tls-pq-off` sees the list is open.
fn emit_named_groups(
    sink: &mut FactSink<'_>,
    prop: &Property,
    sym: &str,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new_in(UsageContext::Tls, "java-security", sym, prop.entry_range.clone());
    let (inner, base) = strip_outer_quotes(&prop.value);
    let parts = comma_parts(inner, base);

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut position: u64 = 0;
    let mut first_part = true;

    for (entry, sub) in parts {
        if !first_part {
            spend(budget)?;
        }
        first_part = false;
        if entry.is_empty() {
            continue;
        }
        if !seen.insert(entry.to_ascii_lowercase()) {
            continue;
        }
        position = position.saturating_add(1);
        let at = prop.value_subrange(&sub);
        match tls::group_id(entry) {
            Some(id) => d.used(
                sink,
                &at,
                &Use {
                    id,
                    role: Role::KeyEstablishment,
                    name: entry,
                    position: Some(position),
                    tuple: None,
                    mode: None,
                    key_bits: tls::group_bits(entry),
                },
            )?,
            None => d.member(
                sink,
                &at,
                UnresolvedReason::UnsupportedSyntax,
                entry,
                Some(position),
                None,
            )?,
        }
    }

    if position == 0 {
        d.listed(sink, &prop.value_range, UnresolvedReason::UnsupportedSyntax, None)?;
    }
    Ok(())
}

/// `jdk.tls.keyLimits`: TLS 1.3 KeyUpdate thresholds (policy limit, not a
/// cipher enablement), listed as `unsupported-syntax`.
fn emit_key_limits(sink: &mut FactSink<'_>, prop: &Property, sym: &str, budget: &mut u64) -> Result<(), ExtractError> {
    let d = Draft::new_in(UsageContext::Tls, "java-security", sym, prop.entry_range.clone());
    let (inner, base) = strip_outer_quotes(&prop.value);
    let parts = comma_parts(inner, base);
    for (idx, _) in parts.iter().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
    }
    d.listed(
        sink,
        &prop.value_range,
        UnresolvedReason::UnsupportedSyntax,
        non_empty_trimmed(&prop.value),
    )
}

/// `jdk.tls.ephemeralDHKeySize`: an explicit bit length (`1024`..=`8192`) emits
/// `dh` with `key-bits`; symbolic modes (`matched`, `legacy`) or invalid values
/// are listed.
fn emit_ephemeral_dh_size(sink: &mut FactSink<'_>, prop: &Property, sym: &str) -> Result<(), ExtractError> {
    let d = Draft::new_in(UsageContext::Tls, "java-security", sym, prop.entry_range.clone());
    let trimmed = prop.value.trim();
    if !trimmed.is_empty()
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(bits) = trimmed.parse::<u64>()
        && bits > 0
    {
        return d.used_single_params(
            sink,
            &prop.value_range,
            "dh",
            Role::KeyEstablishment,
            trimmed,
            None,
            Some(bits),
        );
    }
    d.listed(
        sink,
        &prop.value_range,
        UnresolvedReason::UnsupportedSyntax,
        non_empty_trimmed(&prop.value),
    )
}

/// `jdk.tls.client.protocols` / `jdk.tls.server.protocols`: comma-separated
/// enabled TLS/DTLS protocol versions.
fn emit_tls_protocols(
    sink: &mut FactSink<'_>,
    prop: &Property,
    sym: &str,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new_in(UsageContext::Tls, "java-security", sym, prop.entry_range.clone());
    let (inner, base) = strip_outer_quotes(&prop.value);
    let parts = comma_parts(inner, base);
    let mut versions = Vec::new();
    let mut ok = true;
    for (idx, (entry, _)) in parts.iter().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
        if entry.is_empty() {
            continue;
        }
        match tls::version(entry) {
            Some(v) => {
                if !versions.contains(&v) {
                    versions.push(v);
                }
            }
            None => ok = false,
        }
    }
    if ok && !versions.is_empty() {
        d.setting(sink, &prop.value_range, Setting::Versions, versions, &[])
    } else {
        d.listed(
            sink,
            &prop.value_range,
            UnresolvedReason::UnsupportedSyntax,
            non_empty_trimmed(&prop.value),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DrbgMech {
    Hash,
    Hmac,
    Ctr,
}

fn drbg_hash_id(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "sha-1" | "sha1" => "sha-1",
        "sha-224" | "sha224" => "sha-224",
        "sha-256" | "sha256" => "sha-256",
        "sha-384" | "sha384" => "sha-384",
        "sha-512" | "sha512" => "sha-512",
        "sha-512/224" | "sha512/224" => "sha-512/224",
        "sha-512/256" | "sha512/256" => "sha-512/256",
        _ => return None,
    })
}

fn drbg_cipher_id(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "aes-128" | "aes128" => "aes-128",
        "aes-192" | "aes192" => "aes-192",
        "aes-256" | "aes256" => "aes-256",
        "3keytdea" => "3des",
        _ => return None,
    })
}

/// `securerandom.drbg.config`: NIST SP 800-90Ar1 DRBG mechanism and underlying
/// hash or symmetric cipher.
fn emit_drbg_config(sink: &mut FactSink<'_>, prop: &Property, sym: &str, budget: &mut u64) -> Result<(), ExtractError> {
    let d = Draft::new_unscoped("java-security", sym, prop.entry_range.clone());
    let (inner, base) = strip_outer_quotes(&prop.value);
    let parts = comma_parts(inner, base);

    let mut mech: Option<(DrbgMech, &str, Range<usize>)> = None;
    let mut hash: Option<(&'static str, &str, Range<usize>)> = None;
    let mut cipher: Option<(&'static str, &str, Range<usize>)> = None;
    let mut unknown: Vec<(&str, Range<usize>)> = Vec::new();
    let mut conflict = false;

    for (idx, (entry, sub)) in parts.iter().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
        if entry.is_empty() {
            continue;
        }
        let lower = entry.to_ascii_lowercase();
        let at = prop.value_subrange(sub);
        match lower.as_str() {
            "hash_drbg" => {
                if mech.is_some() {
                    conflict = true;
                }
                mech = Some((DrbgMech::Hash, *entry, at));
            }
            "hmac_drbg" => {
                if mech.is_some() {
                    conflict = true;
                }
                mech = Some((DrbgMech::Hmac, *entry, at));
            }
            "ctr_drbg" => {
                if mech.is_some() {
                    conflict = true;
                }
                mech = Some((DrbgMech::Ctr, *entry, at));
            }
            "112" | "128" | "192" | "256" | "pr_and_reseed" | "reseed_only" | "none" | "use_df" | "no_df" => {}
            _ => {
                if let Some(h) = drbg_hash_id(entry) {
                    if hash.is_some() {
                        conflict = true;
                    }
                    hash = Some((h, *entry, at));
                } else if let Some(c) = drbg_cipher_id(entry) {
                    if cipher.is_some() {
                        conflict = true;
                    }
                    cipher = Some((c, *entry, at));
                } else {
                    unknown.push((*entry, at));
                }
            }
        }
    }

    // Check mechanism/algorithm compatibility per OpenJDK DrbgParameters.
    if (hash.is_some() && cipher.is_some())
        || (matches!(mech, Some((DrbgMech::Ctr, ..))) && hash.is_some())
        || (matches!(mech, Some((DrbgMech::Hash | DrbgMech::Hmac, ..))) && cipher.is_some())
    {
        conflict = true;
    }

    if conflict {
        return d.listed_in_role(
            sink,
            &prop.value_range,
            Role::Rng,
            UnresolvedReason::UnsupportedSyntax,
            non_empty_trimmed(&prop.value),
        );
    }

    let mut emitted = false;
    if let Some((DrbgMech::Hmac, mech_name, mech_at)) = &mech {
        d.used_single(sink, mech_at, "hmac", Role::Mac, mech_name)?;
        emitted = true;
    }
    if let Some((h_id, h_name, h_at)) = &hash {
        d.used_single(sink, h_at, h_id, Role::Hash, h_name)?;
        emitted = true;
    }
    if let Some((c_id, c_name, c_at)) = &cipher {
        d.used_single_params(sink, c_at, c_id, Role::SymmetricEncryption, c_name, Some("ctr"), None)?;
        emitted = true;
    }
    for (u_name, u_at) in unknown {
        d.listed_in_role(
            sink,
            &u_at,
            Role::Rng,
            UnresolvedReason::UnsupportedSyntax,
            Some(u_name),
        )?;
        emitted = true;
    }
    if !emitted {
        d.listed_in_role(
            sink,
            &prop.value_range,
            Role::Rng,
            UnresolvedReason::UnsupportedSyntax,
            non_empty_trimmed(&prop.value),
        )?;
    }
    Ok(())
}

/// `securerandom.strongAlgorithms`: comma-separated `<algorithm>[:<provider>]`
/// list in preference order. `SHA1PRNG` emits `sha-1` (`Role::Hash`); other
/// RNG algorithms (`NativePRNGBlocking`, `DRBG`, `PKCS11`, `Windows-PRNG`) are
/// listed in place with `Role::Rng`.
fn emit_strong_algorithms(
    sink: &mut FactSink<'_>,
    prop: &Property,
    sym: &str,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new_unscoped("java-security", sym, prop.entry_range.clone());
    let (inner, base) = strip_outer_quotes(&prop.value);
    let parts = comma_parts(inner, base);

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut position: u64 = 0;

    for (idx, (entry, sub)) in parts.iter().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
        if entry.is_empty() {
            continue;
        }
        if !seen.insert(entry.to_ascii_lowercase()) {
            continue;
        }
        position = position.saturating_add(1);
        let at = prop.value_subrange(sub);
        let alg_part = entry.split(':').next().unwrap_or("").trim();
        if alg_part.eq_ignore_ascii_case("sha1prng") {
            d.used(
                sink,
                &at,
                &Use {
                    id: "sha-1",
                    role: Role::Hash,
                    name: entry,
                    position: Some(position),
                    tuple: None,
                    mode: None,
                    key_bits: None,
                },
            )?;
        } else {
            d.member_in_role(
                sink,
                &at,
                Role::Rng,
                UnresolvedReason::UnsupportedSyntax,
                entry,
                Some(position),
                None,
            )?;
        }
    }

    if position == 0 {
        d.listed_in_role(
            sink,
            &prop.value_range,
            Role::Rng,
            UnresolvedReason::UnsupportedSyntax,
            None,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fx_core::{Fact, PathClass, Payload, RelPath};

    const LIMITS: Limits = Limits {
        max_bytes: 1 << 20,
        max_depth: 64,
        max_nodes: 100_000,
    };

    fn extract_file(path: &str, raw: &[u8]) -> Result<Vec<Fact>, ExtractError> {
        let rel = RelPath::new(path).expect("valid path");
        let file = FileInput::text(&rel, PathClass::Prod, raw);
        assert!(JavaSecurityConf.accepts(&file), "{path} should be accepted");
        let mut sink = FactSink::new(&file);
        JavaSecurityConf.extract(&mut sink, &LIMITS)?;
        Ok(sink.finish()?)
    }

    #[test]
    fn not_algorithms_table_is_sorted_and_unique() {
        assert!(
            NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]),
            "NOT_ALGORITHMS must be sorted and unique"
        );
        assert!(
            NOT_ALGORITHM_PREFIXES.windows(2).all(|w| w[0] < w[1]),
            "NOT_ALGORITHM_PREFIXES must be sorted and unique"
        );
    }

    #[test]
    fn disabled_algorithms_never_emit_known_crypto_use() {
        let raw = b"jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, MD5withRSA, DES, 3DES_EDE_CBC, RSA keySize < 2048\n\
jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1, RSA keySize < 2048\n\
jdk.jar.disabledAlgorithms=MD2, MD5, DSA keySize < 1024\n\
jdk.tls.legacyAlgorithms=RC4_128, DES_CBC, 3DES_EDE_CBC, NULL, anon\n\
jdk.disabled.namedCurves=secp112r1, secp160r1, sect163k1\n";
        let facts = extract_file("java.security", raw).expect("extracts");
        for f in &facts {
            if let Payload::CryptoUse(c) = &f.payload {
                assert!(
                    c.algorithm.value.is_none(),
                    "disabled/legacy policy must never emit a known algorithm: {f:?}"
                );
            }
        }
        assert!(facts.iter().any(|f| matches!(
            &f.payload,
            Payload::ProtocolSetting(s)
                if s.setting == Setting::DisabledVersions
                    && s.versions == [ProtocolVersion::Ssl3, ProtocolVersion::Tls10]
        )));
    }

    #[test]
    fn fips_prefixed_properties_preserve_symbol_and_dispatch() {
        let raw = b"fips.jdk.tls.namedGroups=\"X25519MLKEM768, secp384r1\"\nfips.keystore.type=PKCS11\n";
        let facts = extract_file("fips.java.security", raw).expect("extracts");
        assert_eq!(facts.len(), 3);
        let Payload::CryptoUse(c0) = &facts[0].payload else {
            panic!("expected crypto-use");
        };
        assert_eq!(c0.algorithm.value.as_ref().map(|a| a.as_str()), Some("x25519mlkem768"));
        assert_eq!(c0.symbol.as_ref().map(|s| s.as_str()), Some("fips.jdk.tls.namedGroups"));
        let Payload::CryptoUse(c2) = &facts[2].payload else {
            panic!("expected crypto-use");
        };
        assert_eq!(c2.symbol.as_ref().map(|s| s.as_str()), Some("fips.keystore.type"));
    }

    #[test]
    fn drbg_incompatible_combo_is_listed_not_fabricated() {
        let raw = b"securerandom.drbg.config=CTR_DRBG,SHA-256,128,none\n";
        let facts = extract_file("java.security", raw).expect("extracts");
        assert_eq!(facts.len(), 1);
        let Payload::CryptoUse(c) = &facts[0].payload else {
            panic!("expected crypto-use");
        };
        assert!(c.algorithm.value.is_none());
        assert_eq!(c.role.value, Some(Role::Rng));
    }

    #[test]
    fn ephemeral_dh_key_size_and_tls_protocols() {
        let raw = b"jdk.tls.ephemeralDHKeySize=2048\njdk.tls.client.protocols=TLSv1.2, TLSv1.3\n";
        let facts = extract_file("java.security", raw).expect("extracts");
        assert_eq!(facts.len(), 2);
        let Payload::CryptoUse(c) = &facts[0].payload else {
            panic!("expected crypto-use");
        };
        assert_eq!(c.algorithm.value.as_ref().map(|a| a.as_str()), Some("dh"));
        let Payload::ProtocolSetting(s) = &facts[1].payload else {
            panic!("expected protocol-setting");
        };
        assert_eq!(s.setting, Setting::Versions);
        assert_eq!(s.versions, [ProtocolVersion::Tls12, ProtocolVersion::Tls13]);
    }
}
