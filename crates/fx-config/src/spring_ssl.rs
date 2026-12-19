//! Spring Boot TLS configuration extractor (`config-spring-ssl`, ARCHITECTURE
//! §3, QUEUE B-03b), read from `.properties` and `.yml`/`.yaml` files alone
//! (ADR-0004).
//!
//! Primary sources, read 2026-12-20 at Spring Boot commit
//! `95d5c2990298404e74842a485a9062541c86a712` (corpus
//! `github-spring-projects-spring-boot`):
//! - `server.ssl.*` and `management.server.ssl.*` schema:
//!   `module/spring-boot-web-server/src/main/java/org/springframework/boot/web/server/Ssl.java:25-462`.
//! - `spring.ssl.bundle.{jks,pem}.<name>.*` schema:
//!   `core/spring-boot-autoconfigure/src/main/java/org/springframework/boot/autoconfigure/ssl/SslProperties.java:20-96`,
//!   `SslBundleProperties.java:21-127`, `JksSslBundleProperties.java:19-98`,
//!   `PemSslBundleProperties.java:20-112`, `PropertiesSslBundle.java:37-181`.
//! - Relaxed binding (dots separate elements; within each element ASCII case,
//!   `-` and `_` are ignored; `[...]` denotes indexed/map elements):
//!   `core/spring-boot/src/main/java/org/springframework/boot/context/properties/source/ConfigurationPropertyName.java:22-45`.
//! - Multi-document profiles: YAML `---` and `.properties` `#---` / `!---`
//!   (`OriginTrackedPropertiesLoader`).
//! - JSSE `SSLContext.getInstance(protocol)` semantics: a specific version
//!   (`TLSv1.2`, `TLSv1.3`, `TLSv1.1`, `TLSv1`, `SSLv3`, `DTLSv1.2`, `DTLSv1.0`)
//!   sets the context ceiling (`Setting::MaxVersion`), while generic family
//!   names (`TLS`, `SSL`, `DTLS`) defer to JVM defaults (`config-indirection`).
//!
//! Every unknown key under `server.ssl.*`, `management.server.ssl.*` or
//! `spring.ssl.bundle.*` and every `${...}` placeholder is listed, never
//! silently dropped.

use crate::common::{Draft, Use};
use crate::properties::{self, Property};
use crate::tls;
use crate::yaml::{self, Kind, Node};
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, ProtocolVersion, Role, Setting,
    Symbol, UnresolvedReason, UsageContext,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Spring Boot TLS configuration extractor (`config-spring-ssl`).
#[derive(Clone, Copy, Debug, Default)]
pub struct SpringBootSslConf;

/// Operational keys under `server.ssl.*` / `management.server.ssl.*` (relaxed
/// normalized form) that state no algorithm, protocol version, or store format.
/// Sorted and unique (checked by a unit test).
pub const SERVER_SSL_NOT_ALGORITHMS: &[&str] = &[
    "bundle",
    "certificate",
    "certificateprivatekey",
    "clientauth",
    "enabled",
    "keyalias",
    "keypassword",
    "keystore",
    "keystorepassword",
    "servernamebundles",
    "trustcertificate",
    "trustcertificateprivatekey",
    "truststore",
    "truststorepassword",
];

/// Operational leaf keys under `spring.ssl.bundle.{jks,pem}.<name>.{keystore,truststore}.*`
/// (relaxed normalized form). Sorted and unique (checked by a unit test).
pub const BUNDLE_STORE_NOT_ALGORITHMS: &[&str] = &[
    "certificate",
    "location",
    "password",
    "privatekey",
    "privatekeypassword",
    "verifykeys",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileKind {
    Properties,
    Yaml,
}

fn file_kind(path: &str) -> Option<FileKind> {
    let base = path.rsplit('/').next()?.to_ascii_lowercase();
    let (stem, kind) = if let Some(s) = base.strip_suffix(".properties") {
        (s, FileKind::Properties)
    } else if let Some(s) = base.strip_suffix(".yml") {
        (s, FileKind::Yaml)
    } else {
        (base.strip_suffix(".yaml")?, FileKind::Yaml)
    };
    let is_spring_name = stem == "application"
        || stem.starts_with("application-")
        || stem == "bootstrap"
        || stem.starts_with("bootstrap-");
    is_spring_name.then_some(kind)
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.iter().zip(needle_lower).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

/// Refuses YAML files that look like Kubernetes manifests (`apiVersion:` and
/// `kind:` at column 0) so `B-03c` owns them exclusively.
fn looks_like_k8s_yaml(raw: &[u8]) -> bool {
    let bytes = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let mut has_api_version = false;
    let mut has_kind = false;
    for line in bytes.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"apiVersion:") {
            has_api_version = true;
        } else if line.starts_with(b"kind:") {
            has_kind = true;
        }
        if has_api_version && has_kind {
            return true;
        }
    }
    false
}

/// Spring Boot relaxed element normalization: lowercase ASCII, drop `-` and `_`.
pub(crate) fn relax(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '-' && c != '_' {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

#[derive(Clone, Debug)]
struct Segment {
    raw: String,
    norm: String,
    index: Option<usize>,
}

/// Splits a dotted/bracketed Spring property key (e.g.
/// `spring.ssl.bundle.jks[my.bundle].options.enabledProtocols[0]`) into
/// segments.
fn split_segments(key: &str) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    let bytes = key.as_bytes();
    let mut i = 0;
    let mut cur = String::new();
    let mut in_bracket = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_bracket {
            if b == b']' {
                in_bracket = false;
                if !cur.is_empty() {
                    if cur.bytes().all(|c| c.is_ascii_digit())
                        && let Ok(idx) = cur.parse::<usize>()
                        && let Some(prev) = out.last_mut()
                        && prev.index.is_none()
                    {
                        prev.index = Some(idx);
                    } else {
                        let norm = relax(&cur);
                        out.push(Segment {
                            raw: std::mem::take(&mut cur),
                            norm,
                            index: None,
                        });
                    }
                    cur.clear();
                }
            } else {
                cur.push(char::from(b));
            }
            i += 1;
            continue;
        }
        match b {
            b'.' => {
                if !cur.is_empty() {
                    let norm = relax(&cur);
                    out.push(Segment {
                        raw: std::mem::take(&mut cur),
                        norm,
                        index: None,
                    });
                }
                i += 1;
            }
            b'[' => {
                if !cur.is_empty() {
                    let norm = relax(&cur);
                    out.push(Segment {
                        raw: std::mem::take(&mut cur),
                        norm,
                        index: None,
                    });
                }
                in_bracket = true;
                i += 1;
            }
            _ => {
                // Advance one UTF-8 char cleanly.
                let ch = key[i..].chars().next().unwrap_or(char::REPLACEMENT_CHARACTER);
                cur.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    if !cur.is_empty() {
        let norm = relax(&cur);
        out.push(Segment {
            raw: cur,
            norm,
            index: None,
        });
    }
    out
}

fn spend(budget: &mut u64) -> Result<(), ExtractError> {
    *budget = budget
        .checked_sub(1)
        .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
    Ok(())
}

fn safe_symbol(sym: &str) -> &str {
    if Symbol::new(sym).is_ok() { sym } else { "unknown" }
}

fn non_empty_trimmed(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}

fn has_placeholder(s: &str) -> bool {
    s.contains("${")
}

/// One scalar value item with its exact file byte range.
#[derive(Clone, Debug)]
struct ValItem {
    text: String,
    range: Range<usize>,
}

/// What an SSL property path resolves to in Spring Boot's schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Protocol,
    EnabledProtocols,
    Ciphers,
    StoreMeta,
    Operational,
    Unknown,
}

fn classify(segs: &[Segment]) -> Option<Target> {
    let norms: Vec<&str> = segs.iter().map(|s| s.norm.as_str()).collect();
    let rest = if norms.len() >= 3 && norms[0] == "server" && norms[1] == "ssl" {
        &norms[2..]
    } else if norms.len() >= 4 && norms[0] == "management" && norms[1] == "server" && norms[2] == "ssl" {
        &norms[3..]
    } else if norms.len() >= 4 && norms[0] == "spring" && norms[1] == "ssl" && norms[2] == "bundle" {
        return Some(classify_bundle(&norms[3..]));
    } else {
        return None;
    };

    Some(match rest {
        ["protocol"] => Target::Protocol,
        ["enabledprotocols"] => Target::EnabledProtocols,
        ["ciphers"] => Target::Ciphers,
        ["keystoretype" | "truststoretype" | "keystoreprovider" | "truststoreprovider"] => Target::StoreMeta,
        [first, ..] if *first == "servernamebundles" => Target::Operational,
        [single] if SERVER_SSL_NOT_ALGORITHMS.binary_search(single).is_ok() => Target::Operational,
        _ => Target::Unknown,
    })
}

fn classify_bundle(rest: &[&str]) -> Target {
    if rest.first() == Some(&"watch") {
        return Target::Operational;
    }
    if rest.len() < 3 || !matches!(rest[0], "jks" | "pem") {
        return Target::Unknown;
    }
    match &rest[2..] {
        ["protocol"] => Target::Protocol,
        ["options", "enabledprotocols"] => Target::EnabledProtocols,
        ["options", "ciphers"] => Target::Ciphers,
        ["keystore" | "truststore", "type" | "provider"] => Target::StoreMeta,
        ["reloadonupdate"] => Target::Operational,
        ["key", "password" | "alias"] => Target::Operational,
        ["keystore" | "truststore", leaf] if BUNDLE_STORE_NOT_ALGORITHMS.binary_search(leaf).is_ok() => {
            Target::Operational
        }
        _ => Target::Unknown,
    }
}

fn base_symbol(segs: &[Segment]) -> String {
    segs.iter().map(|s| s.raw.as_str()).collect::<Vec<_>>().join(".")
}

fn norm_key(segs: &[Segment]) -> String {
    segs.iter().map(|s| s.norm.as_str()).collect::<Vec<_>>().join(".")
}

impl Extractor for SpringBootSslConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-spring-ssl").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        2
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        if !file.is_text() {
            return false;
        }
        let Some(kind) = file_kind(file.path().as_str()) else {
            return false;
        };
        let raw = file.bytes();
        if !contains_ascii_ci(raw, b"ssl") {
            return false;
        }
        if kind == FileKind::Yaml && looks_like_k8s_yaml(raw) {
            return false;
        }
        true
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let Some(kind) = file_kind(sink.file().path().as_str()) else {
            return Ok(());
        };
        let raw = sink.file().bytes();
        let mut budget = limits.max_nodes;
        match kind {
            FileKind::Properties => extract_properties(sink, raw, limits, &mut budget),
            FileKind::Yaml => extract_yaml(sink, raw, limits, &mut budget),
        }
    }
}

/// Groups indexed `.properties` entries (`enabledProtocols[0]`, `[1]`) within
/// one profile document.
struct IndexedGroup {
    target: Target,
    symbol: String,
    directive: Range<usize>,
    items: BTreeMap<usize, ValItem>,
}

fn extract_properties(
    sink: &mut FactSink<'_>,
    raw: &[u8],
    limits: &Limits,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let docs = properties::parse_documents(raw, limits, budget)?;
    for doc in &docs {
        let mut indexed: BTreeMap<String, IndexedGroup> = BTreeMap::new();
        let mut indexed_order: Vec<String> = Vec::new();

        for prop in doc {
            let segs = split_segments(&prop.key);
            let Some(target) = classify(&segs) else {
                continue;
            };
            if target == Target::Operational {
                continue;
            }
            if matches!(target, Target::EnabledProtocols | Target::Ciphers)
                && let Some(idx) = segs.last().and_then(|s| s.index)
            {
                let nk = norm_key(&segs);
                let group = indexed.entry(nk.clone()).or_insert_with(|| {
                    indexed_order.push(nk);
                    IndexedGroup {
                        target,
                        symbol: base_symbol(&segs),
                        directive: prop.entry_range.clone(),
                        items: BTreeMap::new(),
                    }
                });
                group.items.insert(
                    idx,
                    ValItem {
                        text: prop.value.clone(),
                        range: prop.value_range.clone(),
                    },
                );
                continue;
            }
            let sym = safe_symbol(&prop.key);
            emit_prop_target(sink, target, sym, prop, budget)?;
        }

        for nk in indexed_order {
            if let Some(g) = indexed.remove(&nk) {
                let sym = safe_symbol(&g.symbol);
                let items: Vec<ValItem> = g.items.into_values().collect();
                match g.target {
                    Target::EnabledProtocols => emit_enabled_protocols(sink, sym, &g.directive, &items, budget)?,
                    Target::Ciphers => emit_ciphers(sink, sym, &g.directive, &items, budget)?,
                    Target::Protocol | Target::StoreMeta | Target::Operational | Target::Unknown => {}
                }
            }
        }
    }
    Ok(())
}

fn split_comma_prop(prop: &Property) -> Vec<ValItem> {
    let mut out = Vec::new();
    let mut pos = 0;
    for part in prop.value.split(',') {
        let part_start = pos;
        pos += part.len() + 1;
        let lead = part.len() - part.trim_start().len();
        let trimmed = part.trim();
        let sub = (part_start + lead)..(part_start + lead + trimmed.len());
        out.push(ValItem {
            text: trimmed.to_owned(),
            range: prop.value_subrange(&sub),
        });
    }
    out
}

fn emit_prop_target(
    sink: &mut FactSink<'_>,
    target: Target,
    sym: &str,
    prop: &Property,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    match target {
        Target::Protocol => emit_protocol(sink, sym, &prop.entry_range, &prop.value, &prop.value_range),
        Target::EnabledProtocols => {
            let items = split_comma_prop(prop);
            emit_enabled_protocols(sink, sym, &prop.entry_range, &items, budget)
        }
        Target::Ciphers => {
            let items = split_comma_prop(prop);
            emit_ciphers(sink, sym, &prop.entry_range, &items, budget)
        }
        Target::StoreMeta => emit_store_meta(sink, sym, &prop.entry_range, &prop.value, &prop.value_range),
        Target::Unknown => emit_unknown(sink, sym, &prop.entry_range, &prop.value, &prop.value_range),
        Target::Operational => Ok(()),
    }
}

fn extract_yaml(sink: &mut FactSink<'_>, raw: &[u8], limits: &Limits, budget: &mut u64) -> Result<(), ExtractError> {
    let docs = yaml::parse_documents(raw, limits, budget, false)?;
    for doc in &docs {
        // Explicit stack walk over YAML mappings (zero recursion).
        let mut stack: Vec<(Vec<Segment>, &Node<'_>)> = vec![(Vec::new(), doc)];
        while let Some((prefix, node)) = stack.pop() {
            let Some(entries) = node.as_map() else {
                continue;
            };
            // Push in reverse so children are visited in file order.
            let mut next_frames = Vec::new();
            for (k, v) in entries {
                let mut segs = prefix.clone();
                segs.extend(split_segments(k.text.as_ref()));

                // Descend along valid container branches before leaf classification
                // so bundle maps (`jks: { web: { ... } }`) are walked rather than
                // flagged as unknown leaves.
                if can_descend(&segs) && v.as_map().is_some() {
                    next_frames.push((segs, v));
                    continue;
                }

                if let Some(target) = classify(&segs) {
                    if target == Target::Operational {
                        continue;
                    }
                    let directive = k.range.start..v.range.end.max(k.range.end);
                    let full_sym = base_symbol(&segs);
                    let sym = safe_symbol(&full_sym);
                    emit_yaml_target(sink, target, sym, &directive, v, budget)?;
                }
            }
            for frame in next_frames.into_iter().rev() {
                stack.push(frame);
            }
        }
    }
    Ok(())
}

fn can_descend(segs: &[Segment]) -> bool {
    let norms: Vec<&str> = segs.iter().map(|s| s.norm.as_str()).collect();
    match norms.as_slice() {
        ["server"]
        | ["server", "ssl"]
        | ["management"]
        | ["management", "server"]
        | ["management", "server", "ssl"]
        | ["spring"]
        | ["spring", "ssl"]
        | ["spring", "ssl", "bundle"] => true,
        ["spring", "ssl", "bundle", kind] if matches!(*kind, "jks" | "pem") => true,
        ["spring", "ssl", "bundle", kind, _name] if matches!(*kind, "jks" | "pem") => true,
        ["spring", "ssl", "bundle", kind, _name, sub]
            if matches!(*kind, "jks" | "pem") && matches!(*sub, "options" | "keystore" | "truststore" | "key") =>
        {
            true
        }
        _ => false,
    }
}

fn yaml_list_items(node: &Node<'_>) -> Result<Vec<ValItem>, ()> {
    match &node.kind {
        Kind::Scalar(s) => {
            if s.null {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            let mut pos = 0;
            for part in s.text.split(',') {
                let part_start = pos;
                pos += part.len() + 1;
                let lead = part.len() - part.trim_start().len();
                let trimmed = part.trim();
                let sub = (part_start + lead)..(part_start + lead + trimmed.len());
                out.push(ValItem {
                    text: trimmed.to_owned(),
                    range: s.subrange(&sub),
                });
            }
            Ok(out)
        }
        Kind::Seq(seq) => {
            let mut out = Vec::new();
            for item in seq {
                let Some(s) = item.as_scalar() else {
                    return Err(());
                };
                out.push(ValItem {
                    text: s.text.trim().to_owned(),
                    range: s.range.clone(),
                });
            }
            Ok(out)
        }
        Kind::Map(_) => Err(()),
    }
}

fn emit_yaml_target(
    sink: &mut FactSink<'_>,
    target: Target,
    sym: &str,
    directive: &Range<usize>,
    val: &Node<'_>,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    match target {
        Target::Protocol => match val.as_scalar() {
            Some(s) => emit_protocol(sink, sym, directive, s.text.as_ref(), &s.range),
            None => {
                let d = Draft::new("spring-boot", sym, directive.clone());
                d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, None)
            }
        },
        Target::EnabledProtocols => match yaml_list_items(val) {
            Ok(items) => emit_enabled_protocols(sink, sym, directive, &items, budget),
            Err(()) => {
                let d = Draft::new("spring-boot", sym, directive.clone());
                d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, None)
            }
        },
        Target::Ciphers => match yaml_list_items(val) {
            Ok(items) => emit_ciphers(sink, sym, directive, &items, budget),
            Err(()) => {
                let d = Draft::new("spring-boot", sym, directive.clone());
                d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, None)
            }
        },
        Target::StoreMeta => match val.as_scalar() {
            Some(s) => emit_store_meta(sink, sym, directive, s.text.as_ref(), &s.range),
            None => {
                let d = Draft::new_in(UsageContext::X509Pki, "spring-boot", sym, directive.clone());
                d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, None)
            }
        },
        Target::Unknown => match val.as_scalar() {
            Some(s) => emit_unknown(sink, sym, directive, s.text.as_ref(), &s.range),
            None => {
                let d = Draft::new("spring-boot", sym, directive.clone());
                d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, None)
            }
        },
        Target::Operational => Ok(()),
    }
}

fn emit_protocol(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    value: &str,
    val_range: &Range<usize>,
) -> Result<(), ExtractError> {
    let d = Draft::new("spring-boot", sym, directive.clone());
    let trimmed = value.trim();
    if has_placeholder(trimmed) {
        return d.listed(sink, val_range, UnresolvedReason::ConfigIndirection, Some(trimmed));
    }
    if let Some(v) = tls::version(trimmed) {
        return d.setting(sink, val_range, Setting::MaxVersion, vec![v], &[]);
    }
    if matches!(trimmed.to_ascii_lowercase().as_str(), "tls" | "ssl" | "dtls") {
        return d.listed(sink, val_range, UnresolvedReason::ConfigIndirection, Some(trimmed));
    }
    d.listed(
        sink,
        val_range,
        UnresolvedReason::UnsupportedSyntax,
        non_empty_trimmed(trimmed),
    )
}

fn emit_enabled_protocols(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    items: &[ValItem],
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new("spring-boot", sym, directive.clone());
    let mut versions: Vec<ProtocolVersion> = Vec::new();
    let mut first_range: Option<Range<usize>> = None;
    let mut last_end: usize = directive.end;
    let mut saw_placeholder: Option<&ValItem> = None;
    let mut ok = true;

    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
        let t = item.text.trim();
        if t.is_empty() {
            continue;
        }
        if first_range.is_none() {
            first_range = Some(item.range.clone());
        }
        last_end = item.range.end;
        if has_placeholder(t) {
            saw_placeholder.get_or_insert(item);
            continue;
        }
        match tls::version(t) {
            Some(v) => {
                if !versions.contains(&v) {
                    versions.push(v);
                }
            }
            None => ok = false,
        }
    }

    if let Some(ph) = saw_placeholder {
        return d.listed(
            sink,
            &ph.range,
            UnresolvedReason::ConfigIndirection,
            non_empty_trimmed(&ph.text),
        );
    }
    if ok
        && !versions.is_empty()
        && let Some(first) = first_range
    {
        let span = first.start..last_end.max(first.end);
        return d.setting(sink, &span, Setting::Versions, versions, &[]);
    }
    d.listed(sink, directive, UnresolvedReason::UnsupportedSyntax, None)
}

fn emit_ciphers(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    items: &[ValItem],
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new("spring-boot", sym, directive.clone());
    for item in items {
        if has_placeholder(&item.text) {
            return d.listed(
                sink,
                &item.range,
                UnresolvedReason::ConfigIndirection,
                non_empty_trimmed(&item.text),
            );
        }
    }

    let mut seen_suites: BTreeSet<String> = BTreeSet::new();
    let mut position: u64 = 0;
    let mut selector_tokens: Vec<&str> = Vec::new();
    let mut selector_span: Option<Range<usize>> = None;
    let mut emitted_suite = false;

    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
        let t = item.text.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((cipher, mode, hash)) = tls::suite(t) {
            if !seen_suites.insert(t.to_ascii_uppercase()) {
                continue;
            }
            position = position.saturating_add(1);
            emitted_suite = true;
            let make = |id, role, m| Use {
                id,
                role,
                name: t,
                position: Some(position),
                tuple: None,
                mode: m,
                key_bits: None,
            };
            d.used(sink, &item.range, &make(cipher, Role::SymmetricEncryption, mode))?;
            d.used(sink, &item.range, &make(hash, Role::Hash, None))?;
        } else {
            let toks = tls::selector_items(t);
            for (k, tok) in toks.into_iter().enumerate() {
                if k > 0 {
                    spend(budget)?;
                }
                selector_tokens.push(tok);
            }
            selector_span = match selector_span {
                None => Some(item.range.clone()),
                Some(prev) => Some(prev.start..item.range.end.max(prev.end)),
            };
        }
    }

    if !selector_tokens.is_empty() {
        let span = selector_span.as_ref().unwrap_or(directive);
        d.setting(sink, span, Setting::CipherSelector, Vec::new(), &selector_tokens)?;
        return Ok(());
    }
    if !emitted_suite {
        d.listed(sink, directive, UnresolvedReason::UnsupportedSyntax, None)?;
    }
    Ok(())
}

fn emit_store_meta(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    value: &str,
    val_range: &Range<usize>,
) -> Result<(), ExtractError> {
    let d = Draft::new_in(UsageContext::X509Pki, "spring-boot", sym, directive.clone());
    let trimmed = value.trim();
    let reason = if has_placeholder(trimmed) {
        UnresolvedReason::ConfigIndirection
    } else {
        UnresolvedReason::UnsupportedSyntax
    };
    d.listed(sink, val_range, reason, non_empty_trimmed(trimmed))
}

fn emit_unknown(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    value: &str,
    val_range: &Range<usize>,
) -> Result<(), ExtractError> {
    let d = Draft::new("spring-boot", sym, directive.clone());
    let trimmed = value.trim();
    let reason = if has_placeholder(trimmed) {
        UnresolvedReason::ConfigIndirection
    } else {
        UnresolvedReason::UnsupportedSyntax
    };
    d.listed(sink, val_range, reason, non_empty_trimmed(trimmed))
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

    fn run(path: &str, raw: &[u8]) -> Result<Vec<Fact>, ExtractError> {
        let rel = RelPath::new(path).expect("valid path");
        let file = FileInput::text(&rel, PathClass::Prod, raw);
        assert!(SpringBootSslConf.accepts(&file), "{path} should be accepted");
        let mut sink = FactSink::new(&file);
        SpringBootSslConf.extract(&mut sink, &LIMITS)?;
        Ok(sink.finish()?)
    }

    #[test]
    fn not_algorithm_tables_are_sorted_and_unique() {
        assert!(SERVER_SSL_NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]));
        assert!(BUNDLE_STORE_NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn relaxed_binding_and_bracketed_bundle_names() {
        let raw = b"spring.ssl.bundle.jks[my.prod.bundle].options.enabled_protocols=TLSv1.3\n\
spring.ssl.bundle.jks[my.prod.bundle].keystore.type=PKCS12\n\
spring.ssl.bundle.watch.file.quiet-period=5s\n";
        let facts = run("application.properties", raw).expect("extracts");
        assert_eq!(facts.len(), 2);
        assert!(facts.iter().any(|f| matches!(
            &f.payload,
            Payload::ProtocolSetting(s)
                if s.setting == Setting::Versions && s.versions == [ProtocolVersion::Tls13]
        )));
    }

    #[test]
    fn refuses_kubernetes_yaml_even_if_named_application_yaml() {
        let raw = b"apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-protocols: TLSv1.3\n";
        let rel = RelPath::new("application.yaml").expect("valid path");
        let file = FileInput::text(&rel, PathClass::Prod, raw);
        assert!(!SpringBootSslConf.accepts(&file));
    }
}
