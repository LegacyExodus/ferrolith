//! Kubernetes TLS configuration extractor (`config-kubernetes`, ARCHITECTURE
//! §3, QUEUE B-03c), read from YAML manifests via `saphyr-parser` without
//! running a cluster or rendering templates (ADR-0004, R11).
//!
//! Primary sources (read 2026-12-20):
//! - Kubernetes `f0132307ee038b6e54997192c237e006512948ea` (corpus
//!   `github-kubernetes-kubernetes`):
//!   - `staging/src/k8s.io/component-base/cli/flag/ciphersuites_flag.go:26-147`:
//!     exact `VersionTLS10`..`VersionTLS13` spellings, empty default
//!     (`DefaultTLSVersion`), and Go `crypto/tls` cipher suite names.
//!   - `staging/src/k8s.io/api/testdata/HEAD/networking.k8s.io.v1.Ingress.yaml`
//!     (`Ingress` `spec.tls`).
//!   - `staging/src/k8s.io/apiextensions-apiserver/test/integration/ratcheting_test_cases/`
//!     (`Gateway` `spec.listeners[].tls`).
//!   - `cmd/kubeadm/app/util/config/strict/testdata/` (`KubeletConfiguration`,
//!     `ClusterConfiguration`).
//! - `ingress-nginx` controller documentation: global `ConfigMap` keys
//!   (`ssl-protocols`, `ssl-ciphers`, `ssl-ecdh-curve`, `proxy-ssl-protocols`,
//!   `proxy-ssl-ciphers`) and `nginx.ingress.kubernetes.io/*` annotations.
//! - Kubernetes Gateway API (`gateway.networking.k8s.io`): `Gateway`
//!   `spec.listeners[].tls.options` / `mode` and `BackendTLSPolicy` /
//!   `ClientTLSPolicy` `spec.options` / `validation`.
//!
//! **Helm templates** (`{{ ... }}` Go template actions) are NOT YAML: they are
//! listed once as `config-indirection` (`symbol = "helm-template"`) without
//! running the YAML parser or guessing values.

use crate::common::{Draft, Use};
use crate::tls;
use crate::values::{self, Token};
use crate::yaml::{self, Kind, Node, Scalar};
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, ProtocolVersion, Role, Setting,
    Symbol, UnresolvedReason,
};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

/// Kubernetes TLS manifest extractor (`config-kubernetes`).
#[derive(Clone, Copy, Debug, Default)]
pub struct KubernetesTlsConf;

/// Operational ingress-nginx ConfigMap SSL/TLS keys that state no algorithm,
/// protocol version, or curve. Sorted and unique (checked by a unit test).
pub const CONFIGMAP_NOT_ALGORITHMS: &[&str] = &[
    "allow-snippet-annotations",
    "enable-ocsp",
    "force-ssl-redirect",
    "hsts",
    "hsts-include-subdomains",
    "hsts-max-age",
    "hsts-preload",
    "proxy-ssl-name",
    "proxy-ssl-secret",
    "proxy-ssl-server-name",
    "proxy-ssl-verify",
    "proxy-ssl-verify-depth",
    "ssl-buffer-size",
    "ssl-early-data",
    "ssl-prefer-server-ciphers",
    "ssl-redirect",
    "ssl-reject-handshake",
    "ssl-session-cache",
    "ssl-session-cache-size",
    "ssl-session-ticket-key",
    "ssl-session-tickets",
    "ssl-session-timeout",
    "use-http2",
];

/// Operational `nginx.ingress.kubernetes.io/*` SSL/TLS annotations (suffix
/// after the prefix) that state no algorithm, protocol version, or curve.
/// Sorted and unique (checked by a unit test).
pub const ANNOTATION_NOT_ALGORITHMS: &[&str] = &[
    "auth-tls-error-page",
    "auth-tls-pass-certificate-to-upstream",
    "auth-tls-secret",
    "auth-tls-verify-client",
    "auth-tls-verify-depth",
    "backend-protocol",
    "force-ssl-redirect",
    "proxy-ssl-name",
    "proxy-ssl-secret",
    "proxy-ssl-server-name",
    "proxy-ssl-verify",
    "proxy-ssl-verify-depth",
    "ssl-passthrough",
    "ssl-prefer-server-ciphers",
    "ssl-redirect",
];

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

fn is_yaml_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    if base == "pnpm-lock.yaml" {
        return false;
    }
    base.ends_with(".yaml") || base.ends_with(".yml")
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.iter().zip(needle_lower).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

fn has_k8s_header(raw: &[u8]) -> bool {
    let bytes = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let mut has_api = false;
    let mut has_kind = false;
    for line in bytes.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"apiVersion:") {
            has_api = true;
        } else if line.starts_with(b"kind:") {
            has_kind = true;
        }
        if has_api && has_kind {
            return true;
        }
    }
    false
}

/// Signals that a Kubernetes YAML or Helm template may carry TLS/SSL settings.
fn has_k8s_tls_signal(raw: &[u8]) -> bool {
    const SIGNALS: &[&[u8]] = &[
        b"tls",
        b"ssl",
        b"ingress",
        b"gateway",
        b"kubeletconfiguration",
        b"clusterconfiguration",
        b"kube-apiserver",
        b"kube-controller-manager",
        b"kube-scheduler",
    ];
    SIGNALS.iter().any(|s| contains_ascii_ci(raw, s))
}

/// Detects Go/Helm template tags (`{{ ... }}` / `{{- ... -}}`) in `raw` and
/// returns the byte range of the first template tag. Avoids false positives on
/// YAML flow maps (`fieldsV1: {}` or `{{a: 1}}`).
fn find_helm_template_tag(path: &str, raw: &[u8]) -> Option<Range<usize>> {
    let text = std::str::from_utf8(raw).ok()?;
    let in_templates_dir = path.starts_with("templates/") || path.contains("/templates/");
    let mut offset = 0;
    while let Some(rel_open) = text[offset..].find("{{") {
        let open = offset + rel_open;
        let after_open = open + 2;
        let Some(rel_close) = text[after_open..].find("}}") else {
            break;
        };
        let close = after_open + rel_close;
        let inner = text[after_open..close]
            .trim_start_matches('-')
            .trim_end_matches('-')
            .trim();
        if !inner.is_empty() {
            if in_templates_dir {
                return Some(open..(close + 2));
            }
            if looks_like_go_template_action(inner) {
                return Some(open..(close + 2));
            }
        }
        offset = close + 2;
    }
    None
}

fn looks_like_go_template_action(inner: &str) -> bool {
    if inner.starts_with("/*") || inner.starts_with('.') || inner.starts_with('$') {
        return true;
    }
    let first = inner
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("");
    matches!(
        first,
        "if" | "else"
            | "end"
            | "range"
            | "with"
            | "define"
            | "template"
            | "include"
            | "tpl"
            | "toYaml"
            | "toJson"
            | "nindent"
            | "indent"
            | "quote"
            | "default"
            | "required"
            | "printf"
            | "lookup"
            | "fail"
    )
}

/// Parses Kubernetes's `VersionTLS10`..`VersionTLS13` (`ciphersuites_flag.go:114-119`)
/// as well as standard `TLSv1.0`..`TLSv1.3` spellings when `allow_standard` is true.
fn parse_k8s_version(name: &str, allow_standard: bool) -> Option<ProtocolVersion> {
    match name {
        "VersionTLS10" => Some(ProtocolVersion::Tls10),
        "VersionTLS11" => Some(ProtocolVersion::Tls11),
        "VersionTLS12" => Some(ProtocolVersion::Tls12),
        "VersionTLS13" => Some(ProtocolVersion::Tls13),
        _ if allow_standard => tls::version(name),
        _ => None,
    }
}

impl Extractor for KubernetesTlsConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-kubernetes").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        2
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        if !file.is_text() {
            return false;
        }
        let path = file.path().as_str();
        if !is_yaml_path(path) {
            return false;
        }
        let raw = file.bytes();
        if !has_k8s_tls_signal(raw) {
            return false;
        }
        if find_helm_template_tag(path, raw).is_some() {
            return true;
        }
        has_k8s_header(raw)
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let raw = sink.file().bytes();
        if u64::try_from(raw.len()).map_or(true, |n| n > limits.max_bytes) {
            return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
        }
        let path = sink.file().path().as_str();
        // Helm templates are not valid YAML: list them once, never guess.
        if let Some(tag_range) = find_helm_template_tag(path, raw) {
            let d = Draft::new("kubernetes", "helm-template", tag_range.clone());
            return d.listed(sink, &tag_range, UnresolvedReason::ConfigIndirection, Some("helm"));
        }

        let mut budget = limits.max_nodes;
        let docs = yaml::parse_documents(raw, limits, &mut budget, false)?;
        for doc in &docs {
            visit_object(sink, doc, &mut budget)?;
        }
        Ok(())
    }
}

fn visit_object(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let Some(kind) = doc.get("kind").and_then(Node::as_scalar) else {
        return Ok(());
    };
    let api_version = doc
        .get("apiVersion")
        .and_then(Node::as_scalar)
        .map_or("", |s| s.text.as_ref());

    if kind.text.as_ref() == "List" {
        if let Some(Kind::Seq(items)) = doc.get("items").map(|n| &n.kind) {
            for item in items {
                visit_object(sink, item, budget)?;
            }
        }
        return Ok(());
    }

    match kind.text.as_ref() {
        "Ingress" => extract_ingress(sink, doc, budget),
        "ConfigMap" => extract_configmap(sink, doc, budget),
        "Gateway" if api_version.starts_with("gateway.networking.k8s.io/") => extract_gateway(sink, doc, budget),
        "BackendTLSPolicy" | "ClientTLSPolicy" if api_version.starts_with("gateway.networking.k8s.io/") => {
            extract_gateway_policy(sink, doc, budget)
        }
        "KubeletConfiguration" => extract_kubelet_config(sink, doc, budget),
        "ClusterConfiguration" | "InitConfiguration" | "JoinConfiguration" => extract_kubeadm_config(sink, doc, budget),
        "Pod" | "Deployment" | "DaemonSet" | "StatefulSet" | "ReplicaSet" | "Job" | "CronJob" => {
            extract_workload(sink, doc, budget)
        }
        _ => Ok(()),
    }
}

fn token_from_scalar<'a>(s: &'a Scalar<'a>) -> Token<'a> {
    Token {
        range: s.range.clone(),
        text: Cow::Borrowed(s.text.as_ref()),
        plain_at: s.verbatim.then_some(s.range.start),
    }
}

fn emit_nginx_protocols(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    val: &Scalar<'_>,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new("kubernetes", sym, directive.clone());
    let mut versions: Vec<ProtocolVersion> = Vec::new();
    let mut ok = true;
    for (idx, part) in val.text.split_ascii_whitespace().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
        match tls::version(part) {
            Some(v) if !versions.contains(&v) => versions.push(v),
            Some(_) => {}
            None => ok = false,
        }
    }
    if ok && !versions.is_empty() {
        d.setting(sink, &val.range, Setting::Versions, versions, &[])
    } else {
        d.listed(
            sink,
            &val.range,
            UnresolvedReason::UnsupportedSyntax,
            non_empty_trimmed(&val.text),
        )
    }
}

fn emit_nginx_ciphers(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    val: &Scalar<'_>,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new("kubernetes", sym, directive.clone());
    let items = tls::selector_items(&val.text);
    for idx in 1..items.len() {
        let _ = idx;
        spend(budget)?;
    }
    if items.is_empty() {
        return d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, None);
    }
    d.setting(sink, &val.range, Setting::CipherSelector, Vec::new(), &items)
}

fn emit_nginx_curves(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    val: &Scalar<'_>,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new("kubernetes", sym, directive.clone());
    let trimmed = val.text.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        return d.member(
            sink,
            &val.range,
            UnresolvedReason::ConfigIndirection,
            trimmed,
            None,
            None,
        );
    }
    let sep_count = trimmed.bytes().filter(|&b| b == b':' || b == b'/').count();
    for _ in 0..sep_count {
        spend(budget)?;
    }
    let tok = token_from_scalar(val);
    values::groups(sink, &d, &tok)
}

fn emit_go_cipher_list(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    items: &[(String, Range<usize>)],
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let d = Draft::new("kubernetes", sym, directive.clone());
    let mut seen_suites: BTreeSet<String> = BTreeSet::new();
    let mut position: u64 = 0;
    let mut selector_tokens: Vec<&str> = Vec::new();
    let mut selector_span: Option<Range<usize>> = None;
    let mut emitted_suite = false;

    for (idx, (text, range)) in items.iter().enumerate() {
        if idx > 0 {
            spend(budget)?;
        }
        let t = text.trim();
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
            d.used(sink, range, &make(cipher, Role::SymmetricEncryption, mode))?;
            d.used(sink, range, &make(hash, Role::Hash, None))?;
        } else {
            for (k, tok) in tls::selector_items(t).into_iter().enumerate() {
                if k > 0 {
                    spend(budget)?;
                }
                selector_tokens.push(tok);
            }
            selector_span = match selector_span {
                None => Some(range.clone()),
                Some(prev) => Some(prev.start..range.end.max(prev.end)),
            };
        }
    }

    if !selector_tokens.is_empty() {
        let span = selector_span.as_ref().unwrap_or(directive);
        d.setting(sink, span, Setting::CipherSelector, Vec::new(), &selector_tokens)?;
        return Ok(());
    }
    if !emitted_suite {
        d.listed(sink, directive, UnresolvedReason::ConfigIndirection, None)?;
    }
    Ok(())
}

fn split_comma_scalar(val: &Scalar<'_>) -> Vec<(String, Range<usize>)> {
    let mut out = Vec::new();
    let mut pos = 0;
    for part in val.text.split(',') {
        let part_start = pos;
        pos += part.len() + 1;
        let lead = part.len() - part.trim_start().len();
        let trimmed = part.trim();
        let sub = (part_start + lead)..(part_start + lead + trimmed.len());
        out.push((trimmed.to_owned(), val.subrange(&sub)));
    }
    out
}

fn extract_ingress(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    // 1. ingress-nginx annotations
    if let Some(annotations) = doc
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(Node::as_map)
    {
        for (k, v) in annotations {
            let Some(suffix) = k.text.strip_prefix("nginx.ingress.kubernetes.io/") else {
                continue;
            };
            let suffix_lower = suffix.to_ascii_lowercase();
            if ANNOTATION_NOT_ALGORITHMS.binary_search(&suffix_lower.as_str()).is_ok() {
                continue;
            }
            let directive = k.range.start..v.range.end.max(k.range.end);
            let sym = safe_symbol(k.text.as_ref());
            match suffix_lower.as_str() {
                "ssl-protocols" | "proxy-ssl-protocols" => match v.as_scalar() {
                    Some(s) => emit_nginx_protocols(sink, sym, &directive, s, budget)?,
                    None => Draft::new("kubernetes", sym, directive).listed(
                        sink,
                        &v.range,
                        UnresolvedReason::UnsupportedSyntax,
                        None,
                    )?,
                },
                "ssl-ciphers" | "proxy-ssl-ciphers" => match v.as_scalar() {
                    Some(s) => emit_nginx_ciphers(sink, sym, &directive, s, budget)?,
                    None => Draft::new("kubernetes", sym, directive).listed(
                        sink,
                        &v.range,
                        UnresolvedReason::UnsupportedSyntax,
                        None,
                    )?,
                },
                "ssl-ecdh-curve" => match v.as_scalar() {
                    Some(s) => emit_nginx_curves(sink, sym, &directive, s, budget)?,
                    None => Draft::new("kubernetes", sym, directive).listed(
                        sink,
                        &v.range,
                        UnresolvedReason::UnsupportedSyntax,
                        None,
                    )?,
                },
                "configuration-snippet" | "server-snippet" => {
                    if let Some(s) = v.as_scalar()
                        && contains_ascii_ci(s.text.as_bytes(), b"ssl_")
                    {
                        Draft::new("kubernetes", sym, directive).listed(
                            sink,
                            &s.range,
                            UnresolvedReason::UnsupportedSyntax,
                            None,
                        )?;
                    }
                }
                _ if suffix_lower.contains("ssl")
                    || suffix_lower.contains("tls")
                    || suffix_lower.contains("cipher")
                    || suffix_lower.contains("curve") =>
                {
                    let name = v.as_scalar().and_then(|s| non_empty_trimmed(&s.text));
                    Draft::new("kubernetes", sym, directive).listed(
                        sink,
                        &v.range,
                        UnresolvedReason::UnsupportedSyntax,
                        name,
                    )?;
                }
                _ => {}
            }
        }
    }

    // 2. spec.tls (records TLS termination delegating parameters to controller + Secret)
    if let Some(spec) = doc.get("spec").and_then(Node::as_map) {
        for (k, v) in spec {
            if k.text.as_ref() != "tls" {
                continue;
            }
            if let Kind::Seq(entries) = &v.kind
                && !entries.is_empty()
            {
                let secret = entries
                    .first()
                    .and_then(|e| e.get("secretName"))
                    .and_then(Node::as_scalar)
                    .and_then(|s| non_empty_trimmed(&s.text));
                let directive = k.range.start..v.range.end.max(k.range.end);
                Draft::new("kubernetes", "spec.tls", directive).listed(
                    sink,
                    &k.range,
                    UnresolvedReason::ConfigIndirection,
                    secret,
                )?;
            }
        }
    }
    Ok(())
}

fn extract_configmap(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let Some(data) = doc.get("data").and_then(Node::as_map) else {
        return Ok(());
    };
    for (k, v) in data {
        let lower = k.text.to_ascii_lowercase();
        if CONFIGMAP_NOT_ALGORITHMS.binary_search(&lower.as_str()).is_ok() {
            continue;
        }
        let directive = k.range.start..v.range.end.max(k.range.end);
        let sym = safe_symbol(k.text.as_ref());
        match lower.as_str() {
            "ssl-protocols" | "proxy-ssl-protocols" => match v.as_scalar() {
                Some(s) => emit_nginx_protocols(sink, sym, &directive, s, budget)?,
                None => Draft::new("kubernetes", sym, directive).listed(
                    sink,
                    &v.range,
                    UnresolvedReason::UnsupportedSyntax,
                    None,
                )?,
            },
            "ssl-ciphers" | "proxy-ssl-ciphers" => match v.as_scalar() {
                Some(s) => emit_nginx_ciphers(sink, sym, &directive, s, budget)?,
                None => Draft::new("kubernetes", sym, directive).listed(
                    sink,
                    &v.range,
                    UnresolvedReason::UnsupportedSyntax,
                    None,
                )?,
            },
            "ssl-ecdh-curve" => match v.as_scalar() {
                Some(s) => emit_nginx_curves(sink, sym, &directive, s, budget)?,
                None => Draft::new("kubernetes", sym, directive).listed(
                    sink,
                    &v.range,
                    UnresolvedReason::UnsupportedSyntax,
                    None,
                )?,
            },
            "ssl-ciphersuites" => match v.as_scalar() {
                Some(s) => {
                    let sep_count = s.text.bytes().filter(|&b| b == b':').count();
                    for _ in 0..sep_count {
                        spend(budget)?;
                    }
                    let tok = token_from_scalar(s);
                    values::suites(sink, &Draft::new("kubernetes", sym, directive), &tok)?;
                }
                None => Draft::new("kubernetes", sym, directive).listed(
                    sink,
                    &v.range,
                    UnresolvedReason::UnsupportedSyntax,
                    None,
                )?,
            },
            _ if lower.starts_with("ssl-") || lower.starts_with("proxy-ssl-") => {
                let name = v.as_scalar().and_then(|s| non_empty_trimmed(&s.text));
                Draft::new("kubernetes", sym, directive).listed(
                    sink,
                    &v.range,
                    UnresolvedReason::UnsupportedSyntax,
                    name,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn emit_gateway_options(
    sink: &mut FactSink<'_>,
    options: &[(Scalar<'_>, Node<'_>)],
    budget: &mut u64,
) -> Result<(), ExtractError> {
    for (k, v) in options {
        let directive = k.range.start..v.range.end.max(k.range.end);
        let sym = safe_symbol(k.text.as_ref());
        let leaf = k
            .text
            .rsplit('/')
            .next()
            .unwrap_or(k.text.as_ref())
            .to_ascii_lowercase()
            .replace(['-', '_'], "");
        let Some(s) = v.as_scalar() else {
            Draft::new("kubernetes", sym, directive).listed(
                sink,
                &v.range,
                UnresolvedReason::UnsupportedSyntax,
                None,
            )?;
            continue;
        };
        let d = Draft::new("kubernetes", sym, directive.clone());
        match leaf.as_str() {
            "mintlsversion" | "tlsminversion" | "minversion" => match parse_k8s_version(s.text.trim(), true) {
                Some(ver) => d.setting(sink, &s.range, Setting::MinVersion, vec![ver], &[])?,
                None => d.listed(
                    sink,
                    &s.range,
                    UnresolvedReason::UnsupportedSyntax,
                    non_empty_trimmed(&s.text),
                )?,
            },
            "maxtlsversion" | "tlsmaxversion" | "maxversion" => match parse_k8s_version(s.text.trim(), true) {
                Some(ver) => d.setting(sink, &s.range, Setting::MaxVersion, vec![ver], &[])?,
                None => d.listed(
                    sink,
                    &s.range,
                    UnresolvedReason::UnsupportedSyntax,
                    non_empty_trimmed(&s.text),
                )?,
            },
            "sslprotocols" | "tlsprotocols" | "protocols" => emit_nginx_protocols(sink, sym, &directive, s, budget)?,
            "sslciphers" | "tlsciphers" | "ciphersuites" | "tlsciphersuites" => {
                let items = split_comma_scalar(s);
                emit_go_cipher_list(sink, sym, &directive, &items, budget)?;
            }
            "sslecdhcurve" | "curves" | "groups" => emit_nginx_curves(sink, sym, &directive, s, budget)?,
            _ => d.listed(
                sink,
                &s.range,
                UnresolvedReason::UnsupportedSyntax,
                non_empty_trimmed(&s.text),
            )?,
        }
    }
    Ok(())
}

fn extract_gateway(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let Some(Kind::Seq(listeners)) = doc.get("spec").and_then(|s| s.get("listeners")).map(|n| &n.kind) else {
        return Ok(());
    };
    for listener in listeners {
        let Some(listener_map) = listener.as_map() else {
            continue;
        };
        let Some((tls_key, tls_node)) = listener_map.iter().find(|(k, _)| k.text.as_ref() == "tls") else {
            continue;
        };
        if let Some(opts) = tls_node.get("options").and_then(Node::as_map)
            && !opts.is_empty()
        {
            emit_gateway_options(sink, opts, budget)?;
            continue;
        }
        let mode = tls_node.get("mode").and_then(Node::as_scalar).map(|s| s.text.trim());
        if mode != Some("Passthrough") {
            let directive = tls_key.range.start..tls_node.range.end.max(tls_key.range.end);
            Draft::new("kubernetes", "spec.listeners.tls", directive).listed(
                sink,
                &tls_key.range,
                UnresolvedReason::ConfigIndirection,
                mode.filter(|m| !m.is_empty()),
            )?;
        }
    }
    Ok(())
}

fn extract_gateway_policy(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let Some(spec) = doc.get("spec") else {
        return Ok(());
    };
    if let Some(opts) = spec.get("options").and_then(Node::as_map)
        && !opts.is_empty()
    {
        return emit_gateway_options(sink, opts, budget);
    }
    if let Some(spec_map) = spec.as_map()
        && let Some((val_key, val_node)) = spec_map.iter().find(|(k, _)| k.text.as_ref() == "validation")
    {
        let directive = val_key.range.start..val_node.range.end.max(val_key.range.end);
        Draft::new("kubernetes", "spec.validation", directive).listed(
            sink,
            &val_key.range,
            UnresolvedReason::ConfigIndirection,
            None,
        )?;
    }
    Ok(())
}

fn emit_k8s_min_version(
    sink: &mut FactSink<'_>,
    sym: &str,
    directive: &Range<usize>,
    text: &str,
    val_range: &Range<usize>,
) -> Result<(), ExtractError> {
    let d = Draft::new("kubernetes", sym, directive.clone());
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return d.listed(sink, val_range, UnresolvedReason::ConfigIndirection, None);
    }
    match parse_k8s_version(trimmed, false) {
        Some(v) => d.setting(sink, val_range, Setting::MinVersion, vec![v], &[]),
        None => d.listed(sink, val_range, UnresolvedReason::UnsupportedSyntax, Some(trimmed)),
    }
}

fn extract_kubelet_config(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let Some(entries) = doc.as_map() else {
        return Ok(());
    };
    for (k, v) in entries {
        let directive = k.range.start..v.range.end.max(k.range.end);
        match k.text.as_ref() {
            "tlsMinVersion" => match v.as_scalar() {
                Some(s) => emit_k8s_min_version(sink, "tlsMinVersion", &directive, &s.text, &s.range)?,
                None => Draft::new("kubernetes", "tlsMinVersion", directive).listed(
                    sink,
                    &v.range,
                    UnresolvedReason::ConfigIndirection,
                    None,
                )?,
            },
            "tlsCipherSuites" => match &v.kind {
                Kind::Seq(seq) => {
                    let mut items = Vec::new();
                    for item in seq {
                        if let Some(s) = item.as_scalar() {
                            items.push((s.text.trim().to_owned(), s.range.clone()));
                        } else {
                            return Draft::new("kubernetes", "tlsCipherSuites", directive).listed(
                                sink,
                                &item.range,
                                UnresolvedReason::UnsupportedSyntax,
                                None,
                            );
                        }
                    }
                    emit_go_cipher_list(sink, "tlsCipherSuites", &directive, &items, budget)?;
                }
                Kind::Scalar(s) => {
                    let items = if s.null { Vec::new() } else { split_comma_scalar(s) };
                    emit_go_cipher_list(sink, "tlsCipherSuites", &directive, &items, budget)?;
                }
                Kind::Map(_) => Draft::new("kubernetes", "tlsCipherSuites", directive).listed(
                    sink,
                    &v.range,
                    UnresolvedReason::UnsupportedSyntax,
                    None,
                )?,
            },
            _ => {}
        }
    }
    Ok(())
}

fn extract_kubeadm_config(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let sections: [Option<&Node<'_>>; 4] = [
        doc.get("apiServer").and_then(|s| s.get("extraArgs")),
        doc.get("controllerManager").and_then(|s| s.get("extraArgs")),
        doc.get("scheduler").and_then(|s| s.get("extraArgs")),
        doc.get("etcd")
            .and_then(|e| e.get("local"))
            .and_then(|l| l.get("extraArgs")),
    ];
    for extra in sections.into_iter().flatten() {
        match &extra.kind {
            // kubeadm v1beta3: map of { "tls-min-version": "VersionTLS12" }
            Kind::Map(entries) => {
                for (k, v) in entries {
                    let directive = k.range.start..v.range.end.max(k.range.end);
                    emit_kubeadm_arg(sink, k.text.as_ref(), &directive, v, budget)?;
                }
            }
            // kubeadm v1beta4: sequence of { name: "tls-min-version", value: "VersionTLS12" }
            Kind::Seq(items) => {
                for item in items {
                    let Some(name) = item.get("name").and_then(Node::as_scalar) else {
                        continue;
                    };
                    let Some(val) = item.get("value") else {
                        continue;
                    };
                    let directive = name.range.start..val.range.end.max(name.range.end);
                    emit_kubeadm_arg(sink, name.text.as_ref(), &directive, val, budget)?;
                }
            }
            Kind::Scalar(_) => {}
        }
    }
    Ok(())
}

fn emit_kubeadm_arg(
    sink: &mut FactSink<'_>,
    name: &str,
    directive: &Range<usize>,
    val: &Node<'_>,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    match name {
        "tls-min-version" => match val.as_scalar() {
            Some(s) => emit_k8s_min_version(sink, "tls-min-version", directive, &s.text, &s.range),
            None => Draft::new("kubernetes", "tls-min-version", directive.clone()).listed(
                sink,
                &val.range,
                UnresolvedReason::ConfigIndirection,
                None,
            ),
        },
        "tls-cipher-suites" => match val.as_scalar() {
            Some(s) => {
                let items = split_comma_scalar(s);
                emit_go_cipher_list(sink, "tls-cipher-suites", directive, &items, budget)
            }
            None => Draft::new("kubernetes", "tls-cipher-suites", directive.clone()).listed(
                sink,
                &val.range,
                UnresolvedReason::UnsupportedSyntax,
                None,
            ),
        },
        _ => Ok(()),
    }
}

fn extract_workload(sink: &mut FactSink<'_>, doc: &Node<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let pod_spec = doc.get("spec").and_then(|s| {
        s.get("jobTemplate")
            .and_then(|j| j.get("spec"))
            .and_then(|js| js.get("template"))
            .and_then(|t| t.get("spec"))
            .or_else(|| s.get("template").and_then(|t| t.get("spec")))
            .or(Some(s))
    });
    let Some(pod_spec) = pod_spec else {
        return Ok(());
    };
    for list_key in ["containers", "initContainers"] {
        let Some(Kind::Seq(containers)) = pod_spec.get(list_key).map(|n| &n.kind) else {
            continue;
        };
        for c in containers {
            for argv_key in ["command", "args"] {
                let Some(Kind::Seq(argv)) = c.get(argv_key).map(|n| &n.kind) else {
                    continue;
                };
                scan_container_argv(sink, argv, budget)?;
            }
        }
    }
    Ok(())
}

fn scan_container_argv(sink: &mut FactSink<'_>, argv: &[Node<'_>], budget: &mut u64) -> Result<(), ExtractError> {
    let mut i = 0;
    while i < argv.len() {
        let Some(arg) = argv[i].as_scalar() else {
            i += 1;
            continue;
        };
        let text = arg.text.as_ref();
        if let Some(rest) = text.strip_prefix("--tls-min-version=") {
            let val_offset = "--tls-min-version=".len();
            let sub = val_offset..text.len();
            let val_range = arg.subrange(&sub);
            emit_k8s_min_version(sink, "--tls-min-version", &arg.range, rest, &val_range)?;
        } else if text == "--tls-min-version" {
            if let Some(next) = argv.get(i + 1).and_then(Node::as_scalar) {
                let dir = arg.range.start..next.range.end.max(arg.range.end);
                emit_k8s_min_version(sink, "--tls-min-version", &dir, &next.text, &next.range)?;
                i += 1;
            } else {
                Draft::new("kubernetes", "--tls-min-version", arg.range.clone()).listed(
                    sink,
                    &arg.range,
                    UnresolvedReason::UnsupportedSyntax,
                    None,
                )?;
            }
        } else if let Some(rest) = text.strip_prefix("--tls-cipher-suites=") {
            let val_offset = "--tls-cipher-suites=".len();
            let mut items = Vec::new();
            let mut pos = 0;
            for part in rest.split(',') {
                let ps = pos;
                pos += part.len() + 1;
                let lead = part.len() - part.trim_start().len();
                let t = part.trim();
                let sub = (val_offset + ps + lead)..(val_offset + ps + lead + t.len());
                items.push((t.to_owned(), arg.subrange(&sub)));
            }
            emit_go_cipher_list(sink, "--tls-cipher-suites", &arg.range, &items, budget)?;
        } else if text == "--tls-cipher-suites" {
            if let Some(next) = argv.get(i + 1).and_then(Node::as_scalar) {
                let dir = arg.range.start..next.range.end.max(arg.range.end);
                let items = split_comma_scalar(next);
                emit_go_cipher_list(sink, "--tls-cipher-suites", &dir, &items, budget)?;
                i += 1;
            } else {
                Draft::new("kubernetes", "--tls-cipher-suites", arg.range.clone()).listed(
                    sink,
                    &arg.range,
                    UnresolvedReason::UnsupportedSyntax,
                    None,
                )?;
            }
        }
        i += 1;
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

    fn run(path: &str, raw: &[u8]) -> Result<Vec<Fact>, ExtractError> {
        let rel = RelPath::new(path).expect("valid path");
        let file = FileInput::text(&rel, PathClass::Prod, raw);
        assert!(KubernetesTlsConf.accepts(&file), "{path} should be accepted");
        let mut sink = FactSink::new(&file);
        KubernetesTlsConf.extract(&mut sink, &LIMITS)?;
        Ok(sink.finish()?)
    }

    #[test]
    fn not_algorithm_tables_are_sorted_and_unique() {
        assert!(CONFIGMAP_NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]));
        assert!(ANNOTATION_NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn two_arg_apiserver_flags_and_kubeadm_v1beta4_are_read() {
        let raw = b"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: kube-apiserver\n      args:\n        - --tls-min-version\n        - VersionTLS12\n        - --tls-cipher-suites\n        - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n---\napiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer:\n  extraArgs:\n    - name: tls-min-version\n      value: VersionTLS13\n";
        let facts = run("apiserver.yaml", raw).expect("extracts");
        assert_eq!(facts.len(), 3);
        assert!(facts.iter().any(|f| matches!(
            &f.payload,
            Payload::ProtocolSetting(s) if s.setting == Setting::MinVersion && s.versions == [ProtocolVersion::Tls12]
        )));
        assert!(facts.iter().any(|f| matches!(
            &f.payload,
            Payload::ProtocolSetting(s) if s.setting == Setting::MinVersion && s.versions == [ProtocolVersion::Tls13]
        )));
    }

    #[test]
    fn yaml_flow_empty_braces_are_not_misclassified_as_helm() {
        let raw = b"apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  managedFields:\n    - fieldsV1: {}\nspec:\n  tls:\n    - secretName: s\n";
        assert!(find_helm_template_tag("ingress.yaml", raw).is_none());
        let facts = run("ingress.yaml", raw).expect("extracts");
        assert_eq!(facts.len(), 1);
        // Nested YAML flow map `{{a: 1}}` is not a Go/Helm template action.
        let flow_raw = b"apiVersion: v1\nkind: ConfigMap\ndata:\n  note: \"{{a: 1}}\"\n  ssl-protocols: \"TLSv1.3\"\n";
        assert!(find_helm_template_tag("cm.yaml", flow_raw).is_none());
        let flow_facts = run("cm.yaml", flow_raw).expect("extracts flow map");
        assert_eq!(flow_facts.len(), 1);
        // pnpm-lock.yaml is owned by deps-pnpm, never config-kubernetes.
        let pnpm = RelPath::new("pnpm-lock.yaml").expect("valid path");
        assert!(!KubernetesTlsConf.accepts(&FileInput::text(
            &pnpm,
            PathClass::Prod,
            b"apiVersion: v1\nkind: ConfigMap\nssl-protocols: TLSv1.3\n"
        )));
    }

    #[test]
    fn helm_template_is_listed_never_guessed() {
        let raw =
            b"apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: {{ .Values.protocols | default \"TLSv1.0\" }}\n";
        let facts = run("templates/cm.yaml", raw).expect("listed");
        assert_eq!(facts.len(), 1);
        let Payload::CryptoUse(c) = &facts[0].payload else {
            panic!("expected listed fact");
        };
        assert!(c.algorithm.value.is_none());
        assert_eq!(c.symbol.as_ref().map(|s| s.as_str()), Some("helm-template"));
    }
}
