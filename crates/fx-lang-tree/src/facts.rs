//! What the languages share: one shape of fact, and how it is pushed.

use fx_core::{
    AlgorithmId, ByteRange, Confidence, CryptoUse, DraftStep, ExtractError, FactDraft, FactSink, ParamName, ParamText,
    ParamValue, Payload, ProtocolSetting, ProtocolVersion, ProviderId, Resolved, Role, Setting, StepId, Symbol,
    UnresolvedReason, UsageContext, Via,
};
use std::collections::BTreeMap;
use std::ops::Range;
use tree_sitter::Node;

/// The longest expression read, and the longest span a fact or a derivation
/// step covers. A span is hashed once per fact, so calls nested in calls
/// would otherwise cost time quadratic in the file.
const MAX_SPAN: usize = 4 << 10;

/// The call a fact comes from.
#[derive(Debug)]
pub(crate) struct Call {
    /// The first part of the derivation's step names.
    pub(crate) language: &'static str,
    /// The list the fact is a member of: what its members have in common.
    pub(crate) list: Option<Range<usize>>,
    /// The import that names the API.
    pub(crate) import: Option<Range<usize>>,
    pub(crate) at: Range<usize>,
    pub(crate) provider: &'static str,
    /// How sure it is that this is the API.
    pub(crate) confidence: Confidence,
    pub(crate) symbol: String,
}

/// One fact to push, at `at`.
#[derive(Debug)]
pub(crate) struct Found {
    pub(crate) algorithm: Resolved<AlgorithmId>,
    pub(crate) role: Resolved<Role>,
    pub(crate) params: BTreeMap<ParamName, Resolved<ParamValue>>,
    pub(crate) at: Range<usize>,
    pub(crate) value: Option<Range<usize>>,
    pub(crate) size: Option<Range<usize>>,
    pub(crate) confidence: Confidence,
}

pub(crate) fn push(sink: &mut FactSink<'_>, call: &Call, x: Found) -> Result<(), ExtractError> {
    let context = Resolved::unknown(UnresolvedReason::NoContextSignal);
    push_in(sink, call, x, context)
}

/// A use in a TLS configuration: a group it offers, or a value not known.
pub(crate) fn push_tls_use(sink: &mut FactSink<'_>, call: &Call, x: Found) -> Result<(), ExtractError> {
    push_in(sink, call, x, known(UsageContext::Tls, Via::Import, call.confidence))
}

fn push_in(
    sink: &mut FactSink<'_>,
    call: &Call,
    x: Found,
    context: Resolved<UsageContext>,
) -> Result<(), ExtractError> {
    let payload = Payload::CryptoUse(CryptoUse {
        algorithm: x.algorithm,
        role: x.role,
        params: x.params,
        provider: known(
            ProviderId::new(call.provider).expect("a valid provider id"),
            Via::Import,
            call.confidence,
        ),
        symbol: Some(Symbol::new(call.symbol.as_str()).expect("an API name is a valid symbol")),
    });
    draft(
        sink,
        call,
        &x.at,
        &[("value", x.value), ("key-size", x.size)],
        payload,
        context,
        x.confidence,
    )
}

/// A TLS version a program sets.
pub(crate) fn push_tls(
    sink: &mut FactSink<'_>,
    call: &Call,
    at: &Range<usize>,
    setting: Setting,
    version: ProtocolVersion,
) -> Result<(), ExtractError> {
    push_tls_list(sink, call, at, setting, vec![version])
}

/// The TLS versions a program sets together.
pub(crate) fn push_tls_list(
    sink: &mut FactSink<'_>,
    call: &Call,
    at: &Range<usize>,
    setting: Setting,
    versions: Vec<ProtocolVersion>,
) -> Result<(), ExtractError> {
    push_setting(sink, call, at, setting, versions, Vec::new())
}

/// The suites a program offers for TLS 1.2 and below, by their names.
pub(crate) fn push_tls_suites(
    sink: &mut FactSink<'_>,
    call: &Call,
    at: &Range<usize>,
    suites: &[&str],
) -> Result<(), ExtractError> {
    let items = suites.iter().filter_map(|s| ParamText::new(*s).ok()).collect();
    push_setting(sink, call, at, Setting::CipherSelector, Vec::new(), items)
}

fn push_setting(
    sink: &mut FactSink<'_>,
    call: &Call,
    at: &Range<usize>,
    setting: Setting,
    versions: Vec<ProtocolVersion>,
    items: Vec<ParamText>,
) -> Result<(), ExtractError> {
    let payload = Payload::ProtocolSetting(ProtocolSetting {
        protocol: UsageContext::Tls,
        setting,
        versions,
        items,
        symbol: Symbol::new(call.symbol.as_str()).expect("an API name is a valid symbol"),
    });
    let context = known(UsageContext::Tls, Via::Import, call.confidence);
    draft(sink, call, at, &[], payload, context, call.confidence)
}

fn draft(
    sink: &mut FactSink<'_>,
    call: &Call,
    at: &Range<usize>,
    more: &[(&str, Option<Range<usize>>)],
    payload: Payload,
    context: Resolved<UsageContext>,
    confidence: Confidence,
) -> Result<(), ExtractError> {
    let step = |s: &str, r: Option<&Range<usize>>| -> Result<DraftStep, ExtractError> {
        Ok(DraftStep {
            step: StepId::new(format!("{}.{s}", call.language)).expect("a valid step id"),
            range: r.map(range).transpose()?,
        })
    };
    let mut derivation = vec![step("parser.tree-sitter", call.list.as_ref())?];
    if let Some(r) = &call.import {
        derivation.push(step("import", Some(r))?);
    }
    derivation.push(step("call", Some(&call.at))?);
    for (name, r) in more {
        if let Some(r) = r {
            derivation.push(step(name, Some(r))?);
        }
    }
    sink.push(FactDraft {
        range: range(at)?,
        payload,
        context,
        confidence,
        derivation,
    })?;
    Ok(())
}

pub(crate) fn unresolved(why: UnresolvedReason, role: Resolved<Role>, at: Range<usize>) -> Found {
    Found {
        algorithm: Resolved::unknown(why),
        role,
        params: BTreeMap::new(),
        at,
        value: None,
        size: None,
        confidence: Confidence::Unresolved { reason: why },
    }
}

pub(crate) fn unknown(params: &mut BTreeMap<ParamName, Resolved<ParamValue>>, key: &str, why: UnresolvedReason) {
    params.insert(param(key), Resolved::unknown(why));
}

pub(crate) fn offset(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

pub(crate) fn long(n: Node<'_>) -> bool {
    n.byte_range().len() > MAX_SPAN
}

pub(crate) fn known<T>(value: T, via: Via, confidence: Confidence) -> Resolved<T> {
    Resolved::known(value, via, confidence).expect("a known value is a valid resolution")
}

pub(crate) fn alg(id: &str) -> AlgorithmId {
    AlgorithmId::new(id).expect("API map ids are registered (unit tests)")
}

pub(crate) fn param(name: &str) -> ParamName {
    ParamName::new(name).expect("a valid parameter name")
}

/// A text parameter. One the contract cannot hold (a control character, over
/// 256 characters) is left out: the span still locates it.
pub(crate) fn text_param(
    params: &mut BTreeMap<ParamName, Resolved<ParamValue>>,
    key: &str,
    value: &str,
    via: Via,
    confidence: Confidence,
) {
    if let Ok(t) = ParamText::new(value) {
        params.insert(param(key), known(ParamValue::Text(t), via, confidence));
    }
}

fn range(r: &Range<usize>) -> Result<ByteRange, ExtractError> {
    ByteRange::new(offset(r.start), offset(r.end)).map_err(|_| ExtractError::Malformed { at: offset(r.start) })
}
