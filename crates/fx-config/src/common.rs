//! What the configuration extractors share: the byte budget, text decoding,
//! and the two shapes of fact they write.

use fx_core::{
    AlgorithmId, ByteRange, Confidence, CryptoUse, DraftStep, ExtractError, FactDraft, FactSink, LimitKind, Limits,
    ParamName, ParamText, ParamValue, Payload, ProtocolSetting, ProtocolVersion, ProviderId, Resolved, Role, Setting,
    StepId, Symbol, UnresolvedReason, UsageContext, Via,
};
use std::collections::BTreeMap;
use std::ops::Range;

/// The file as UTF-8 text, after the byte budget.
pub(crate) fn limited_text<'a>(bytes: &'a [u8], limits: &Limits) -> Result<&'a str, ExtractError> {
    if u64::try_from(bytes.len()).map_or(true, |n| n > limits.max_bytes) {
        return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
    }
    std::str::from_utf8(bytes).map_err(|e| ExtractError::Malformed {
        at: offset(e.valid_up_to()),
    })
}

pub(crate) fn offset(n: usize) -> u64 {
    // usize is at most 64 bits on every target Rust supports.
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn range(r: &Range<usize>) -> Result<ByteRange, ExtractError> {
    Ok(ByteRange::new(offset(r.start), offset(r.end))?)
}

/// A registry algorithm a directive names, and where it sits in its list.
pub(crate) struct Use<'a> {
    pub(crate) id: &'static str,
    pub(crate) role: Role,
    /// The name as written, kept as the `name` parameter.
    pub(crate) name: &'a str,
    /// 1-based place in the list (X20); `None` when it cannot be known.
    pub(crate) position: Option<u64>,
    /// 1-based group tuple, for OpenSSL group lists.
    pub(crate) tuple: Option<u64>,
    /// The AEAD mode of a TLS 1.3 suite.
    pub(crate) mode: Option<&'static str>,
    /// A size the name fixes and the id does not (`ffdhe3072`).
    pub(crate) key_bits: Option<u64>,
}

/// Writes the facts of one directive.
pub(crate) struct Draft<'a> {
    context: Option<UsageContext>,
    provider: &'static str,
    symbol: &'a str,
    directive: Range<usize>,
    command: Option<&'a str>,
}

impl<'a> Draft<'a> {
    pub(crate) fn new(provider: &'static str, symbol: &'a str, directive: Range<usize>) -> Self {
        Self::new_in(UsageContext::Tls, provider, symbol, directive)
    }

    pub(crate) fn new_in(
        context: UsageContext,
        provider: &'static str,
        symbol: &'a str,
        directive: Range<usize>,
    ) -> Self {
        Self {
            context: Some(context),
            provider,
            symbol,
            directive,
            command: None,
        }
    }

    /// A directive whose configuration key carries no single protocol context
    /// (`context` is unresolved `no-context-signal`).
    pub(crate) fn new_unscoped(provider: &'static str, symbol: &'a str, directive: Range<usize>) -> Self {
        Self {
            context: None,
            provider,
            symbol,
            directive,
            command: None,
        }
    }

    /// The same directive, carrying a sub-command (`ssl_conf_command Groups`).
    pub(crate) fn with_command(&self, command: &'a str) -> Self {
        Self {
            command: Some(command),
            directive: self.directive.clone(),
            ..*self
        }
    }

    /// A registry algorithm at `at` (proven: every rule has probe pairs, R1).
    pub(crate) fn used(&self, sink: &mut FactSink<'_>, at: &Range<usize>, u: &Use<'_>) -> Result<(), ExtractError> {
        self.used_with_confidence(sink, at, u, Confidence::Proven)
    }

    /// A registry algorithm at `at` with an explicit confidence (for example,
    /// `Inferred` when a TLS 1.2/1.3 signature scheme binds a curve only under
    /// TLS 1.3).
    pub(crate) fn used_with_confidence(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        u: &Use<'_>,
        confidence: Confidence,
    ) -> Result<(), ExtractError> {
        let bad = |_| ExtractError::Malformed { at: offset(at.start) };
        let mut params = self.params(Some(u.name));
        place(&mut params, u.position, u.tuple);
        if let Some(m) = u.mode {
            params.insert(param("mode"), known(ParamValue::Text(ParamText::new(m).map_err(bad)?)));
        }
        if let Some(bits) = u.key_bits {
            params.insert(param("key-bits"), known(ParamValue::Int(bits)));
        }
        let algorithm = AlgorithmId::new(u.id).map_err(bad)?;
        let alg = Resolved::known(algorithm, Via::Config, confidence).map_err(bad)?;
        self.push(sink, at, alg, known(u.role), params, confidence)
    }

    /// A single-value registry algorithm directive (not a list, so no
    /// `position` parameter is attached — for example `FingerprintHash`).
    pub(crate) fn used_single(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        id: &'static str,
        role: Role,
        name: &str,
    ) -> Result<(), ExtractError> {
        self.used_single_params(sink, at, id, role, name, None, None)
    }

    /// Like [`Draft::used_single`], attaching optional `mode` and `key-bits`
    /// parameters without a list `position`.
    #[expect(
        clippy::too_many_arguments,
        reason = "single-value parameters mirror Draft::used_single with optional mode and key-bits"
    )]
    pub(crate) fn used_single_params(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        id: &'static str,
        role: Role,
        name: &str,
        mode: Option<&'static str>,
        key_bits: Option<u64>,
    ) -> Result<(), ExtractError> {
        let bad = |_| ExtractError::Malformed { at: offset(at.start) };
        let mut params = self.params(Some(name));
        if let Some(m) = mode {
            params.insert(param("mode"), known(ParamValue::Text(ParamText::new(m).map_err(bad)?)));
        }
        if let Some(bits) = key_bits {
            params.insert(param("key-bits"), known(ParamValue::Int(bits)));
        }
        let algorithm = AlgorithmId::new(id).map_err(bad)?;
        let alg = Resolved::known(algorithm, Via::Config, Confidence::Proven).map_err(bad)?;
        self.push(sink, at, alg, known(role), params, Confidence::Proven)
    }

    /// A member of a group list that cannot be named: `DEFAULT`
    /// (`config-indirection`) or a name with no registry id
    /// (`unsupported-syntax`). The list states its role, so the role is
    /// known; the algorithm is unresolved; it keeps its place, so an
    /// assessment can tell whether it comes before a named group (ADR-0009
    /// §3, "a list is open when a member cannot be named or placed").
    pub(crate) fn member(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        reason: UnresolvedReason,
        name: &str,
        position: Option<u64>,
        tuple: Option<u64>,
    ) -> Result<(), ExtractError> {
        self.member_in_role(sink, at, Role::KeyEstablishment, reason, name, position, tuple)
    }

    /// An unresolved member of an ordered algorithm list with an explicit role
    /// (for example SSH `Ciphers`, `MACs`, `HostKeyAlgorithms`, `KexAlgorithms`,
    /// or strongSwan IPsec proposals).
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit role and list-placement arguments mirror Draft::member"
    )]
    pub(crate) fn member_in_role(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        role: Role,
        reason: UnresolvedReason,
        name: &str,
        position: Option<u64>,
        tuple: Option<u64>,
    ) -> Result<(), ExtractError> {
        let mut params = self.params(Some(name));
        place(&mut params, position, tuple);
        self.push(
            sink,
            at,
            Resolved::unknown(reason),
            known(role),
            params,
            Confidence::Unresolved { reason },
        )
    }

    /// A directive or value that names no registry algorithm yet: listed
    /// with its reason, never dropped (Q-E31).
    pub(crate) fn listed(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        reason: UnresolvedReason,
        name: Option<&str>,
    ) -> Result<(), ExtractError> {
        self.listed_at(sink, at, reason, name, None)
    }

    /// Like [`Draft::listed`], attaching a known `role` (for example `Role::Rng`
    /// on `securerandom.source`) without a list `position`.
    pub(crate) fn listed_in_role(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        role: Role,
        reason: UnresolvedReason,
        name: Option<&str>,
    ) -> Result<(), ExtractError> {
        let params = self.params(name);
        self.push(
            sink,
            at,
            Resolved::unknown(reason),
            known(role),
            params,
            Confidence::Unresolved { reason },
        )
    }

    /// Like [`Draft::listed`], attaching an optional 1-based list `position`
    /// (for example a `default` proposal entry in strongSwan).
    pub(crate) fn listed_at(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        reason: UnresolvedReason,
        name: Option<&str>,
        position: Option<u64>,
    ) -> Result<(), ExtractError> {
        let mut params = self.params(name);
        if position.is_some() {
            place(&mut params, position, None);
        }
        self.push(
            sink,
            at,
            Resolved::unknown(reason),
            Resolved::unknown(reason),
            params,
            Confidence::Unresolved { reason },
        )
    }

    /// The `command` and `name` parameters. A text the contract cannot hold
    /// (a control character, over 256 characters) is left out rather than
    /// failing the file: the span still locates it (R2).
    fn params(&self, name: Option<&str>) -> BTreeMap<ParamName, Resolved<ParamValue>> {
        let mut params = BTreeMap::new();
        for (key, value) in [("command", self.command), ("name", name)] {
            if let Some(Ok(text)) = value.map(ParamText::new) {
                params.insert(param(key), known(ParamValue::Text(text)));
            }
        }
        params
    }

    fn push(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        algorithm: Resolved<AlgorithmId>,
        role: Resolved<Role>,
        params: BTreeMap<ParamName, Resolved<ParamValue>>,
        confidence: Confidence,
    ) -> Result<(), ExtractError> {
        let payload = Payload::CryptoUse(CryptoUse {
            algorithm,
            role,
            params,
            provider: known(ProviderId::new(self.provider).expect("a valid provider id")),
            symbol: Some(self.symbol()?),
        });
        self.push_payload(sink, at, payload, confidence)
    }

    /// Protocol versions or a cipher selector (Q-E30), as configured. An item
    /// the contract cannot hold, or an empty list, makes it a listed fact
    /// instead, so nothing is dropped.
    pub(crate) fn setting(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        setting: Setting,
        versions: Vec<ProtocolVersion>,
        items: &[&str],
    ) -> Result<(), ExtractError> {
        let Ok(items) = items.iter().map(|i| ParamText::new(*i)).collect::<Result<Vec<_>, _>>() else {
            return self.listed(sink, at, UnresolvedReason::UnsupportedSyntax, None);
        };
        let payload = Payload::ProtocolSetting(ProtocolSetting {
            protocol: self.context.unwrap_or(UsageContext::Tls),
            setting,
            versions,
            items,
            symbol: self.symbol()?,
        });
        if payload.check().is_err() {
            return self.listed(sink, at, UnresolvedReason::UnsupportedSyntax, None);
        }
        self.push_payload(sink, at, payload, Confidence::Proven)
    }

    fn symbol(&self) -> Result<Symbol, ExtractError> {
        Symbol::new(self.symbol).map_err(|_| ExtractError::Malformed {
            at: offset(self.directive.start),
        })
    }

    fn push_payload(
        &self,
        sink: &mut FactSink<'_>,
        at: &Range<usize>,
        payload: Payload,
        confidence: Confidence,
    ) -> Result<(), ExtractError> {
        let step = |s: &str| StepId::new(format!("config.{}.{s}", self.provider)).expect("a valid step id");
        let context = match self.context {
            Some(c) => known(c),
            None => Resolved::unknown(UnresolvedReason::NoContextSignal),
        };
        let draft = FactDraft {
            range: range(at)?,
            payload,
            context,
            confidence,
            derivation: vec![
                DraftStep {
                    step: step("directive"),
                    range: Some(range(&self.directive)?),
                },
                DraftStep {
                    step: step("value"),
                    range: Some(range(at)?),
                },
            ],
        };
        Ok(sink.push(draft)?)
    }
}

/// The `position` parameter (unresolved when the place cannot be known, as
/// after `DEFAULT`) and the `tuple` parameter, when there is one.
fn place(params: &mut BTreeMap<ParamName, Resolved<ParamValue>>, position: Option<u64>, tuple: Option<u64>) {
    let position = match position {
        Some(p) => known(ParamValue::Int(p)),
        None => Resolved::unknown(UnresolvedReason::ConfigIndirection),
    };
    params.insert(param("position"), position);
    if let Some(t) = tuple {
        params.insert(param("tuple"), known(ParamValue::Int(t)));
    }
}

fn param(name: &str) -> ParamName {
    ParamName::new(name).expect("a valid parameter name")
}

/// A value read from the configuration as written.
fn known<T>(value: T) -> Resolved<T> {
    Resolved::known(value, Via::Config, Confidence::Proven).expect("a proven value is a valid resolution")
}
