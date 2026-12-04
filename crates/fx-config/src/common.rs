//! What the configuration extractors share: the byte budget, text decoding,
//! and the two shapes of fact they write.

use fx_core::{
    AlgorithmId, ByteRange, Confidence, CryptoUse, DraftStep, ExtractError, FactDraft, FactSink, LimitKind, Limits,
    ParamName, ParamText, ParamValue, Payload, ProviderId, Resolved, Role, StepId, Symbol, UnresolvedReason,
    UsageContext, Via,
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
}

/// Writes the facts of one directive.
pub(crate) struct Draft<'a> {
    provider: &'static str,
    symbol: &'a str,
    directive: Range<usize>,
    command: Option<&'a str>,
}

impl<'a> Draft<'a> {
    pub(crate) fn new(provider: &'static str, symbol: &'a str, directive: Range<usize>) -> Self {
        Self {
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
        let bad = |_| ExtractError::Malformed { at: offset(at.start) };
        let mut params = self.params(Some(u.name));
        let position = match u.position {
            Some(p) => known(ParamValue::Int(p)),
            None => Resolved::unknown(UnresolvedReason::ConfigIndirection),
        };
        params.insert(param("position"), position);
        if let Some(t) = u.tuple {
            params.insert(param("tuple"), known(ParamValue::Int(t)));
        }
        if let Some(m) = u.mode {
            params.insert(param("mode"), known(ParamValue::Text(ParamText::new(m).map_err(bad)?)));
        }
        let algorithm = AlgorithmId::new(u.id).map_err(bad)?;
        self.push(sink, at, known(algorithm), known(u.role), params, Confidence::Proven)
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
        let params = self.params(name);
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
        let bad = |_| ExtractError::Malformed {
            at: offset(self.directive.start),
        };
        let step = |s: &str| StepId::new(format!("config.{}.{s}", self.provider)).expect("a valid step id");
        let draft = FactDraft {
            range: range(at)?,
            payload: Payload::CryptoUse(CryptoUse {
                algorithm,
                role,
                params,
                provider: known(ProviderId::new(self.provider).expect("a valid provider id")),
                symbol: Some(Symbol::new(self.symbol).map_err(bad)?),
            }),
            context: known(UsageContext::Tls),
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

fn param(name: &str) -> ParamName {
    ParamName::new(name).expect("a valid parameter name")
}

/// A value read from the configuration as written.
fn known<T>(value: T) -> Resolved<T> {
    Resolved::known(value, Via::Config, Confidence::Proven).expect("a proven value is a valid resolution")
}
