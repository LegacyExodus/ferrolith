//! From a recognized call to facts. Both parsers reduce a call to a [`Call`];
//! this module alone maps it through the API map ([`crate::api`]), so oxc and
//! the fallback cannot disagree on what a call means.

use crate::api::{self, Fixed, Func, KeyType, Mapped, Names, Web};
use fx_core::{
    AlgorithmId, ByteRange, Confidence, CryptoUse, DraftStep, ExtractError, FactDraft, FactSink, ParamName, ParamText,
    ParamValue, Payload, ProviderId, Resolved, Role, StepId, Symbol, UnresolvedReason, Via,
};
use std::collections::BTreeMap;
use std::ops::Range;

/// Which API family a call belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    /// `node:crypto`.
    Node,
    /// `SubtleCrypto` (WebCrypto).
    Subtle,
}

impl Family {
    fn provider(self) -> &'static str {
        match self {
            Family::Node => "node:crypto",
            Family::Subtle => "webcrypto",
        }
    }

    fn table(self) -> &'static [Func] {
        match self {
            Family::Node => api::NODE,
            Family::Subtle => api::SUBTLE,
        }
    }

    /// The function `name` of this family.
    pub(crate) fn func(self, name: &str) -> Option<&'static Func> {
        api::find(self.table(), name)
    }
}

/// Which parser read the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Parser {
    /// `oxc` with `oxc_semantic`: bindings resolved.
    Oxc,
    /// tree-sitter (ADR-0012 fallback): syntax only.
    TreeSitter,
}

/// An argument, as far as the bytes tell it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Arg {
    /// A string, written there (`literal`) or through a constant.
    Str { text: String, at: Range<usize>, via: Via },
    /// A non-negative integer.
    Int { value: u64, at: Range<usize>, via: Via },
    /// An object literal. `open`: it has a spread or a computed key, so a
    /// key not found may still be there at run time.
    Obj {
        props: Vec<(String, Arg)>,
        at: Range<usize>,
        open: bool,
    },
    /// `null` or `undefined`.
    Null { at: Range<usize> },
    /// Anything else, with why.
    Unknown { reason: UnresolvedReason, at: Range<usize> },
}

impl Arg {
    fn at(&self) -> &Range<usize> {
        match self {
            Arg::Str { at, .. }
            | Arg::Int { at, .. }
            | Arg::Obj { at, .. }
            | Arg::Null { at }
            | Arg::Unknown { at, .. } => at,
        }
    }

    /// The property `key` of an object.
    fn prop(&self, key: &str) -> Option<Arg> {
        let Arg::Obj { props, at, open } = self else {
            return None;
        };
        // The last write wins, as in JavaScript.
        match props.iter().rev().find(|(k, _)| k == key) {
            Some((_, v)) => Some(v.clone()),
            None if *open => Some(Arg::Unknown {
                reason: UnresolvedReason::DynamicValue,
                at: at.clone(),
            }),
            None => None,
        }
    }
}

/// A call the extractor recognized.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub(crate) family: Family,
    pub(crate) func: &'static Func,
    /// `proven`: the callee resolves to the API through bindings (oxc).
    /// `inferred`: matched by name (an unknown receiver, or the fallback).
    pub(crate) confidence: Confidence,
    pub(crate) parser: Parser,
    /// The call expression.
    pub(crate) call: Range<usize>,
    /// Where the API was bound: the `import`, `require` or global.
    pub(crate) binding: Option<Range<usize>>,
    /// The arguments, in order; a missing one is absent.
    pub(crate) args: Vec<Arg>,
}

/// One algorithm a call states.
struct Found {
    algorithm: Resolved<AlgorithmId>,
    role: Resolved<Role>,
    params: BTreeMap<ParamName, Resolved<ParamValue>>,
    /// Where it is written: the argument, or the call when the function fixes it.
    at: Range<usize>,
    value: Option<Range<usize>>,
    confidence: Confidence,
}

impl Call {
    /// Pushes this call's facts.
    pub(crate) fn emit(&self, sink: &mut FactSink<'_>) -> Result<(), ExtractError> {
        let f = self.func;
        let mut found = Vec::new();
        match f.fixed {
            Fixed::Id(id) => found.push(self.fixed_id(id)),
            Fixed::ByKey => found.push(self.unknown(UnresolvedReason::DynamicValue, self.call.clone(), None)),
            Fixed::No => {
                // WebCrypto's `length` is the AES key size only in key
                // generation parameters; in `AES-CTR` it is the counter's.
                if let Some(i) = f.arg {
                    self.read(self.args.get(i), f.names, f.name == "generateKey", &mut found);
                }
                if let Some(i) = f.second
                    && let Some(a) = self.args.get(i)
                {
                    self.read(Some(a), f.names, f.name == "deriveKey", &mut found);
                }
            }
        }
        if let Some(i) = f.hash_arg {
            let hash = self.hash_param(self.args.get(i), api::digest);
            for x in &mut found {
                x.params.insert(param("hash"), hash.clone());
            }
        }
        for x in found {
            self.push(sink, x)?;
        }
        Ok(())
    }

    /// A value read from the call: proven or inferred with the call, through `via`.
    fn known<T>(&self, value: T, via: Via) -> Resolved<T> {
        let via = if self.confidence == Confidence::Inferred && via == Via::Import {
            Via::Heuristic
        } else {
            via
        };
        Resolved::known(value, via, self.confidence).expect("a known value is a valid resolution")
    }

    fn role(&self, mapped: Option<Role>) -> Resolved<Role> {
        // The algorithm decides when it fixes a role (HMAC under
        // `subtle.sign` is a MAC); the function only otherwise.
        match mapped.or(self.func.role) {
            Some(r) => self.known(r, Via::Import),
            // An RSA or EC key pair may sign or encrypt or agree.
            None => Resolved::unknown(UnresolvedReason::Ambiguous),
        }
    }

    fn fixed_id(&self, id: &'static str) -> Found {
        Found {
            algorithm: self.known(alg(id), Via::Import),
            role: self.role(None),
            params: BTreeMap::new(),
            at: self.call.clone(),
            value: None,
            confidence: self.confidence,
        }
    }

    /// An algorithm the bytes do not tell: listed, with what the call fixes.
    fn unknown(&self, reason: UnresolvedReason, at: Range<usize>, name: Option<(&str, Via)>) -> Found {
        let mut params = BTreeMap::new();
        if let Some((n, via)) = name {
            self.text_param(&mut params, "name", n, via);
        }
        Found {
            algorithm: Resolved::unknown(reason),
            role: self.role(None),
            params,
            at,
            value: None,
            confidence: Confidence::Unresolved { reason },
        }
    }

    /// A mapped name at `at`, through `via`.
    fn mapped(&self, m: Mapped, name: &str, at: &Range<usize>, via: Via, confidence: Confidence) -> Found {
        let Some(id) = m.id else {
            return self.unknown(UnresolvedReason::UnsupportedSyntax, at.clone(), Some((name, via)));
        };
        let mut params = BTreeMap::new();
        self.text_param(&mut params, "name", name, via);
        if let Some(mode) = m.mode {
            self.text_param(&mut params, "mode", mode, via);
        }
        if let Some(h) = m.hash {
            params.insert(param("hash"), self.known(text(h), via));
        }
        if let Some(bits) = m.key_bits {
            params.insert(param("key-bits"), self.known(ParamValue::Int(bits), via));
        }
        let algorithm = Resolved::known(alg(id), via, confidence).expect("valid");
        Found {
            algorithm,
            role: self.role(m.role),
            params,
            at: at.clone(),
            value: Some(at.clone()),
            confidence,
        }
    }

    /// Reads the algorithm argument `a` as `names` says.
    /// `keygen`: `a` is a WebCrypto key generation algorithm, where
    /// `length` sizes the key.
    fn read(&self, a: Option<&Arg>, names: Names, keygen: bool, out: &mut Vec<Found>) {
        let Some(a) = a else {
            // No argument where the API takes one: nothing names it.
            out.push(self.unknown(UnresolvedReason::DynamicValue, self.call.clone(), None));
            return;
        };
        let c = self.confidence;
        match (names, a) {
            (Names::WebCrypto, Arg::Obj { .. }) => match a.prop("name") {
                Some(Arg::Str { text, at, via }) => self.web(&text, &at, via, Some(a), keygen, out),
                Some(other) => out.push(self.unresolved_arg(&other)),
                None => out.push(self.unknown(UnresolvedReason::UnsupportedSyntax, a.at().clone(), None)),
            },
            (Names::WebCrypto, Arg::Str { text, at, via }) => self.web(text, at, *via, None, keygen, out),
            (Names::Signature, Arg::Null { at }) => {
                // `sign(null, data, key)`: the key's type decides (Ed25519, ML-DSA…).
                out.push(self.unknown(UnresolvedReason::DynamicValue, at.clone(), None));
            }
            (Names::DhPrime, Arg::Int { value, at, via }) => {
                let m = Mapped {
                    id: Some("dh"),
                    key_bits: Some(*value),
                    ..Mapped::default()
                };
                let mut x = self.mapped(m, "dh", at, *via, c);
                // A number names nothing: no `name`.
                x.params.remove(&param("name"));
                out.push(x);
            }
            (Names::DhPrime, other) => {
                // A prime given as bytes: DH, size unknown.
                let mut x = self.fixed_id("dh");
                x.params
                    .insert(param("key-bits"), Resolved::unknown(UnresolvedReason::DynamicValue));
                x.at = other.at().clone();
                out.push(x);
            }
            (Names::KeyType, Arg::Str { text, at, via }) => self.key_type(text, at, *via, out),
            (_, Arg::Str { text, at, via }) => {
                let m = match names {
                    Names::Digest => Mapped {
                        id: api::digest(text),
                        role: Some(Role::Hash),
                        ..Mapped::default()
                    },
                    Names::Hmac => Mapped {
                        id: Some("hmac"),
                        hash: api::digest(text),
                        ..Mapped::default()
                    },
                    Names::Cipher => api::cipher(text),
                    Names::Signature => api::signature(text),
                    Names::EcdhCurve => match api::curve(text) {
                        Ok(s) => Mapped {
                            id: Some(api::curve_id("ecdh", s)),
                            ..Mapped::default()
                        },
                        Err(_) => Mapped {
                            id: Some("ecdh"),
                            ..Mapped::default()
                        },
                    },
                    Names::DhGroup => Mapped {
                        id: api::modp_bits(text).map(|_| "dh"),
                        key_bits: api::modp_bits(text),
                        ..Mapped::default()
                    },
                    Names::Argon2 => Mapped {
                        id: api::argon2(text),
                        ..Mapped::default()
                    },
                    Names::SecretKeyType => match text.to_ascii_lowercase().as_str() {
                        "hmac" => Mapped {
                            id: Some("hmac"),
                            role: Some(Role::Mac),
                            ..Mapped::default()
                        },
                        "aes" => aes_by_length(self.args.get(1).and_then(|o| o.prop("length"))),
                        _ => Mapped::default(),
                    },
                    Names::KeyType | Names::DhPrime | Names::WebCrypto => Mapped::default(),
                };
                if names == Names::Signature && m.id.is_none() && m.hash.is_some() {
                    // A digest only: the key decides the signature algorithm.
                    let mut x = self.unknown(UnresolvedReason::DynamicValue, at.clone(), Some((text, *via)));
                    x.params.insert(param("hash"), self.known(text_value(m.hash), *via));
                    out.push(x);
                    return;
                }
                let mut x = self.mapped(m, text, at, *via, c);
                if names == Names::Signature
                    && let Some(id) = m.id
                {
                    // `RSA-SHA256` names a digest to OpenSSL; the key decides
                    // the algorithm (an EC key signs under it too). The prefix
                    // is a strong hint, not proof.
                    x.algorithm = Resolved::known(alg(id), Via::Heuristic, Confidence::Inferred).expect("valid");
                    x.confidence = Confidence::Inferred;
                }
                if names == Names::EcdhCurve
                    && let Err(other) = api::curve(text)
                {
                    self.text_param(&mut x.params, "curve", &other, *via);
                }
                if names == Names::SecretKeyType && m.id == Some("aes") {
                    x.params
                        .insert(param("key-bits"), Resolved::unknown(UnresolvedReason::DynamicValue));
                }
                if names == Names::SecretKeyType && m.id == Some("hmac") {
                    // Node requires `length` in bits (`keygen.js` 339-340).
                    let length = self.args.get(1).and_then(|o| o.prop("length"));
                    x.params.insert(param("key-bits"), self.int_param(length));
                }
                out.push(x);
            }
            (_, other) => out.push(self.unresolved_arg(other)),
        }
    }

    fn unresolved_arg(&self, a: &Arg) -> Found {
        let reason = match a {
            Arg::Unknown { reason, .. } => *reason,
            Arg::Str { .. } | Arg::Int { .. } | Arg::Obj { .. } | Arg::Null { .. } => {
                UnresolvedReason::UnsupportedSyntax
            }
        };
        self.unknown(reason, a.at().clone(), None)
    }

    /// `generateKeyPair(type, options)`.
    fn key_type(&self, name: &str, at: &Range<usize>, via: Via, out: &mut Vec<Found>) {
        let options = self.args.get(1);
        let c = self.confidence;
        match api::key_type(name) {
            None => out.push(self.unknown(UnresolvedReason::UnsupportedSyntax, at.clone(), Some((name, via)))),
            Some(KeyType::Id(id, role)) => out.push(self.mapped(
                Mapped {
                    id: Some(id),
                    role: Some(role),
                    ..Mapped::default()
                },
                name,
                at,
                via,
                c,
            )),
            Some(KeyType::Sized(id, role)) => {
                let mut x = self.mapped(
                    Mapped {
                        id: Some(id),
                        role,
                        ..Mapped::default()
                    },
                    name,
                    at,
                    via,
                    c,
                );
                x.params.insert(
                    param("key-bits"),
                    self.int_param(options.and_then(|o| o.prop("modulusLength"))),
                );
                out.push(x);
            }
            Some(KeyType::Dh) => {
                let mut x = self.mapped(
                    Mapped {
                        id: Some("dh"),
                        role: Some(Role::KeyEstablishment),
                        ..Mapped::default()
                    },
                    name,
                    at,
                    via,
                    c,
                );
                let bits = match (
                    options.and_then(|o| o.prop("primeLength")),
                    options.and_then(|o| o.prop("group")),
                ) {
                    (Some(p), _) => self.int_param(Some(p)),
                    (None, Some(Arg::Str { text, via, .. })) => match api::modp_bits(&text) {
                        Some(b) => self.known(ParamValue::Int(b), via),
                        None => Resolved::unknown(UnresolvedReason::UnsupportedSyntax),
                    },
                    _ => Resolved::unknown(UnresolvedReason::DynamicValue),
                };
                x.params.insert(param("key-bits"), bits);
                out.push(x);
            }
            Some(KeyType::Curve) => {
                // An EC key may sign (ECDSA) or agree (ECDH): one candidate each (ADR-0001).
                match options.and_then(|o| o.prop("namedCurve")) {
                    Some(Arg::Str {
                        text,
                        at: cat,
                        via: cvia,
                    }) => {
                        for (family, role) in [("ecdsa", Role::DigitalSignature), ("ecdh", Role::KeyEstablishment)] {
                            let m = match api::curve(&text) {
                                Ok(s) => Mapped {
                                    id: Some(api::curve_id(family, s)),
                                    role: Some(role),
                                    ..Mapped::default()
                                },
                                Err(_) => Mapped {
                                    id: Some(family),
                                    role: Some(role),
                                    ..Mapped::default()
                                },
                            };
                            let mut x = self.mapped(m, &text, &cat, cvia, Confidence::Candidate);
                            if let Err(other) = api::curve(&text) {
                                self.text_param(&mut x.params, "curve", &other, cvia);
                            }
                            x.role = Resolved::known(role, cvia, Confidence::Candidate).expect("valid");
                            out.push(x);
                        }
                    }
                    other => {
                        let reason = match other {
                            Some(Arg::Unknown { reason, .. }) => reason,
                            _ => UnresolvedReason::DynamicValue,
                        };
                        let mut x = self.unknown(reason, at.clone(), Some((name, via)));
                        x.params.insert(param("curve"), Resolved::unknown(reason));
                        out.push(x);
                    }
                }
            }
        }
    }

    /// A WebCrypto algorithm, by name, with its object when there is one.
    fn web(&self, name: &str, at: &Range<usize>, via: Via, obj: Option<&Arg>, keygen: bool, out: &mut Vec<Found>) {
        let c = self.confidence;
        let Some(w) = api::webcrypto(name) else {
            out.push(self.unknown(UnresolvedReason::UnsupportedSyntax, at.clone(), Some((name, via))));
            return;
        };
        let prop = |k: &str| obj.and_then(|o| o.prop(k));
        let mut x = match w {
            Web::Id(id, role) => self.mapped(
                Mapped {
                    id: Some(id),
                    role: Some(role),
                    ..Mapped::default()
                },
                name,
                at,
                via,
                c,
            ),
            Web::Rsa(role, padding) => {
                let mut x = self.mapped(
                    Mapped {
                        id: Some("rsa"),
                        role: Some(role),
                        ..Mapped::default()
                    },
                    name,
                    at,
                    via,
                    c,
                );
                self.text_param(&mut x.params, "padding", padding, via);
                if let Some(bits) = prop("modulusLength") {
                    x.params.insert(param("key-bits"), self.int_param(Some(bits)));
                }
                x
            }
            Web::Ec(family, role) => {
                let curve = prop("namedCurve");
                let m = match &curve {
                    Some(Arg::Str { text, .. }) => match api::curve(text) {
                        Ok(s) => Mapped {
                            id: Some(api::curve_id(family, s)),
                            role: Some(role),
                            ..Mapped::default()
                        },
                        Err(_) => Mapped {
                            id: Some(family),
                            role: Some(role),
                            ..Mapped::default()
                        },
                    },
                    _ => Mapped {
                        id: Some(family),
                        role: Some(role),
                        ..Mapped::default()
                    },
                };
                let mut x = self.mapped(m, name, at, via, c);
                if let Some(Arg::Str { text, via: cvia, .. }) = &curve
                    && let Err(other) = api::curve(text)
                {
                    self.text_param(&mut x.params, "curve", &other, *cvia);
                }
                if !matches!(curve, Some(Arg::Str { .. })) {
                    // `sign({ name: "ECDSA", hash })`: the key's curve decides.
                    x.params
                        .insert(param("curve"), Resolved::unknown(UnresolvedReason::DynamicValue));
                }
                x
            }
            Web::Aes(mode) => {
                let mut m = aes_by_length(if keygen { prop("length") } else { None });
                m.mode = Some(mode);
                m.role = Some(Role::SymmetricEncryption);
                let mut x = self.mapped(m, name, at, via, c);
                if m.id == Some("aes") {
                    x.params
                        .insert(param("key-bits"), Resolved::unknown(UnresolvedReason::DynamicValue));
                }
                x
            }
            Web::Hmac => {
                let mut x = self.mapped(
                    Mapped {
                        id: Some("hmac"),
                        role: Some(Role::Mac),
                        ..Mapped::default()
                    },
                    name,
                    at,
                    via,
                    c,
                );
                // `HmacKeyGenParams.length` sizes the key; elsewhere it truncates.
                if keygen && let Some(bits) = prop("length") {
                    x.params.insert(param("key-bits"), self.int_param(Some(bits)));
                }
                x
            }
        };
        if let Some(h) = prop("hash") {
            // `hash: "SHA-256"` or `hash: { name: "SHA-256" }`.
            let h = if matches!(h, Arg::Obj { .. }) {
                h.prop("name").unwrap_or(Arg::Unknown {
                    reason: UnresolvedReason::UnsupportedSyntax,
                    at: h.at().clone(),
                })
            } else {
                h
            };
            x.params.insert(param("hash"), self.hash_param(Some(&h), web_digest));
        }
        out.push(x);
    }

    /// A text parameter as written, with the call's confidence. A text the
    /// contract cannot hold (a control character, over 256 characters) is
    /// left out: the span still locates it.
    fn text_param(&self, params: &mut BTreeMap<ParamName, Resolved<ParamValue>>, key: &str, value: &str, via: Via) {
        if let Ok(t) = ParamText::new(value) {
            params.insert(param(key), self.known(ParamValue::Text(t), via));
        }
    }

    fn int_param(&self, a: Option<Arg>) -> Resolved<ParamValue> {
        match a {
            Some(Arg::Int { value, via, .. }) => self.known(ParamValue::Int(value), via),
            Some(Arg::Unknown { reason, .. }) => Resolved::unknown(reason),
            Some(_) => Resolved::unknown(UnresolvedReason::UnsupportedSyntax),
            // Node's own default, which the code does not state.
            None => Resolved::unknown(UnresolvedReason::DynamicValue),
        }
    }

    fn hash_param(&self, a: Option<&Arg>, map: fn(&str) -> Option<&'static str>) -> Resolved<ParamValue> {
        match a {
            Some(Arg::Str { text: name, via, .. }) => match map(name) {
                Some(id) => self.known(text(id), *via),
                None => Resolved::unknown(UnresolvedReason::UnsupportedSyntax),
            },
            Some(Arg::Unknown { reason, .. }) => Resolved::unknown(*reason),
            Some(_) => Resolved::unknown(UnresolvedReason::UnsupportedSyntax),
            None => Resolved::unknown(UnresolvedReason::DynamicValue),
        }
    }

    fn push(&self, sink: &mut FactSink<'_>, x: Found) -> Result<(), ExtractError> {
        let r = |x: &Range<usize>| range(x);
        let step = |s: &str| StepId::new(format!("js.{s}")).expect("a valid step id");
        let mut derivation = vec![DraftStep {
            step: step(match self.parser {
                Parser::Oxc => "parser.oxc",
                Parser::TreeSitter => "parser.tree-sitter",
            }),
            range: None,
        }];
        if let Some(b) = &self.binding {
            derivation.push(DraftStep {
                step: step("binding"),
                range: Some(r(b)?),
            });
        }
        derivation.push(DraftStep {
            step: step("call"),
            range: Some(r(&self.call)?),
        });
        if let Some(v) = &x.value {
            derivation.push(DraftStep {
                step: step("value"),
                range: Some(r(v)?),
            });
        }
        let symbol = match self.family {
            Family::Node => self.func.name.to_owned(),
            Family::Subtle => format!("subtle.{}", self.func.name),
        };
        let payload = Payload::CryptoUse(CryptoUse {
            algorithm: x.algorithm,
            role: x.role,
            params: x.params,
            provider: Resolved::known(
                ProviderId::new(self.family.provider()).expect("a valid provider id"),
                if self.confidence == Confidence::Proven {
                    Via::Import
                } else {
                    Via::Heuristic
                },
                if self.confidence == Confidence::Proven {
                    Confidence::Proven
                } else {
                    Confidence::Inferred
                },
            )
            .expect("valid"),
            symbol: Some(Symbol::new(symbol).expect("an API name is a valid symbol")),
        });
        Ok(sink.push(FactDraft {
            range: r(&x.at)?,
            payload,
            context: Resolved::unknown(UnresolvedReason::NoContextSignal),
            confidence: x.confidence,
            derivation,
        })?)
    }
}

/// A WebCrypto digest name (`SHA-256`) as its registry id.
fn web_digest(name: &str) -> Option<&'static str> {
    match api::webcrypto(name) {
        Some(Web::Id(id, Role::Hash)) => Some(id),
        _ => None,
    }
}

/// AES sized by a WebCrypto or Node `length`, or generic `aes` when it is unknown.
fn aes_by_length(length: Option<Arg>) -> Mapped {
    let id = match length {
        Some(Arg::Int { value: 128, .. }) => "aes-128",
        Some(Arg::Int { value: 192, .. }) => "aes-192",
        Some(Arg::Int { value: 256, .. }) => "aes-256",
        _ => "aes",
    };
    Mapped {
        id: Some(id),
        role: Some(Role::SymmetricEncryption),
        ..Mapped::default()
    }
}

fn alg(id: &str) -> AlgorithmId {
    AlgorithmId::new(id).expect("API map ids are registered (api tests)")
}

fn param(name: &str) -> ParamName {
    ParamName::new(name).expect("a valid parameter name")
}

fn text(t: &str) -> ParamValue {
    ParamValue::Text(ParamText::new(t).expect("a registry id is valid text"))
}

fn text_value(t: Option<&str>) -> ParamValue {
    text(t.expect("checked by the caller"))
}

/// A byte range of the file's view.
pub(crate) fn range(r: &Range<usize>) -> Result<ByteRange, ExtractError> {
    let at = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    ByteRange::new(at(r.start), at(r.end)).map_err(|_| ExtractError::Malformed { at: at(r.start) })
}
