//! Bouncy Castle's own classes, and the algorithm names of the JWT libraries.
//!
//! A mode, a padding, a MAC or a signer is built around a cipher and a
//! digest. One use is one fact: the outermost object states it, and the
//! parts it is built from state nothing themselves.

use super::{Basis, File, MAX_VALUE_DEPTH, Objects, Size, Value, arguments, call_span, inner, shape, weaker};
use crate::facts::{Call, Found, known, param, text_param, unresolved};
use crate::javalib::{self, Class, Jose, Takes};
use crate::jca::{self, Mapped, Names, Open};
use fx_core::{Confidence, Resolved, Role, UnresolvedReason, Via};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use tree_sitter::Node;

/// Most objects one object is described with: far more than code nests, and a
/// bound where each is built twice around the one before.
const MAX_PARTS: usize = 64;

/// The objects that others are built from.
#[derive(Default)]
struct Parts {
    of: BTreeSet<usize>,
    /// How many the object being described may still have.
    left: usize,
}

/// An object or a call of Bouncy Castle.
struct Made {
    class: Class,
    /// The class's simple name.
    name: String,
    symbol: String,
    confidence: Confidence,
    import: Option<Range<usize>>,
}

/// A digest: its id, or why it is not known.
type Digest = Result<&'static str, UnresolvedReason>;

/// What an object is, with what it is built around.
struct Described {
    made: Made,
    says: Mapped,
    /// The class that names the algorithm, or the name given.
    name: Option<(String, Via)>,
    digest: Option<Digest>,
    /// The digest is the library's default.
    assumed: bool,
    block: bool,
    other_mode: bool,
    /// Why there is no algorithm.
    why: UnresolvedReason,
    confidence: Confidence,
}

impl<'t> File<'t> {
    /// What Bouncy Castle class `n` makes or calls.
    fn made(&self, n: Node<'t>, scope: usize) -> Option<Made> {
        if n.kind() == "object_creation_expression" {
            let ((class, name), confidence, import) =
                self.class_of(n.child_by_field_name("type")?, scope, javalib::class)?;
            return Some(Made {
                class,
                symbol: name.clone(),
                name,
                confidence,
                import,
            });
        }
        if n.kind() != "method_invocation" {
            return None;
        }
        let method = self.text(n.child_by_field_name("name")?);
        let object = n.child_by_field_name("object")?;
        let ((class, name), confidence, import) = if method == "newInstance" {
            self.class_of(object, scope, javalib::class)?
        } else {
            self.class_of(object, scope, |full| javalib::call(full, method))?
        };
        let on = self.text(object);
        Some(Made {
            class,
            symbol: format!("{}.{method}", on.rsplit('.').next().unwrap_or(on).trim()),
            name,
            confidence,
            import,
        })
    }

    /// The facts of every Bouncy Castle object and call.
    pub(super) fn castle(&self, objects: &Objects<'t>) -> Vec<(Call, Found)> {
        let mut parts = Parts::default();
        let all: Vec<_> = self
            .makes
            .iter()
            .filter_map(|(n, scope)| {
                parts.left = MAX_PARTS;
                Some((*n, self.describe(*n, *scope, MAX_VALUE_DEPTH, &mut parts)?))
            })
            .collect();
        all.into_iter()
            .filter(|(n, _)| !parts.of.contains(&n.id()))
            .flat_map(|(n, d)| self.stated(n, d, objects))
            .collect()
    }

    /// Recursion is bounded by `depth`. Adds the objects it is built from to
    /// `parts`.
    fn describe(&self, n: Node<'t>, scope: usize, depth: u32, parts: &mut Parts) -> Option<Described> {
        if depth == 0 || !self.spend() {
            return None;
        }
        let made = self.made(n, scope)?;
        let class = made.class;
        let args = arguments(n);
        let mut d = Described {
            says: class.says,
            name: Some((made.name.clone(), Via::Import)),
            digest: class.says.other_hash.then_some(Err(UnresolvedReason::DynamicValue)),
            assumed: false,
            block: class.block,
            other_mode: class.other_mode,
            why: UnresolvedReason::UnsupportedSyntax,
            confidence: made.confidence,
            made,
        };
        d.says.other_hash = false;
        match class.takes {
            Takes::Nothing | Takes::Init => {}
            Takes::Number(default, f) => match args.first().map(|a| self.argument(*a, scope)) {
                None => d.says.id = f(default),
                Some(Value::Int { value, .. }) => d.says.id = f(value),
                Some(Value::Str { .. }) => {}
                Some(Value::Unknown(why)) => d.why = why,
            },
            Takes::Argon2 => match args.first().map(|a| self.text_of(*a)) {
                None => d.says.id = Some("argon2i"),
                Some(a) => match a.rsplit('.').next().unwrap_or(a) {
                    "ARGON2_d" => d.says.id = Some("argon2d"),
                    "ARGON2_i" => d.says.id = Some("argon2i"),
                    "ARGON2_id" => d.says.id = Some("argon2id"),
                    _ => d.why = UnresolvedReason::DynamicValue,
                },
            },
            Takes::Signature => {
                let read = args.first().map(|a| self.argument(*a, scope));
                d.name = None;
                match read {
                    Some(Value::Str { text, via, sure, .. }) => {
                        d.says = jca::map(Names::Signature, &text);
                        d.says.role = Some(Role::DigitalSignature);
                        if d.says.other_hash {
                            d.digest = Some(Err(UnresolvedReason::UnsupportedSyntax));
                        }
                        d.name = Some((text, via));
                        if !sure {
                            d.confidence = Confidence::Inferred;
                        }
                    }
                    Some(Value::Unknown(why)) => d.why = why,
                    Some(Value::Int { .. }) | None => {}
                }
            }
            Takes::Inner => {
                let held = match args.first() {
                    Some(a) => self.part(*a, scope, depth - 1, parts),
                    None => Err(UnresolvedReason::UnsupportedSyntax),
                };
                // `CMac` is an algorithm of its own.
                if class.says.id.is_none() {
                    around(&mut d, held);
                    self.feedback(&mut d, args.get(1).copied(), scope);
                }
            }
        }
        if let Some((i, default)) = class.digest {
            d.digest = match args.get(i) {
                Some(a) => match self.part(*a, scope, depth - 1, parts) {
                    Ok(x) if x.says.role == Some(Role::Hash) => Some(x.says.id.ok_or(x.why)),
                    Ok(_) => Some(Err(UnresolvedReason::UnsupportedSyntax)),
                    Err(why) => Some(Err(why)),
                },
                None => {
                    d.assumed = default.is_some();
                    Some(default.ok_or(UnresolvedReason::DynamicValue))
                }
            };
        }
        Some(d)
    }

    /// The object given as an argument, made there or held in a variable.
    fn part(&self, n: Node<'t>, scope: usize, depth: u32, parts: &mut Parts) -> Result<Described, UnresolvedReason> {
        let n = inner(n);
        if depth == 0 || parts.left == 0 {
            return Err(UnresolvedReason::LimitExceeded);
        }
        parts.left -= 1;
        match n.kind() {
            "identifier" | "field_access" => {
                let (init, scope, certain) = self.constant(n, scope)?;
                let mut d = self.part(init, scope, depth - 1, parts)?;
                if !certain {
                    d.confidence = Confidence::Inferred;
                }
                Ok(d)
            }
            _ => {
                let d = self
                    .describe(n, scope, depth, parts)
                    .ok_or(UnresolvedReason::DynamicValue)?;
                parts.of.insert(n.id());
                Ok(d)
            }
        }
    }

    /// `new CFBBlockCipher(engine, 8)`: how many bits are fed back.
    fn feedback(&self, d: &mut Described, bits: Option<Node<'t>>, scope: usize) {
        let mode = d.made.class.says.mode;
        let (Some(bits), Some("cfb" | "ofb")) = (bits, mode) else {
            return;
        };
        match self.argument(bits, scope) {
            // A whole block, of AES or of DES.
            Value::Int { value: 64 | 128, .. } => {}
            Value::Int { value: 8, .. } if mode == Some("cfb") => d.says.mode = Some("cfb8"),
            Value::Int { .. } | Value::Str { .. } | Value::Unknown(_) => {
                d.says.mode = None;
                d.other_mode = true;
            }
        }
    }

    fn stated(&self, n: Node<'t>, d: Described, objects: &Objects<'t>) -> Vec<(Call, Found)> {
        let confidence = self.rate(d.confidence);
        let call = || Call {
            language: "java",
            list: None,
            import: d.made.import.clone(),
            at: call_span(n),
            provider: javalib::CASTLE,
            confidence,
            symbol: d.made.symbol.clone(),
        };
        let at = call_span(n);
        let size = match d.made.class.takes {
            Takes::Init => self.size_of(n, "init", objects),
            Takes::Nothing | Takes::Number(..) | Takes::Argon2 | Takes::Signature | Takes::Inner => {
                Size::Unknown(UnresolvedReason::DynamicValue)
            }
        };
        let mut params = BTreeMap::new();
        if let Some((name, via)) = &d.name {
            text_param(&mut params, "name", name, *via, confidence);
        }
        if d.other_mode {
            params.insert(param("mode"), Resolved::unknown(UnresolvedReason::UnsupportedSyntax));
        } else if d.block && d.says.mode.is_none() {
            params.insert(param("mode"), Resolved::unknown(UnresolvedReason::DynamicValue));
        }
        let mut says = d.says;
        let mut sized = None;
        if let Some((set, at)) = with_set(says, says.id.unwrap_or(""), &size) {
            (says, sized) = (set, Some(at));
        }
        match d.digest {
            Some(Ok(h)) if d.assumed => {
                text_param(&mut params, "hash", h, Via::LibraryDefault, Confidence::Inferred);
            }
            Some(Ok(h)) => says.hash = Some(h),
            Some(Err(why)) => {
                params.insert(param("hash"), Resolved::unknown(why));
            }
            None => {}
        }
        let via = d.name.as_ref().map_or(Via::Import, |(_, via)| *via);
        let basis = Basis {
            params,
            at,
            value: None,
            via,
            confidence,
            role: role(says.role, confidence),
            sized,
        };
        shape(says, d.why, basis, &size)
            .into_iter()
            .map(|f| (call(), f))
            .collect()
    }

    /// `SignatureAlgorithm.RS256`, `Algorithm.HMAC256(secret)`.
    pub(super) fn token(&self, n: Node<'t>, scope: usize) -> Vec<(Call, Found)> {
        let Some(object) = n.child_by_field_name("object") else {
            return Vec::new();
        };
        let called = n.kind() == "method_invocation";
        let Some(constant) = n.child_by_field_name(if called { "name" } else { "field" }) else {
            return Vec::new();
        };
        let found = if called {
            self.class_of(object, scope, javalib::auth0_class)
        } else {
            self.class_of(object, scope, javalib::jose_class)
        };
        let Some((provider, confidence, import)) = found else {
            return Vec::new();
        };
        // A constant may be compared with, not used.
        let confidence = self.rate(if called { confidence } else { Confidence::Inferred });
        let name = self.text_of(constant);
        if name.is_empty() {
            return Vec::new();
        }
        let path = super::squeeze(self.text(object));
        let short = match path.rsplit_once('.') {
            Some((before, last)) if !before.ends_with("Jwts") => last.to_owned(),
            Some((_, last)) => format!("Jwts.{last}"),
            None => path.clone(),
        };
        let at = call_span(n);
        let call = || Call {
            language: "java",
            list: None,
            import: import.clone(),
            at: at.clone(),
            provider,
            confidence,
            symbol: format!("{short}.{name}"),
        };
        let mut params = BTreeMap::new();
        text_param(&mut params, "name", name, Via::Import, confidence);
        match javalib::jose(name) {
            Jose::Nothing => Vec::new(),
            Jose::Is(says) => {
                let why = UnresolvedReason::DynamicValue;
                let basis = Basis {
                    params,
                    at: at.clone(),
                    value: None,
                    via: Via::Import,
                    confidence,
                    role: role(says.role, confidence),
                    sized: None,
                };
                shape(says, why, basis, &Size::Unknown(why))
                    .into_iter()
                    .map(|f| (call(), f))
                    .collect()
            }
            // Another method, or a nested type such as `Family`.
            Jose::Other
                if called
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') =>
            {
                Vec::new()
            }
            Jose::Other => {
                let mut x = unresolved(
                    UnresolvedReason::UnsupportedSyntax,
                    Resolved::unknown(UnresolvedReason::Ambiguous),
                    at.clone(),
                );
                x.params = params;
                vec![(call(), x)]
            }
        }
    }
}

/// Adds to `d`, a mode, a padding, a buffer or a signer, what is inside it.
fn around(d: &mut Described, held: Result<Described, UnresolvedReason>) {
    let held = match held {
        Ok(x) => x,
        Err(why) => {
            d.name = None;
            d.why = why;
            return;
        }
    };
    let outer = d.says;
    d.says = Mapped {
        role: outer.role.or(held.says.role),
        mode: outer.mode.or(held.says.mode),
        padding: outer.padding.or(held.says.padding),
        ..held.says
    };
    if d.made.class.buffer && held.block && d.says.mode.is_none() && !held.other_mode {
        d.says.mode = Some("ecb");
    }
    d.other_mode |= held.other_mode && outer.mode.is_none();
    d.block = held.block;
    d.name = held.name;
    d.why = held.why;
    d.confidence = weaker(d.confidence, held.confidence);
}

fn role(r: Option<Role>, confidence: Confidence) -> Resolved<Role> {
    match r {
        Some(r) => known(r, Via::Import, confidence),
        None => Resolved::unknown(UnresolvedReason::Ambiguous),
    }
}

/// The set a generic name is given: `ML-KEM` with `MLKEMParameters.ml_kem_768`.
pub(super) fn with_set(m: Mapped, generic: &str, size: &Size) -> Option<(Mapped, Range<usize>)> {
    if m.open != Open::Set {
        return None;
    }
    let (set, at) = super::parameter_set(generic, size)?;
    let x = jca::parameter_set(&set)?;
    // `ML-KEM` is not set to X25519.
    (x.role == m.role && m.id.is_none_or(|g| x.id.is_some_and(|i| i.starts_with(g)))).then_some((x, at))
}
