//! OpenSSL values that several server formats pass through: group lists,
//! TLS 1.3 suite lists and configuration commands, as facts.

use crate::common::{Draft, Use};
use crate::tls;
use fx_core::{Confidence, ExtractError, FactSink, LimitKind, ProtocolVersion, Role, Setting, UnresolvedReason};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

/// Charges the values a statement carries beyond its first to the node
/// budget. Each word is a value, and a word with `:` or `/` one per
/// element, so with its own node a statement costs one node per value: a
/// list of 12,000 groups is 12,000 nodes, not one (audit GA-08).
pub(crate) fn charge_values(budget: &mut u64, args: &[Token<'_>]) -> Result<(), ExtractError> {
    let values: usize = args
        .iter()
        .map(|a| 1 + a.text.bytes().filter(|b| matches!(b, b':' | b'/')).count())
        .sum();
    let extra = u64::try_from(values.saturating_sub(1)).unwrap_or(u64::MAX);
    *budget = budget
        .checked_sub(extra)
        .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
    Ok(())
}

/// An OpenSSL configuration command passed through a server directive
/// (nginx `ssl_conf_command`, Apache `SSLOpenSSLConfCmd`): `<command>
/// <value>`. Command names match without case, as OpenSSL matches them in
/// file mode (`ssl/ssl_conf.c`).
pub(crate) fn conf_command(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    directive: &Range<usize>,
    args: &[Token<'_>],
) -> Result<(), ExtractError> {
    let [command, value] = args else {
        return d.listed(sink, directive, UnresolvedReason::UnsupportedSyntax, None);
    };
    let d = d.with_command(&command.text);
    match command.text.to_ascii_lowercase().as_str() {
        "groups" | "curves" | "ecdhparameters" => groups(sink, &d, value),
        "ciphersuites" => suites(sink, &d, value),
        "cipherstring" => selector(sink, &d, value),
        "minprotocol" => bound(sink, &d, value, Setting::MinVersion),
        "maxprotocol" => bound(sink, &d, value, Setting::MaxVersion),
        "protocol" => protocol_command(sink, &d, value),
        // SignatureAlgorithms and the rest: listed until their facts exist.
        _ => d.listed(sink, &command.range, UnresolvedReason::UnsupportedSyntax, None),
    }
}

/// An OpenSSL cipher string (`HIGH:!aNULL`): a `cipher-selector` with its
/// tokens in order (Q-E30). Only the library resolves the set.
pub(crate) fn selector(sink: &mut FactSink<'_>, d: &Draft<'_>, value: &Token<'_>) -> Result<(), ExtractError> {
    if value.text.contains('$') {
        return d.listed(sink, &value.range, UnresolvedReason::ConfigIndirection, None);
    }
    let items = tls::selector_items(&value.text);
    d.setting(sink, &value.range, Setting::CipherSelector, Vec::new(), &items)
}

/// One version bound (`MinProtocol TLSv1.2`, HAProxy `ssl-min-ver`). `None`
/// or an unknown name is listed.
pub(crate) fn bound(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    value: &Token<'_>,
    setting: Setting,
) -> Result<(), ExtractError> {
    match tls::version(&value.text) {
        Some(v) => d.setting(sink, &value.range, setting, vec![v], &[]),
        None => d.listed(sink, &value.range, reason(&value.text), None),
    }
}

/// The enabled versions, every one named (nginx `ssl_protocols`, Apache
/// `SSLProtocol TLSv1.2 TLSv1.3`). An unknown name or a variable lists the
/// directive instead.
pub(crate) fn enabled(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    directive: &Range<usize>,
    names: &[Token<'_>],
) -> Result<(), ExtractError> {
    let versions: Option<Vec<ProtocolVersion>> = names.iter().map(|t| tls::version(&t.text)).collect();
    match (versions, names.first(), names.last()) {
        (Some(v), Some(first), Some(last)) => {
            d.setting(sink, &(first.range.start..last.range.end), Setting::Versions, v, &[])
        }
        _ => {
            let any_variable = names.iter().any(|t| t.text.contains('$'));
            let why = if any_variable { "$" } else { "" };
            d.listed(sink, directive, reason(why), None)
        }
    }
}

/// Parses an OpenSSL `Protocol` command value into `(Setting::Versions |
/// Setting::DisabledVersions, versions)`.
pub(crate) fn parse_protocol_command(text: &str) -> Option<(Setting, Vec<ProtocolVersion>)> {
    let entries: Vec<&str> = text.split([',', ' ']).filter(|e| !e.is_empty()).collect();
    let is_all =
        |e: &str| e.eq_ignore_ascii_case("all") || e.eq_ignore_ascii_case("+all") || e.eq_ignore_ascii_case("-all");
    let last_all = entries.iter().rposition(|e| is_all(e));
    match last_all.and_then(|i| entries.get(i).map(|e| (i, *e))) {
        Some((i, e)) if e.eq_ignore_ascii_case("-all") => {
            let mut on: Vec<ProtocolVersion> = Vec::new();
            let mut ok = true;
            for &entry in entries.get(i + 1..).unwrap_or_default() {
                if let Some(name) = entry.strip_prefix('-') {
                    match tls::version(name) {
                        Some(v) => on.retain(|x| *x != v),
                        None => {
                            ok = false;
                            break;
                        }
                    }
                } else {
                    let name = entry.strip_prefix('+').unwrap_or(entry);
                    match tls::version(name) {
                        Some(v) => {
                            if !on.contains(&v) {
                                on.push(v);
                            }
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
            }
            ok.then_some((Setting::Versions, on))
        }
        other => {
            let rest = match other {
                Some((i, _)) => entries.get(i + 1..).unwrap_or_default(),
                None => entries.as_slice(),
            };
            rest.iter()
                .map(|e| e.strip_prefix('-').and_then(tls::version))
                .collect::<Option<Vec<_>>>()
                .map(|v| (Setting::DisabledVersions, v))
        }
    }
}

/// OpenSSL's `Protocol` command (`SSL_CONF_cmd(3)`, `ssl/ssl_conf.c:163-191,
/// 281-298` at `fc9cc24`): every version is on by default, `+X` or bare `X`
/// enables, `-X` disables, and `-ALL` disables every version. After the last
/// `-ALL` (with no later `ALL`/`+ALL`), the edits give the exact enabled set
/// (`versions`); otherwise `-X` entries alone (or after `ALL`/`+ALL`) give
/// `disabled-versions`. Anything else (enabling alone has no effect; an empty
/// result; an unknown name) is listed.
pub(crate) fn protocol_command(sink: &mut FactSink<'_>, d: &Draft<'_>, value: &Token<'_>) -> Result<(), ExtractError> {
    match parse_protocol_command(&value.text) {
        Some((setting, versions)) if !versions.is_empty() => d.setting(sink, &value.range, setting, versions, &[]),
        _ => d.listed(sink, &value.range, reason(&value.text), None),
    }
}

/// `config-indirection` for a value that names a variable.
pub(crate) fn reason(value: &str) -> UnresolvedReason {
    if value.contains('$') {
        UnresolvedReason::ConfigIndirection
    } else {
        UnresolvedReason::UnsupportedSyntax
    }
}

/// One fact per group of an OpenSSL group list, in its configured place (X20).
pub(crate) fn groups(sink: &mut FactSink<'_>, d: &Draft<'_>, list: &Token<'_>) -> Result<(), ExtractError> {
    if list.text.contains('$') {
        // A variable: the whole list is one member that cannot be named or placed.
        return d.member(
            sink,
            &list.range,
            UnresolvedReason::ConfigIndirection,
            &list.text,
            None,
            None,
        );
    }
    let Some(groups) = tls::groups(&list.text) else {
        // OpenSSL refuses the list, so the server does not start with it.
        return d.listed(sink, &list.range, UnresolvedReason::ParseError, None);
    };
    if groups.is_empty() {
        // Blank, or every group removed: valid, and no group offered. Stated,
        // never silent (GA-19).
        return d.listed(sink, &list.range, UnresolvedReason::UnsupportedSyntax, None);
    }
    for g in groups {
        let range = list.inner(&g.name);
        let name = list.text.get(g.name.clone()).unwrap_or_default();
        // DEFAULT and names with no registry id are members all the same: an
        // assessment must see them to know the list is open (ADR-0009 §3).
        if g.default {
            d.member(
                sink,
                &range,
                UnresolvedReason::ConfigIndirection,
                name,
                g.position,
                Some(g.tuple),
            )?;
            continue;
        }
        match tls::group_id(name) {
            None => d.member(
                sink,
                &range,
                UnresolvedReason::UnsupportedSyntax,
                name,
                g.position,
                Some(g.tuple),
            )?,
            Some(id) => d.used(
                sink,
                &range,
                &Use {
                    id,
                    role: Role::KeyEstablishment,
                    name,
                    position: g.position,
                    tuple: Some(g.tuple),
                    mode: None,
                    key_bits: tls::group_bits(name),
                },
            )?,
        }
    }
    Ok(())
}

/// TLS 1.3 suites: each gives its AEAD and its key-schedule hash, in place.
/// Names are trimmed of spaces and a repeat adds nothing, as OpenSSL reads the
/// list. An empty list (TLS 1.3 suites off) or one of only separators
/// (refused) is listed, never silent (GA-19).
pub(crate) fn suites(sink: &mut FactSink<'_>, d: &Draft<'_>, list: &Token<'_>) -> Result<(), ExtractError> {
    if list.text.contains('$') {
        return d.listed(sink, &list.range, UnresolvedReason::ConfigIndirection, None);
    }
    let mut position: u64 = 0;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for name_range in tls::elements(&list.text, 0..list.text.len(), b':') {
        let Some(part) = list.text.get(name_range.clone()).filter(|p| !p.is_empty()) else {
            continue;
        };
        if !seen.insert(part.to_ascii_uppercase()) {
            continue;
        }
        position = position.saturating_add(1);
        let range = list.inner(&name_range);
        match tls::suite(part) {
            Some((cipher, mode, hash)) => {
                let at = |id, role, mode| Use {
                    id,
                    role,
                    name: part,
                    position: Some(position),
                    tuple: None,
                    mode,
                    key_bits: None,
                };
                d.used(sink, &range, &at(cipher, Role::SymmetricEncryption, mode))?;
                d.used(sink, &range, &at(hash, Role::Hash, None))?;
            }
            None => d.listed(sink, &range, UnresolvedReason::UnsupportedSyntax, Some(part))?,
        }
    }
    if seen.is_empty() {
        let why = if list.text.is_empty() {
            UnresolvedReason::UnsupportedSyntax
        } else {
            UnresolvedReason::ParseError
        };
        d.listed(sink, &list.range, why, None)?;
    }
    Ok(())
}

/// TLS signature algorithm lists (`SignatureAlgorithms`,
/// `ClientSignatureAlgorithms`): `:`-separated names, optional `?` prefix,
/// matched without case as OpenSSL reads them (`ssl/t1_lib.c:3902-4024` at
/// `fc9cc24`). Duplicates add nothing; each known scheme emits its signature
/// algorithm and (when non-intrinsic) its hash at the same `position`. Unknown
/// entries (including `?nonex`) are listed as `unsupported-syntax`, never
/// dropped.
///
/// In TLS 1.3 (RFC 8446 §4.2.3), codepoints `0x0403`/`0x0503`/`0x0603`
/// (`ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`,
/// and their `ECDSA+SHA*` aliases) bind the curve; in TLS 1.2 (RFC 5246 /
/// RFC 8422) they constrain only `(hash, ECDSA)`. When `tls13_only` is `false`,
/// those three ECDSA curve facts carry `Confidence::Inferred` (their hashes
/// stay `Proven`).
pub(crate) fn sigalgs(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    list: &Token<'_>,
    tls13_only: bool,
) -> Result<(), ExtractError> {
    if list.text.contains('$') {
        return d.listed(sink, &list.range, UnresolvedReason::ConfigIndirection, None);
    }
    if list.text.trim().is_empty() {
        return d.listed(sink, &list.range, UnresolvedReason::UnsupportedSyntax, None);
    }
    let mut position: u64 = 0;
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    let mut emitted = false;
    for name_range in tls::elements(&list.text, 0..list.text.len(), b':') {
        let Some(part) = list.text.get(name_range.clone()).filter(|p| !p.is_empty()) else {
            continue;
        };
        let (inner_range, inner) = if let Some(rest) = part.strip_prefix('?') {
            (name_range.start + 1..name_range.end, rest)
        } else {
            (name_range.clone(), part)
        };
        let range = list.inner(&name_range);
        if inner.len() > tls::SIGALG_NAME_MAX || inner.ends_with('+') || inner.starts_with('+') {
            emitted = true;
            d.listed(sink, &range, UnresolvedReason::ParseError, Some(part))?;
            continue;
        }
        match tls::sigalg(inner) {
            Some((key, sig_id, hash_id)) => {
                if !seen.insert(key) {
                    continue;
                }
                position = position.saturating_add(1);
                emitted = true;
                let inner_span = list.inner(&inner_range);
                let make = |id, role| Use {
                    id,
                    role,
                    name: inner,
                    position: Some(position),
                    tuple: None,
                    mode: None,
                    key_bits: None,
                };
                let curve_tls13_only = matches!(sig_id, "ecdsa-p256" | "ecdsa-p384" | "ecdsa-p521");
                let sig_conf = if curve_tls13_only && !tls13_only {
                    Confidence::Inferred
                } else {
                    Confidence::Proven
                };
                d.used_with_confidence(sink, &inner_span, &make(sig_id, Role::DigitalSignature), sig_conf)?;
                if let Some(h) = hash_id {
                    d.used(sink, &inner_span, &make(h, Role::Hash))?;
                }
            }
            None => {
                emitted = true;
                d.listed(sink, &range, UnresolvedReason::UnsupportedSyntax, Some(part))?;
            }
        }
    }
    if !emitted {
        d.listed(sink, &list.range, UnresolvedReason::ParseError, None)?;
    }
    Ok(())
}

/// One word of the file: its bytes in the file, and its text with quotes
/// removed and `\"`, `\'` and `\\` unescaped inside them.
#[derive(Debug)]
pub(crate) struct Token<'a> {
    pub(crate) range: Range<usize>,
    pub(crate) text: Cow<'a, str>,
    /// Where `text` starts in the file, when `text` is a plain slice of it.
    pub(crate) plain_at: Option<usize>,
}

impl Token<'_> {
    /// The file range of `part`, a range of `text`; the whole token when the
    /// text was unescaped and no longer lines up with the file.
    pub(crate) fn inner(&self, part: &Range<usize>) -> Range<usize> {
        match self.plain_at {
            Some(at) => at + part.start..at + part.end,
            None => self.range.clone(),
        }
    }
}
