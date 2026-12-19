//! OpenSSL configuration files (`openssl.cnf`, QUEUE B-02b): `openssl_conf` /
//! `nodejs_conf` chains, `ssl_conf` sections, `SSL_CONF_cmd` directives,
//! `providers`, `alg_section`, `.include`, `.pragma`, `$var` / `${section::var}`
//! expansion, quoting, escapes, and line continuations.
//!
//! Primary sources, read 2026-12-13 at OpenSSL commit `fc9cc24` (corpus):
//! - syntax, line continuations, comments, `[ section ]`, `.pragma`, `.include`,
//!   `str_copy` quotes/escapes/`$var` expansion, `MAX_CONF_VALUE_LENGTH` (65,536):
//!   `crypto/conf/conf_def.c:43, 332-556, 602-791` and `crypto/conf/keysets.pl:33-47`;
//! - section lookup and overwrite semantics (`_CONF_add_string`, `_CONF_get_string`):
//!   `crypto/conf/conf_api.c:56-101`;
//! - `ssl_conf` module chain and `skip_dot` (`1.Groups` -> `Groups`):
//!   `crypto/conf/conf_ssl.c:90-145` and `ssl/ssl_mcnf.c`;
//! - `SSL_CONF_cmd` table, case-insensitive file-mode matching, `ECDHParameters`
//!   `Automatic` / single-group rule, `Protocol`, `MinProtocol`, `MaxProtocol`:
//!   `ssl/ssl_conf.c:240-376, 763-846, 950`;
//! - `SignatureAlgorithms` / `ClientSignatureAlgorithms`:
//!   `ssl/t1_lib.c:2141-2283, 3902-4024` and `providers/common/capabilities.c:342-365`;
//! - providers (`providers` -> `[provider_sect]` -> `activate`, `identity`) and
//!   dotted module names (`module_find`):
//!   `crypto/provider_conf.c:59-66, 276-402` and `crypto/conf/conf_mod.c:362-379,
//!   732-757` (`ossl_conf_parse_bool`).
//!
//! Includes are never followed and process environment variables (`$ENV::*`)
//! are never read (ADR-0004, R11, D6): both emit `config-indirection` facts
//! so nothing is silently dropped (R2).

use crate::common::{Draft, offset};
use crate::tls;
use crate::values::{
    Token, bound, charge_values, groups, parse_protocol_command, protocol_command, reason, selector, sigalgs, suites,
};
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, ProtocolVersion, Setting,
    UnresolvedReason,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Reads TLS, provider, and include settings of OpenSSL `.cnf` files.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpensslConf;

/// OpenSSL's `MAX_CONF_VALUE_LENGTH` (`crypto/conf/conf_def.c:43` at `fc9cc24`).
const MAX_CONF_VALUE_LENGTH: usize = 65_536;

/// `SSL_CONF_cmd` file-mode directives that state no cryptographic algorithm
/// (`ssl/ssl_conf.c:805-846` at `fc9cc24`): certificate/key/CA paths, verify
/// mode, handshake options, padding, and ticket counts.
pub const NOT_ALGORITHMS: &[&str] = &[
    "certificate",
    "chaincafile",
    "chaincapath",
    "chaincastore",
    "clientcafile",
    "clientcapath",
    "clientcastore",
    "numtickets",
    "options",
    "privatekey",
    "recordpadding",
    "requestcafile",
    "requestcapath",
    "requestcastore",
    "serverinfofile",
    "verifycafile",
    "verifycapath",
    "verifycastore",
    "verifymode",
];

/// `SSL_CONF_cmd` directives that state or constrain algorithms (matched
/// without case after `skip_dot`, `ssl/ssl_conf.c:795-804, 841`).
const SSL_ALGO_COMMANDS: &[&str] = &[
    "cipherstring",
    "ciphersuites",
    "clientsignaturealgorithms",
    "curves",
    "dhparameters",
    "ecdhparameters",
    "groups",
    "maxprotocol",
    "minprotocol",
    "protocol",
    "signaturealgorithms",
];

/// Strips a leading dotted prefix up to and including the first `.`, as
/// OpenSSL's `skip_dot` does (`crypto/conf/conf_ssl.c:113`,
/// `crypto/provider_conf.c:59-66` at `fc9cc24`).
fn skip_dot(name: &str) -> &str {
    match name.split_once('.') {
        Some((_, rest)) => rest,
        None => name,
    }
}

/// Strips a trailing `.suffix` at the last `.`, as OpenSSL's `module_find`
/// does (`crypto/conf/conf_mod.c:362-379` at `fc9cc24`), so `ssl_conf.x`
/// runs the `ssl_conf` module.
fn module_base(name: &str) -> &str {
    match name.rsplit_once('.') {
        Some((base, _)) => base,
        None => name,
    }
}

/// ASCII whitespace in `keysets.pl:41` (`[ \t\r\n]`).
fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Identifier bytes in `keysets.pl:36-40` (`[0-9A-Za-z_!.\x25&*+,/;?@^~|-]`)
/// plus `$` when `.pragma dollarid:on` is active (`conf_def.c:717-718`).
fn is_alnum(b: u8, dollarid: bool) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'!'
                | b'.'
                | b'%'
                | b'&'
                | b'*'
                | b'+'
                | b','
                | b'/'
                | b';'
                | b'?'
                | b'@'
                | b'^'
                | b'~'
                | b'|'
                | b'-'
        )
        || (dollarid && b == b'$')
}

fn is_quote(b: u8) -> bool {
    matches!(b, b'\'' | b'"' | b'`')
}

/// OpenSSL's `ossl_conf_parse_bool` (`crypto/conf/conf_mod.c:732-757` at
/// `fc9cc24`): exact case-sensitive matches.
fn parse_openssl_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "yes" | "YES" | "true" | "TRUE" | "on" | "ON" => Some(true),
        "0" | "no" | "NO" | "false" | "FALSE" | "off" | "OFF" => Some(false),
        _ => None,
    }
}

/// `.pragma` boolean parser (`parsebool` in `crypto/conf/conf_def.c:236-247` at
/// `fc9cc24`): `"on" | "true"` or `"off" | "false"`, case-sensitive.
fn parse_pragma_bool(s: &str) -> Option<bool> {
    match s {
        "on" | "true" => Some(true),
        "off" | "false" => Some(false),
        _ => None,
    }
}

fn is_ssl_algo_command(cmd: &str) -> bool {
    SSL_ALGO_COMMANDS.iter().any(|k| cmd.eq_ignore_ascii_case(k))
}

fn is_not_algorithm(cmd: &str) -> bool {
    NOT_ALGORITHMS.iter().any(|k| cmd.eq_ignore_ascii_case(k))
}

/// True when `trimmed` (after leading ASCII whitespace) starts with `.include`
/// or `.pragma` followed by ASCII whitespace or `=` (`conf_def.c:392, 436`).
fn has_dot_directive(trimmed: &[u8], keyword: &[u8]) -> bool {
    let Some(rest) = trimmed.strip_prefix(keyword) else {
        return false;
    };
    rest.first().copied().is_some_and(|b| is_ws(b) || b == b'=')
}

fn trim_ascii_ws(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if is_ws(first) {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if is_ws(last) {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

/// Zero-allocation byte scan for `accepts`: checks for `.include`, `.pragma`,
/// OpenSSL root/module keys (`openssl_conf`, `nodejs_conf`, `ssl_conf`,
/// `providers`, `alg_section`, `default_properties`, `fips_mode`, `activate`,
/// including dotted module names such as `ssl_conf.x`), or any `SSL_CONF_cmd`
/// algorithm directive written as `key = value`. Works on raw bytes so a
/// non-UTF-8 (e.g. Latin-1) comment never silently skips the file (R2).
fn looks_like_openssl_cnf(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    for raw_line in bytes.split(|&b| b == b'\n') {
        let mut line = raw_line;
        while let Some(&first) = line.first() {
            if matches!(first, b' ' | b'\t' | b'\r') {
                line = &line[1..];
            } else {
                break;
            }
        }
        if line.is_empty() || line[0] == b'#' || line[0] == b'[' {
            continue;
        }
        if has_dot_directive(line, b".include") || has_dot_directive(line, b".pragma") {
            return true;
        }
        // Locate `=` before any unquoted `#`.
        let mut eq = None;
        let mut i = 0;
        let mut quote: Option<u8> = None;
        while i < line.len() {
            let b = line[i];
            if let Some(q) = quote {
                if b == b'\\' && i + 1 < line.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            } else if b == b'\\' && i + 1 < line.len() {
                i += 2;
                continue;
            } else if is_quote(b) {
                quote = Some(b);
            } else if b == b'#' {
                break;
            } else if b == b'=' {
                eq = Some(i);
                break;
            }
            i += 1;
        }
        let Some(eq_pos) = eq else { continue };
        let lhs = trim_ascii_ws(line.get(..eq_pos).unwrap_or_default());
        let raw_key_bytes = match lhs.windows(2).position(|w| w == b"::") {
            Some(pos) => trim_ascii_ws(lhs.get(pos + 2..).unwrap_or_default()),
            None => lhs,
        };
        let Ok(raw_key) = std::str::from_utf8(raw_key_bytes) else {
            continue;
        };
        if matches!(
            raw_key,
            "openssl_conf"
                | "nodejs_conf"
                | "ssl_conf"
                | "providers"
                | "alg_section"
                | "default_properties"
                | "fips_mode"
        ) || matches!(module_base(raw_key), "ssl_conf" | "providers" | "alg_section")
        {
            return true;
        }
        let key = skip_dot(raw_key);
        if key == "activate" || is_ssl_algo_command(key) {
            return true;
        }
    }
    false
}

impl Extractor for OpensslConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-openssl").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        // 3: schema 1.4.
        // 4: schema 1.5 (B-02f).
        4
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        if !file.is_text() {
            return false;
        }
        let name = file.path().as_str().rsplit('/').next().unwrap_or_default();
        if !(name.ends_with(".cnf") || name.starts_with("openssl.cnf")) {
            return false;
        }
        looks_like_openssl_cnf(file.bytes())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        if u64::try_from(bytes.len()).map_or(true, |n| n > limits.max_bytes) {
            return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
        }
        let mut budget = limits.max_nodes;
        let mut decoded_budget = usize::try_from(limits.max_bytes).unwrap_or(usize::MAX);
        let doc = parse(bytes, &mut budget, &mut decoded_budget)?;
        extract_doc(&doc, sink, limits, &mut budget)
    }
}

/// One parsed `key = value` entry inside a section.
struct Entry<'a> {
    key: String,
    key_range: Range<usize>,
    directive_range: Range<usize>,
    value: Token<'a>,
}

/// One section's entries in effective order, with an O(log n) index for
/// overwrites (`_CONF_add_string`) and variable lookups (`_CONF_get_string`).
#[derive(Default)]
struct Section<'a> {
    /// Effective entries in insertion/overwrite order (`None` = tombstoned).
    entries: Vec<Option<Entry<'a>>>,
    /// Exact key -> current slot in `entries`.
    index: BTreeMap<String, usize>,
}

impl<'a> Section<'a> {
    fn get_value(&self, key: &str) -> Option<&str> {
        let &slot = self.index.get(key)?;
        self.entries.get(slot)?.as_ref().map(|e| e.value.text.as_ref())
    }

    fn insert(&mut self, entry: Entry<'a>) {
        let slot = self.entries.len();
        if let Some(old) = self.index.insert(entry.key.clone(), slot)
            && let Some(prev) = self.entries.get_mut(old)
        {
            *prev = None;
        }
        self.entries.push(Some(entry));
    }

    fn iter(&self) -> impl Iterator<Item = &Entry<'a>> {
        self.entries.iter().filter_map(Option::as_ref)
    }
}

/// One `.include <path>` directive, recorded in file order without reading the
/// filesystem (ADR-0004, R11).
struct Include {
    directive_range: Range<usize>,
    path_range: Range<usize>,
    path: String,
}

/// Parsed OpenSSL configuration document.
struct Doc<'a> {
    /// Section name -> entries in effective order (overwrite moves to end,
    /// matching `_CONF_add_string` in `crypto/conf/conf_api.c:56-68`).
    sections: BTreeMap<String, Section<'a>>,
    /// Section order as first encountered, for deterministic scanning of
    /// `ssl_conf` references.
    section_order: Vec<String>,
    /// All `.include` directives in file order.
    includes: Vec<Include>,
}

/// One logical line assembled after `\` line continuation (`conf_def.c:332-344`).
struct LogicalLine<'a> {
    /// Joined bytes (borrowed directly from the file when there was no continuation).
    content: Cow<'a, [u8]>,
    /// Byte offset in the original file where `content` starts (only exact when
    /// `content` is `Cow::Borrowed`, i.e. no continuation).
    base_offset: usize,
    /// Exact span in the original file covering the raw lines of this logical line.
    file_range: Range<usize>,
}

fn charge_one(budget: &mut u64) -> Result<(), ExtractError> {
    *budget = budget
        .checked_sub(1)
        .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
    Ok(())
}

/// Splits `bytes` into logical lines, joining trailing unescaped `\`
/// continuations (`crypto/conf/conf_def.c:332-344` at `fc9cc24`).
fn read_logical_lines(bytes: &[u8]) -> Vec<LogicalLine<'_>> {
    let mut lines = Vec::new();
    let start_pos = if bytes.starts_with(b"\xef\xbb\xbf") { 3 } else { 0 };
    let mut pos = start_pos;

    while pos < bytes.len() {
        let logical_start = pos;
        let mut owned: Option<Vec<u8>> = None;
        let mut single_slice: Option<(usize, usize)> = None;
        let mut logical_end;

        loop {
            let line_start = pos;
            let mut nl = pos;
            while nl < bytes.len() && bytes[nl] != b'\n' {
                nl += 1;
            }
            let mut line_end = nl;
            if line_end > line_start && bytes[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            logical_end = line_end;
            pos = if nl < bytes.len() { nl + 1 } else { nl };

            // Line continuation: trailing `\` not preceded by `\` (conf_def.c:338).
            let raw_bytes = bytes.get(line_start..line_end).unwrap_or_default();
            let continues = !raw_bytes.is_empty()
                && raw_bytes[raw_bytes.len() - 1] == b'\\'
                && (raw_bytes.len() <= 1 || raw_bytes[raw_bytes.len() - 2] != b'\\');

            if continues {
                let without_slash = raw_bytes.get(..raw_bytes.len() - 1).unwrap_or_default();
                match &mut owned {
                    Some(buf) => buf.extend_from_slice(without_slash),
                    None => owned = Some(without_slash.to_vec()),
                }
                if pos >= bytes.len() {
                    break;
                }
            } else {
                match &mut owned {
                    Some(buf) => buf.extend_from_slice(raw_bytes),
                    None => single_slice = Some((line_start, line_end)),
                }
                break;
            }
        }

        let content = match owned {
            Some(s) => Cow::Owned(s),
            None => {
                let (s, e) = single_slice.unwrap_or((logical_start, logical_end));
                Cow::Borrowed(bytes.get(s..e).unwrap_or_default())
            }
        };
        lines.push(LogicalLine {
            content,
            base_offset: logical_start,
            file_range: logical_start..logical_end,
        });
    }
    lines
}

/// Strips `#` comments outside quotes and escapes (`clear_comments`,
/// `crypto/conf/conf_def.c:602-637` at `fc9cc24`). Returns the byte length of
/// the non-comment prefix of `bytes`.
fn strip_comments_len(bytes: &[u8]) -> usize {
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
        } else if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
        } else if is_quote(b) {
            quote = Some(b);
            i += 1;
        } else if b == b'#' {
            return i;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

/// Looks up `(section, name)` with fallback to `("default", name)` matching
/// `_CONF_get_string` (`crypto/conf/conf_api.c:76-101` at `fc9cc24`).
fn resolve_var<'a>(doc: &'a Doc<'_>, section: &str, name: &str) -> Option<&'a str> {
    doc.sections
        .get(section)
        .and_then(|s| s.get_value(name))
        .or_else(|| doc.sections.get("default").and_then(|s| s.get_value(name)))
}

/// Decodes a value according to OpenSSL `str_copy` (`conf_def.c:639-791` at
/// `fc9cc24`). Returns `(decoded_text, is_plain)` where `is_plain` is `true`
/// when no quoting, escape, variable expansion, or invalid UTF-8 transformed
/// the bytes.
///
/// Unresolved variables (`$ENV::*`, unset names) are preserved as literal
/// `$...` so downstream directives emit `config-indirection` rather than
/// aborting the whole file. Unclosed quotes read to the end of the line,
/// matching `str_copy` (`conf_def.c:651-664`). Unclosed `${...` or `$(...` are
/// `Malformed`. Single values over `MAX_CONF_VALUE_LENGTH` (65,536) and total
/// decoded bytes over `decoded_budget` (`limits.max_bytes`) return
/// `LimitExceeded(Bytes)`.
fn decode_value(
    raw: &[u8],
    raw_file_offset: usize,
    section: &str,
    dollarid: bool,
    doc: &Doc<'_>,
    decoded_budget: &mut usize,
) -> Result<(String, bool), ExtractError> {
    let mut out = String::with_capacity(raw.len().min(*decoded_budget));
    let mut i = 0;
    let mut plain = true;

    while i < raw.len() {
        let b = raw[i];
        if is_quote(b) {
            plain = false;
            let q = b;
            i += 1;
            while i < raw.len() {
                if raw[i] == b'\\' {
                    i += 1;
                    if i >= raw.len() {
                        break;
                    }
                    let (ch, len, _) = next_byte_char(raw, i);
                    push_checked(&mut out, ch, decoded_budget)?;
                    i += len;
                } else if raw[i] == q {
                    i += 1;
                    break;
                } else {
                    let (ch, len, _) = next_byte_char(raw, i);
                    push_checked(&mut out, ch, decoded_budget)?;
                    i += len;
                }
            }
        } else if b == b'\\' {
            plain = false;
            i += 1;
            if i >= raw.len() {
                break;
            }
            let (ch, len, _) = next_byte_char(raw, i);
            let mapped = match ch {
                'r' => '\r',
                'n' => '\n',
                'b' => '\x08',
                't' => '\t',
                other => other,
            };
            push_checked(&mut out, mapped, decoded_budget)?;
            i += len;
        } else if b == b'$' && (!dollarid || raw.get(i + 1).copied().is_some_and(|n| n == b'{' || n == b'(')) {
            plain = false;
            let var_start = i;
            let open_at = raw_file_offset.saturating_add(i);
            i += 1;
            let close_delim = match raw.get(i).copied() {
                Some(b'{') => {
                    i += 1;
                    Some(b'}')
                }
                Some(b'(') => {
                    i += 1;
                    Some(b')')
                }
                _ => None,
            };
            let first_start = i;
            while i < raw.len() && is_alnum(raw[i], dollarid) {
                i += 1;
            }
            let (var_sect, var_name) = if raw.get(i..i + 2) == Some(b"::") {
                let sect = std::str::from_utf8(raw.get(first_start..i).unwrap_or_default()).unwrap_or_default();
                i += 2;
                let name_start = i;
                while i < raw.len() && is_alnum(raw[i], dollarid) {
                    i += 1;
                }
                let name = std::str::from_utf8(raw.get(name_start..i).unwrap_or_default()).unwrap_or_default();
                (sect, name)
            } else {
                let name = std::str::from_utf8(raw.get(first_start..i).unwrap_or_default()).unwrap_or_default();
                (section, name)
            };
            if let Some(delim) = close_delim {
                if raw.get(i) != Some(&delim) {
                    return Err(ExtractError::Malformed { at: offset(open_at) });
                }
                i += 1;
            }
            // Never read process environment variables (D6 / R11): $ENV::* is
            // always unresolved config indirection.
            let resolved = if var_sect == "ENV" || var_name.is_empty() {
                None
            } else {
                resolve_var(doc, var_sect, var_name)
            };
            if let Some(val) = resolved {
                push_str_checked(&mut out, val, decoded_budget)?;
            } else {
                // Keep literal `$...` so downstream directives emit ConfigIndirection.
                let literal = std::str::from_utf8(raw.get(var_start..i).unwrap_or(b"$")).unwrap_or("$");
                push_str_checked(&mut out, literal, decoded_budget)?;
            }
        } else {
            let (ch, len, valid) = next_byte_char(raw, i);
            if !valid {
                plain = false;
            }
            push_checked(&mut out, ch, decoded_budget)?;
            i += len;
        }
    }
    Ok((out, plain))
}

/// Decodes one UTF-8 character at `bytes[i]` in O(1) time (inspecting at most
/// 4 bytes). An invalid UTF-8 byte decodes as `U+FFFD` with length 1 and
/// `valid = false`.
fn next_byte_char(bytes: &[u8], i: usize) -> (char, usize, bool) {
    let b0 = bytes[i];
    if b0 < 0x80 {
        return (char::from(b0), 1, true);
    }
    let end = i.saturating_add(4).min(bytes.len());
    let window = &bytes[i..end];
    match std::str::from_utf8(window) {
        Ok(s) => s
            .chars()
            .next()
            .map_or(('\u{FFFD}', 1, false), |c| (c, c.len_utf8(), true)),
        Err(e) if e.valid_up_to() > 0 => std::str::from_utf8(&window[..e.valid_up_to()])
            .ok()
            .and_then(|s| s.chars().next())
            .map_or(('\u{FFFD}', 1, false), |c| (c, c.len_utf8(), true)),
        Err(_) => ('\u{FFFD}', 1, false),
    }
}

fn charge_decoded(decoded_budget: &mut usize, n: usize) -> Result<(), ExtractError> {
    *decoded_budget = decoded_budget
        .checked_sub(n)
        .ok_or(ExtractError::LimitExceeded(LimitKind::Bytes))?;
    Ok(())
}

fn push_checked(out: &mut String, ch: char, decoded_budget: &mut usize) -> Result<(), ExtractError> {
    let n = ch.len_utf8();
    if out.len().saturating_add(n) > MAX_CONF_VALUE_LENGTH {
        return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
    }
    charge_decoded(decoded_budget, n)?;
    out.push(ch);
    Ok(())
}

fn push_str_checked(out: &mut String, s: &str, decoded_budget: &mut usize) -> Result<(), ExtractError> {
    if out.len().saturating_add(s.len()) > MAX_CONF_VALUE_LENGTH {
        return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
    }
    charge_decoded(decoded_budget, s.len())?;
    out.push_str(s);
    Ok(())
}

/// Parses an OpenSSL configuration file into sections, entries, and `.include`
/// records (`crypto/conf/conf_def.c:330-557` at `fc9cc24`).
fn parse<'a>(file_bytes: &'a [u8], budget: &mut u64, decoded_budget: &mut usize) -> Result<Doc<'a>, ExtractError> {
    let mut doc = Doc {
        sections: BTreeMap::new(),
        section_order: Vec::new(),
        includes: Vec::new(),
    };
    let mut current_section = "default".to_owned();
    ensure_section(&mut doc, &current_section);
    let mut dollarid = false;

    for ll in read_logical_lines(file_bytes) {
        let is_borrowed = matches!(ll.content, Cow::Borrowed(_));
        let clean_len = strip_comments_len(&ll.content);
        let bytes = ll.content.get(..clean_len).unwrap_or_default();

        let mut i = 0;
        while i < bytes.len() && is_ws(bytes[i]) {
            i += 1;
        }
        if i >= bytes.len() {
            continue;
        }
        charge_one(budget)?;

        let line_file_pos = |rel: usize| -> usize {
            if is_borrowed {
                ll.base_offset.saturating_add(rel)
            } else {
                ll.file_range.start
            }
        };
        let mut trimmed_end = bytes.len();
        while trimmed_end > i && is_ws(bytes[trimmed_end - 1]) {
            trimmed_end -= 1;
        }
        let directive_range = if is_borrowed {
            ll.base_offset.saturating_add(i)..ll.base_offset.saturating_add(trimmed_end)
        } else {
            ll.file_range.clone()
        };

        // Section header: `[ section name ]` (conf_def.c:352-378).
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && is_ws(bytes[j]) {
                j += 1;
            }
            let name_start = j;
            let mut name_end;
            let mut found_close = false;
            loop {
                let mut k = j;
                while k < bytes.len() && is_alnum(bytes[k], dollarid) {
                    k += 1;
                }
                name_end = k;
                let mut p = k;
                while p < bytes.len() && is_ws(bytes[p]) {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b']' {
                    found_close = true;
                    break;
                }
                if p < bytes.len() && p != j {
                    j = p;
                    continue;
                }
                break;
            }
            if !found_close {
                return Err(ExtractError::Malformed {
                    at: offset(line_file_pos(i)),
                });
            }
            let raw_name = bytes.get(name_start..name_end).unwrap_or_default();
            let (sect_name, _) = decode_value(
                raw_name,
                line_file_pos(name_start),
                "default",
                dollarid,
                &doc,
                decoded_budget,
            )?;
            current_section = sect_name;
            ensure_section(&mut doc, &current_section);
            continue;
        }

        // Check `.pragma` and `.include` (conf_def.c:392-520).
        let rest_from_i = bytes.get(i..trimmed_end).unwrap_or_default();
        if has_dot_directive(rest_from_i, b".pragma") {
            let mut p = i + ".pragma".len();
            while p < trimmed_end && is_ws(bytes[p]) {
                p += 1;
            }
            if p < trimmed_end && bytes[p] == b'=' {
                p += 1;
                while p < trimmed_end && is_ws(bytes[p]) {
                    p += 1;
                }
            }
            let body = bytes.get(p..trimmed_end).unwrap_or_default();
            let Some(colon) = body.iter().position(|&b| b == b':') else {
                return Err(ExtractError::Malformed {
                    at: offset(line_file_pos(p)),
                });
            };
            let kw = trim_ascii_ws(body.get(..colon).unwrap_or_default());
            let val = trim_ascii_ws(body.get(colon + 1..).unwrap_or_default());
            if kw.is_empty() || val.is_empty() {
                return Err(ExtractError::Malformed {
                    at: offset(line_file_pos(p)),
                });
            }
            match kw {
                b"dollarid" => {
                    let v = std::str::from_utf8(val).ok().and_then(parse_pragma_bool);
                    dollarid = v.ok_or(ExtractError::Malformed {
                        at: offset(line_file_pos(p)),
                    })?;
                }
                b"abspath" => {
                    let v = std::str::from_utf8(val).ok().and_then(parse_pragma_bool);
                    let _ = v.ok_or(ExtractError::Malformed {
                        at: offset(line_file_pos(p)),
                    })?;
                }
                // `includedir` and unknown pragmas are accepted and ignored
                // because includes are never read from disk (R11).
                _ => {}
            }
            continue;
        }

        if has_dot_directive(rest_from_i, b".include") {
            let mut p = i + ".include".len();
            while p < trimmed_end && is_ws(bytes[p]) {
                p += 1;
            }
            if p < trimmed_end && bytes[p] == b'=' {
                p += 1;
                while p < trimmed_end && is_ws(bytes[p]) {
                    p += 1;
                }
            }
            let raw_path = bytes.get(p..trimmed_end).unwrap_or_default();
            let (path, _) = decode_value(
                raw_path,
                line_file_pos(p),
                &current_section,
                dollarid,
                &doc,
                decoded_budget,
            )?;
            let path_range = if is_borrowed && p < trimmed_end {
                ll.base_offset.saturating_add(p)..ll.base_offset.saturating_add(trimmed_end)
            } else {
                directive_range.clone()
            };
            doc.includes.push(Include {
                directive_range,
                path_range,
                path,
            });
            continue;
        }

        // Key-value entry: `[section::]name = value` (conf_def.c:380-556).
        let key_start = i;
        let mut end = i;
        while end < trimmed_end && is_alnum(bytes[end], dollarid) {
            end += 1;
        }
        let (target_section, name_start, name_end) = if bytes.get(end..end + 2) == Some(b"::") {
            let sect = std::str::from_utf8(bytes.get(key_start..end).unwrap_or_default())
                .unwrap_or_default()
                .to_owned();
            let ns = end + 2;
            let mut ne = ns;
            while ne < trimmed_end && is_alnum(bytes[ne], dollarid) {
                ne += 1;
            }
            (sect, ns, ne)
        } else {
            (current_section.clone(), key_start, end)
        };
        let mut p = name_end;
        while p < trimmed_end && is_ws(bytes[p]) {
            p += 1;
        }
        if p >= trimmed_end || bytes[p] != b'=' {
            return Err(ExtractError::Malformed {
                at: offset(line_file_pos(p)),
            });
        }
        p += 1;
        while p < trimmed_end && is_ws(bytes[p]) {
            p += 1;
        }
        let raw_val = bytes.get(p..trimmed_end).unwrap_or_default();
        let val_file_start = line_file_pos(p);
        let (decoded, is_plain) =
            decode_value(raw_val, val_file_start, &target_section, dollarid, &doc, decoded_budget)?;

        let key = std::str::from_utf8(bytes.get(name_start..name_end).unwrap_or_default())
            .unwrap_or_default()
            .to_owned();
        let key_range = if is_borrowed && name_start < name_end {
            ll.base_offset.saturating_add(name_start)..ll.base_offset.saturating_add(name_end)
        } else {
            directive_range.clone()
        };
        let val_range = if is_borrowed && p < trimmed_end {
            ll.base_offset.saturating_add(p)..ll.base_offset.saturating_add(trimmed_end)
        } else {
            directive_range.clone()
        };
        let token = if is_borrowed && is_plain {
            if let Ok(slice) = std::str::from_utf8(file_bytes.get(val_range.clone()).unwrap_or_default()) {
                Token {
                    range: val_range.clone(),
                    text: Cow::Borrowed(slice),
                    plain_at: Some(val_range.start),
                }
            } else {
                Token {
                    range: val_range,
                    text: Cow::Owned(decoded),
                    plain_at: None,
                }
            }
        } else {
            Token {
                range: val_range,
                text: Cow::Owned(decoded),
                plain_at: None,
            }
        };

        ensure_section(&mut doc, &target_section);
        let sect = doc.sections.entry(target_section).or_default();
        // Match `_CONF_add_string` (`crypto/conf/conf_api.c:62-67`): an exact
        // duplicate key in the same section replaces the earlier entry and moves
        // to the end, in O(log n) time with one copy of the value.
        sect.insert(Entry {
            key,
            key_range,
            directive_range,
            value: token,
        });
    }

    Ok(doc)
}

fn ensure_section(doc: &mut Doc<'_>, name: &str) {
    if !doc.sections.contains_key(name) {
        doc.sections.insert(name.to_owned(), Section::default());
        doc.section_order.push(name.to_owned());
    }
}

/// Walks the parsed OpenSSL configuration sections and emits facts for
/// `.include`, `ssl_conf`, `providers`, `alg_section`, and direct SSL_CONF
/// directives.
fn extract_doc(doc: &Doc<'_>, sink: &mut FactSink<'_>, limits: &Limits, budget: &mut u64) -> Result<(), ExtractError> {
    // 1. Every `.include` is recorded as config-indirection (ADR-0004, R11).
    for inc in &doc.includes {
        let d = Draft::new("openssl", ".include", inc.directive_range.clone());
        let name = (!inc.path.is_empty()).then_some(inc.path.as_str());
        d.listed(sink, &inc.path_range, UnresolvedReason::ConfigIndirection, name)?;
    }

    let mut ssl_sects: Vec<String> = Vec::new();
    let mut seen_ssl_sects: BTreeSet<String> = BTreeSet::new();
    let mut prov_sects: Vec<String> = Vec::new();
    let mut seen_prov_sects: BTreeSet<String> = BTreeSet::new();
    let mut alg_sects: Vec<String> = Vec::new();
    let mut seen_alg_sects: BTreeSet<String> = BTreeSet::new();

    let mut queue_ssl = |name: &str| {
        if seen_ssl_sects.insert(name.to_owned()) {
            ssl_sects.push(name.to_owned());
        }
    };
    let mut queue_prov = |name: &str| {
        if seen_prov_sects.insert(name.to_owned()) {
            prov_sects.push(name.to_owned());
        }
    };
    let mut queue_alg = |name: &str| {
        if seen_alg_sects.insert(name.to_owned()) {
            alg_sects.push(name.to_owned());
        }
    };

    // 2. Follow `openssl_conf` and `nodejs_conf` from `[default]` to their init
    //    sections.
    let mut visited_inits: BTreeSet<String> = BTreeSet::new();
    if let Some(default_sect) = doc.sections.get("default") {
        for entry in default_sect.iter() {
            if entry.key == "openssl_conf" || entry.key == "nodejs_conf" {
                let target = entry.value.text.as_ref();
                if target.is_empty()
                    || target.contains('$')
                    || target == "default"
                    || !doc.sections.contains_key(target)
                {
                    let d = Draft::new("openssl", &entry.key, entry.directive_range.clone());
                    let name = (!target.is_empty()).then_some(target);
                    d.listed(sink, &entry.value.range, UnresolvedReason::ConfigIndirection, name)?;
                    continue;
                }
                if !visited_inits.insert(target.to_owned()) {
                    continue;
                }
                if let Some(init_sect) = doc.sections.get(target) {
                    for init in init_sect.iter() {
                        match module_base(init.key.as_str()) {
                            "ssl_conf" => {
                                let s = init.value.text.as_ref();
                                if s.is_empty() || s.contains('$') || s == target || !doc.sections.contains_key(s) {
                                    let d = Draft::new("openssl", "ssl_conf", init.directive_range.clone());
                                    let name = (!s.is_empty()).then_some(s);
                                    d.listed(sink, &init.value.range, UnresolvedReason::ConfigIndirection, name)?;
                                } else {
                                    queue_ssl(s);
                                }
                            }
                            "providers" => {
                                let s = init.value.text.as_ref();
                                if s.is_empty() || s.contains('$') || s == target || !doc.sections.contains_key(s) {
                                    let d = Draft::new("openssl", "providers", init.directive_range.clone());
                                    let name = (!s.is_empty()).then_some(s);
                                    d.listed(sink, &init.value.range, UnresolvedReason::ConfigIndirection, name)?;
                                } else {
                                    queue_prov(s);
                                }
                            }
                            "alg_section" => {
                                let s = init.value.text.as_ref();
                                if s.is_empty() || s.contains('$') || s == target || !doc.sections.contains_key(s) {
                                    let d = Draft::new("openssl", "alg_section", init.directive_range.clone());
                                    let name = (!s.is_empty()).then_some(s);
                                    d.listed(sink, &init.value.range, UnresolvedReason::ConfigIndirection, name)?;
                                } else {
                                    queue_alg(s);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    // 3. Also discover `ssl_conf = <section>` inside any other section (for
    //    custom app sections like `demos/bio/cmod.cnf` and OpenSSL's
    //    `test/ssl-tests/*.cnf`).
    for sect_name in &doc.section_order {
        if visited_inits.contains(sect_name) {
            continue;
        }
        if let Some(sect) = doc.sections.get(sect_name) {
            for entry in sect.iter() {
                if module_base(&entry.key) == "ssl_conf" {
                    let s = entry.value.text.as_ref();
                    if s.is_empty() || s.contains('$') || s == sect_name || !doc.sections.contains_key(s) {
                        let d = Draft::new("openssl", "ssl_conf", entry.directive_range.clone());
                        let name = (!s.is_empty()).then_some(s);
                        d.listed(sink, &entry.value.range, UnresolvedReason::ConfigIndirection, name)?;
                    } else {
                        queue_ssl(s);
                    }
                }
            }
        }
    }

    // 4. Extract every referenced `ssl_conf` section and its command sections.
    let mut emitted_cmd_sects: BTreeSet<String> = BTreeSet::new();
    let mut visited_ssl: BTreeSet<String> = BTreeSet::new();
    for ssl_sect in &ssl_sects {
        visited_ssl.insert(ssl_sect.clone());
        let Some(sect) = doc.sections.get(ssl_sect) else {
            continue;
        };
        for entry in sect.iter() {
            let cmd_sect = entry.value.text.as_ref();
            let sym = if entry.key.is_empty() {
                "ssl_conf"
            } else {
                entry.key.as_str()
            };
            if cmd_sect.is_empty()
                || cmd_sect.contains('$')
                || cmd_sect == ssl_sect
                || visited_ssl.contains(cmd_sect)
                || !doc.sections.contains_key(cmd_sect)
            {
                let d = Draft::new("openssl", sym, entry.directive_range.clone());
                let name = (!cmd_sect.is_empty()).then_some(cmd_sect);
                d.listed(sink, &entry.value.range, UnresolvedReason::ConfigIndirection, name)?;
                continue;
            }
            if !emitted_cmd_sects.insert(cmd_sect.to_owned()) {
                continue;
            }
            if let Some(cmd_section) = doc.sections.get(cmd_sect) {
                let tls13_only = section_excludes_tls12(cmd_section);
                for cmd in cmd_section.iter() {
                    extract_ssl_command(cmd, sink, budget, true, tls13_only)?;
                }
            }
        }
    }

    // 5. Fallback for standalone `SSL_CONF` files with commands directly in
    //    `[default]` (e.g. `demos/bio/accept.cnf` and `demos/bio/connect.cnf`).
    if ssl_sects.is_empty()
        && let Some(default_sect) = doc.sections.get("default")
    {
        let tls13_only = section_excludes_tls12(default_sect);
        for entry in default_sect.iter() {
            let cmd = skip_dot(&entry.key);
            if is_ssl_algo_command(cmd) {
                extract_ssl_command(entry, sink, budget, false, tls13_only)?;
            }
        }
    }

    // 6. Providers (`providers` -> `[provider_sect]` -> `[impl_sect]`).
    let mut emitted_prov_impls: BTreeSet<String> = BTreeSet::new();
    for prov_sect in &prov_sects {
        extract_provider_section(doc, prov_sect, sink, limits, &mut emitted_prov_impls)?;
    }
    // Standalone provider fragment files (e.g. included `inc-default.cnf` or
    // `fipsmodule.cnf`) that have no `openssl_conf` wrapper of their own.
    if prov_sects.is_empty() {
        if doc.sections.contains_key("provider_sect") {
            extract_provider_section(doc, "provider_sect", sink, limits, &mut emitted_prov_impls)?;
        }
        for sect_name in &doc.section_order {
            if sect_name == "default" || sect_name == "provider_sect" || emitted_prov_impls.contains(sect_name) {
                continue;
            }
            if let Some(sect) = doc.sections.get(sect_name) {
                let has_activate = sect.iter().any(|e| skip_dot(&e.key) == "activate");
                if has_activate {
                    let default_name = sect_name.strip_suffix("_sect").unwrap_or(sect_name.as_str());
                    extract_provider_impl(default_name, sect, sink)?;
                }
            }
        }
    }

    // 7. Algorithm properties section (`alg_section` -> `default_properties`,
    //    `fips_mode`).
    for alg_sect in &alg_sects {
        if let Some(sect) = doc.sections.get(alg_sect) {
            for entry in sect.iter() {
                let sym = if entry.key.is_empty() {
                    "alg_section"
                } else {
                    entry.key.as_str()
                };
                let d = Draft::new("openssl", sym, entry.directive_range.clone());
                let name = (!entry.value.text.is_empty()).then_some(entry.value.text.as_ref());
                d.listed(sink, &entry.value.range, UnresolvedReason::ConfigIndirection, name)?;
            }
        }
    }

    Ok(())
}

/// True when the command section's effective `MinProtocol` or `Protocol`
/// directives exclude TLS 1.2 (for example `MinProtocol = TLSv1.3` or
/// `Protocol = -ALL,+TLSv1.3`), so `ecdsa_secp256r1_sha256` / `ECDSA+SHA256`
/// binds the curve under RFC 8446 §4.2.3.
fn section_excludes_tls12(sect: &Section<'_>) -> bool {
    let mut min_is_13 = false;
    let mut proto_excludes_12 = false;
    for entry in sect.iter() {
        let cmd = skip_dot(&entry.key);
        if cmd.eq_ignore_ascii_case("minprotocol") {
            min_is_13 = tls::version(entry.value.text.as_ref()) == Some(ProtocolVersion::Tls13);
        } else if cmd.eq_ignore_ascii_case("protocol") {
            proto_excludes_12 = match parse_protocol_command(entry.value.text.as_ref()) {
                Some((Setting::Versions, v)) => !v.is_empty() && v.iter().all(|x| *x == ProtocolVersion::Tls13),
                Some((Setting::DisabledVersions, v)) => v.contains(&ProtocolVersion::Tls12),
                _ => false,
            };
        }
    }
    min_is_13 || proto_excludes_12
}

/// Extracts one directive inside an `SSL_CONF` command section (or directly in
/// `[default]` when `strict_section` is `false`).
fn extract_ssl_command(
    entry: &Entry<'_>,
    sink: &mut FactSink<'_>,
    budget: &mut u64,
    strict_section: bool,
    tls13_only: bool,
) -> Result<(), ExtractError> {
    let cmd = skip_dot(&entry.key);
    if cmd.is_empty() {
        if strict_section {
            let d = Draft::new("openssl", "ssl_conf", entry.directive_range.clone());
            d.listed(sink, &entry.key_range, UnresolvedReason::UnsupportedSyntax, None)?;
        }
        return Ok(());
    }
    if is_not_algorithm(cmd) {
        return Ok(());
    }
    charge_values(budget, std::slice::from_ref(&entry.value))?;
    let d = Draft::new("openssl", cmd, entry.directive_range.clone());
    match cmd.to_ascii_lowercase().as_str() {
        "groups" | "curves" => groups(sink, &d, &entry.value),
        "ecdhparameters" => {
            let text = entry.value.text.as_ref();
            if text.contains('$') {
                groups(sink, &d, &entry.value)
            } else if text.eq_ignore_ascii_case("automatic") || text.eq_ignore_ascii_case("+automatic") {
                d.member(
                    sink,
                    &entry.value.range,
                    UnresolvedReason::ConfigIndirection,
                    text,
                    None,
                    None,
                )
            } else if text.contains(':') {
                // `cmd_ECDHParameters` (`ssl/ssl_conf.c:247-249`): accepts a
                // single group name only.
                d.listed(sink, &entry.value.range, UnresolvedReason::ParseError, None)
            } else {
                groups(sink, &d, &entry.value)
            }
        }
        "ciphersuites" => suites(sink, &d, &entry.value),
        "cipherstring" => selector(sink, &d, &entry.value),
        "minprotocol" => bound(sink, &d, &entry.value, Setting::MinVersion),
        "maxprotocol" => bound(sink, &d, &entry.value, Setting::MaxVersion),
        "protocol" => protocol_command(sink, &d, &entry.value),
        "signaturealgorithms" | "clientsignaturealgorithms" => sigalgs(sink, &d, &entry.value, tls13_only),
        "dhparameters" => {
            let text = entry.value.text.as_ref();
            let name = (!text.is_empty()).then_some(text);
            d.listed(sink, &entry.value.range, reason(text), name)
        }
        _ if strict_section => d.listed(sink, &entry.key_range, UnresolvedReason::UnsupportedSyntax, Some(cmd)),
        _ => Ok(()),
    }
}

fn extract_provider_section(
    doc: &Doc<'_>,
    prov_sect: &str,
    sink: &mut FactSink<'_>,
    limits: &Limits,
    emitted_impls: &mut BTreeSet<String>,
) -> Result<(), ExtractError> {
    let Some(sect) = doc.sections.get(prov_sect) else {
        return Ok(());
    };
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(prov_sect.to_owned());

    for entry in sect.iter() {
        let impl_sect = entry.value.text.as_ref();
        if impl_sect.is_empty()
            || impl_sect.contains('$')
            || visited.contains(impl_sect)
            || !doc.sections.contains_key(impl_sect)
        {
            let d = Draft::new("openssl", "providers", entry.directive_range.clone());
            let name = (!impl_sect.is_empty()).then_some(impl_sect);
            d.listed(sink, &entry.value.range, UnresolvedReason::ConfigIndirection, name)?;
            continue;
        }
        if usize::try_from(limits.max_depth).is_ok_and(|d| d == 0) {
            return Err(ExtractError::LimitExceeded(LimitKind::Depth));
        }
        if !emitted_impls.insert(impl_sect.to_owned()) {
            continue;
        }
        let raw_provider = skip_dot(&entry.key);
        let fallback_name = if raw_provider.is_empty() {
            impl_sect
        } else {
            raw_provider
        };
        if let Some(impl_section) = doc.sections.get(impl_sect) {
            extract_provider_impl(fallback_name, impl_section, sink)?;
        }
    }
    Ok(())
}

/// Inspects one provider implementation section (`[oqsprovider_sect]`,
/// `[default_sect]`, `[fips_sect]`): resolves `identity` override and checks
/// `activate` via `ossl_conf_parse_bool` (`crypto/provider_conf.c:309-340`).
fn extract_provider_impl(default_name: &str, sect: &Section<'_>, sink: &mut FactSink<'_>) -> Result<(), ExtractError> {
    let mut identity = default_name;
    for entry in sect.iter() {
        if skip_dot(&entry.key) == "identity" && !entry.value.text.is_empty() {
            identity = entry.value.text.as_ref();
        }
    }
    for entry in sect.iter() {
        if skip_dot(&entry.key) == "activate" {
            let val = entry.value.text.as_ref();
            let d = Draft::new("openssl", "providers", entry.directive_range.clone()).with_command("activate");
            if val.contains('$') {
                d.listed(
                    sink,
                    &entry.value.range,
                    UnresolvedReason::ConfigIndirection,
                    Some(identity),
                )?;
            } else {
                match parse_openssl_bool(val) {
                    Some(true) => {
                        d.listed(
                            sink,
                            &entry.value.range,
                            UnresolvedReason::ConfigIndirection,
                            Some(identity),
                        )?;
                    }
                    Some(false) => {}
                    None => {
                        let name = (!val.is_empty()).then_some(val);
                        d.listed(sink, &entry.value.range, UnresolvedReason::ParseError, name)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fx_core::{Confidence, Fact, ParamValue, PathClass, Payload, ProtocolVersion, RelPath, Role};

    const LIMITS: Limits = Limits {
        max_bytes: 1 << 20,
        max_depth: 64,
        max_nodes: 10_000,
    };

    fn extract(raw: &[u8]) -> Result<Vec<Fact>, ExtractError> {
        let path = RelPath::new("openssl.cnf").expect("valid path");
        let file = FileInput::text(&path, PathClass::Prod, raw);
        let mut sink = FactSink::new(&file);
        OpensslConf
            .extract(&mut sink, &LIMITS)
            .and_then(|()| sink.finish().map_err(ExtractError::from))
    }

    #[test]
    fn variable_expansion_and_quotes_match_conf_def() {
        let raw = br#"
base = X25519
openssl_conf = init

[other]
base = P-384

[init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = def_sect

[def_sect]
# Unbraced section::var, braced var, and escaped hash inside quotes
1.Groups = $other::base:${base}
2.CipherString = "HIGH:!aNULL" # trailing comment
3.Curves = 'P-256':`P-521`
"#;
        let facts = extract(raw).expect("parses");
        let mut algs: Vec<_> = facts
            .iter()
            .filter_map(|f| match &f.payload {
                Payload::CryptoUse(c) => c.algorithm.value.as_ref().map(|a| {
                    let pos = c
                        .params
                        .iter()
                        .find(|(k, _)| k.as_str() == "position")
                        .and_then(|(_, v)| match v.value {
                            Some(ParamValue::Int(n)) => Some(n),
                            Some(ParamValue::Text(_)) | None => None,
                        });
                    (f.span.lines.map_or(0, |l| l.start.line), pos, a.as_str(), c.role.value)
                }),
                Payload::ProtocolSetting(_) | Payload::Dependency(_) | Payload::Certificate(_) => None,
            })
            .collect();
        algs.sort();
        assert_eq!(
            algs,
            [
                (16, Some(1), "ecdh-p384", Some(Role::KeyEstablishment)),
                (16, Some(2), "x25519", Some(Role::KeyEstablishment)),
                (18, Some(1), "ecdh-p256", Some(Role::KeyEstablishment)),
                (18, Some(2), "ecdh-p521", Some(Role::KeyEstablishment)),
            ]
        );
        let ciphers: Vec<_> = facts
            .iter()
            .filter_map(|f| match &f.payload {
                Payload::ProtocolSetting(s) => Some(s.items.iter().map(|i| i.as_str()).collect::<Vec<_>>()),
                Payload::CryptoUse(_) | Payload::Dependency(_) | Payload::Certificate(_) => None,
            })
            .collect();
        assert_eq!(ciphers, [vec!["HIGH", "!aNULL"]]);
    }

    #[test]
    fn section_override_syntax_writes_target_section() {
        let raw = br#"
openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = def
[def]
[other]
def::MinProtocol = TLSv1.2
"#;
        let facts = extract(raw).expect("parses");
        assert_eq!(facts.len(), 1);
        match &facts[0].payload {
            Payload::ProtocolSetting(s) => {
                assert_eq!(s.setting, Setting::MinVersion);
                assert_eq!(s.versions, [ProtocolVersion::Tls12]);
            }
            Payload::CryptoUse(_) | Payload::Dependency(_) | Payload::Certificate(_) => panic!("expected setting"),
        }
    }

    #[test]
    fn ecdh_parameters_refuses_colon_list_and_accepts_plus_automatic() {
        let raw = br#"
openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = def
[def]
1.ECDHParameters = +Automatic
2.ECDHParameters = X25519:P-256
"#;
        let facts = extract(raw).expect("parses");
        assert_eq!(facts.len(), 2);
        assert_eq!(
            facts[0].confidence,
            Confidence::Unresolved {
                reason: UnresolvedReason::ConfigIndirection
            }
        );
        assert_eq!(
            facts[1].confidence,
            Confidence::Unresolved {
                reason: UnresolvedReason::ParseError
            }
        );
    }

    #[test]
    fn recursive_provider_section_does_not_loop() {
        // Mirrors OpenSSL `test/recursive.cnf` at fc9cc24.
        let raw = b"openssl_conf = openssl_init\n[openssl_init]\nproviders = provider_sect\n[provider_sect]\n = provider_sect\n";
        let facts = extract(raw).expect("parses without looping");
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0].confidence,
            Confidence::Unresolved {
                reason: UnresolvedReason::ConfigIndirection
            }
        );
        let Payload::CryptoUse(c) = &facts[0].payload else {
            panic!("expected listed fact");
        };
        assert_eq!(c.symbol.as_ref().map(|s| s.as_str()), Some("providers"));
        let name = c
            .params
            .iter()
            .find(|(k, _)| k.as_str() == "name")
            .and_then(|(_, v)| match &v.value {
                Some(ParamValue::Text(t)) => Some(t.as_str()),
                Some(ParamValue::Int(_)) | None => None,
            });
        assert_eq!(name, Some("provider_sect"));
    }

    #[test]
    fn unknown_ssl_command_is_listed_never_dropped() {
        let raw =
            b"openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = def\n[def]\nFutureAlgo = foo\n";
        let facts = extract(raw).expect("parses");
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0].confidence,
            Confidence::Unresolved {
                reason: UnresolvedReason::UnsupportedSyntax
            }
        );
    }

    #[test]
    fn direct_ssl_conf_in_default_section_is_read() {
        // Mirrors OpenSSL `demos/bio/accept.cnf` at fc9cc24.
        let raw = b"Port = 4433\nCurves = P-521:P-384\nSignatureAlgorithms = RSA+SHA512\nCertificate = server.pem\n";
        let path = RelPath::new("accept.cnf").expect("valid");
        assert!(OpensslConf.accepts(&FileInput::text(&path, PathClass::Prod, raw)));
        let facts = extract(raw).expect("parses");
        assert_eq!(facts.len(), 4);
    }

    #[test]
    fn accepts_include_only_and_nodejs_conf_only_files() {
        let p = RelPath::new("only.cnf").expect("valid");
        assert!(OpensslConf.accepts(&FileInput::text(&p, PathClass::Prod, b".include extra.cnf\n")));
        assert!(OpensslConf.accepts(&FileInput::text(
            &p,
            PathClass::Prod,
            b"nodejs_conf = nodejs_init\n[nodejs_init]\n"
        )));
    }

    #[test]
    fn hash_inside_quotes_is_not_a_comment_and_env_never_falls_back_to_default() {
        // Mirrors OpenSSL `escapes.cnf:4` (`#` inside quotes) and D6/R11
        // (`$ENV::*` stays unresolved even if `[default]` defines a fallback).
        let raw = br#"
CIPHERS = HIGH
openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = def
[def]
DHParameters = "/etc/ssl/dh#2048.pem" # real comment
CipherString = ${ENV::CIPHERS}
"#;
        let facts = extract(raw).expect("parses");
        assert_eq!(facts.len(), 2);
        let dh = facts.iter().find_map(|f| match &f.payload {
            Payload::CryptoUse(c) if c.symbol.as_ref().map(|s| s.as_str()) == Some("DHParameters") => c
                .params
                .iter()
                .find(|(k, _)| k.as_str() == "name")
                .and_then(|(_, v)| match &v.value {
                    Some(ParamValue::Text(t)) => Some(t.as_str()),
                    Some(ParamValue::Int(_)) | None => None,
                }),
            Payload::CryptoUse(_) | Payload::ProtocolSetting(_) | Payload::Dependency(_) | Payload::Certificate(_) => {
                None
            }
        });
        assert_eq!(dh, Some("/etc/ssl/dh#2048.pem"));
        let cs = facts
            .iter()
            .find(|f| matches!(&f.payload, Payload::CryptoUse(c) if c.symbol.as_ref().map(|s| s.as_str()) == Some("CipherString")))
            .expect("CipherString stays unresolved ConfigIndirection");
        assert_eq!(
            cs.confidence,
            Confidence::Unresolved {
                reason: UnresolvedReason::ConfigIndirection
            }
        );
    }
}
