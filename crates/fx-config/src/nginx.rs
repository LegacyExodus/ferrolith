//! nginx: the TLS directives of `ngx_http_ssl_module`, its stream and mail
//! twins, and the upstream ones (`proxy_`, `grpc_`, `uwsgi_`).
//!
//! Source: <https://nginx.org/en/docs/http/ngx_http_ssl_module.html>, read
//! 2026-12-04. `ssl_ecdh_curve` takes an OpenSSL group list or `auto`;
//! `ssl_conf_command` passes one OpenSSL configuration command. Tokenization
//! follows nginx's `ngx_conf_read_token` (`src/core/ngx_conf_file.c`): `)` is
//! a valid separator after a closing quote (as in `if ($scheme != "https") {`),
//! and `#` starts a comment only at the start of a token. A leading UTF-8 BOM
//! is stripped without shifting byte offsets.
//!
//! Every TLS directive ends in one of three places, so none is silent:
//! - a fact with a registry algorithm (groups, TLS 1.3 suites);
//! - a listed fact: a `crypto-use` whose algorithm is unresolved, naming the
//!   directive (Q-E31), for what has a value but no registry algorithm yet:
//!   `ssl_protocols` and `ssl_ciphers` (their kind is Q-E30), `ssl_dhparam`,
//!   a variable, `auto`, an unknown name or directive;
//! - [`NOT_ALGORITHMS`]: directives that name files, switches and timeouts.
//!
//! `include` is never followed (R11): the included file is read when it is
//! scanned itself.

use crate::common::{Draft, limited_text, offset};
use crate::values::{Token, charge_values, conf_command, enabled, groups, selector};
use fx_core::{ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, UnresolvedReason};
use std::borrow::Cow;

/// Reads the TLS directives of nginx configuration files.
#[derive(Clone, Copy, Debug, Default)]
pub struct NginxConf;

/// TLS directives that state no algorithm: certificates and keys by path,
/// switches, caches, timeouts, verification depth. Named without a prefix;
/// the `proxy_`, `grpc_` and `uwsgi_` forms count too.
pub const NOT_ALGORITHMS: &[&str] = &[
    "ssl",
    "ssl_buffer_size",
    "ssl_certificate",
    "ssl_certificate_cache",
    "ssl_certificate_compression",
    "ssl_certificate_key",
    "ssl_client_certificate",
    "ssl_crl",
    "ssl_early_data",
    "ssl_ech_file",
    "ssl_engine",
    "ssl_handshake_timeout",
    "ssl_key_log",
    "ssl_name",
    "ssl_ocsp",
    "ssl_ocsp_cache",
    "ssl_ocsp_responder",
    "ssl_password_file",
    "ssl_prefer_server_ciphers",
    "ssl_preread",
    "ssl_reject_handshake",
    "ssl_server_name",
    "ssl_session_cache",
    "ssl_session_reuse",
    "ssl_session_ticket_key",
    "ssl_session_tickets",
    "ssl_session_timeout",
    "ssl_stapling",
    "ssl_stapling_file",
    "ssl_stapling_responder",
    "ssl_stapling_verify",
    "ssl_trusted_certificate",
    "ssl_verify",
    "ssl_verify_client",
    "ssl_verify_depth",
];

/// TLS directives with a value that is not one registry algorithm yet: listed.
const LISTED: &[&str] = &["ssl_dhparam"];

const UPSTREAM: &[&str] = &["proxy_", "grpc_", "uwsgi_"];

impl NginxConf {
    /// The directive without an upstream prefix, when it is a TLS directive.
    fn tls_directive(name: &str) -> Option<&str> {
        let base = UPSTREAM.iter().find_map(|p| name.strip_prefix(p)).unwrap_or(name);
        (base == "ssl" || base.starts_with("ssl_")).then_some(base)
    }
}

impl Extractor for NginxConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-nginx").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    /// A text file named `*.conf` or `nginx.conf*` in which a statement starts
    /// with an nginx TLS directive written as a statement, not as `key =
    /// value` (which is PostgreSQL's and others' `ssl_ciphers = '…'`).
    fn accepts(&self, file: &FileInput<'_>) -> bool {
        let name = file.path().as_str().rsplit('/').next().unwrap_or_default();
        if !file.is_text() || !(name.ends_with(".conf") || name.starts_with("nginx.conf")) {
            return false;
        }
        // A statement starts a line or follows `{`, `;` or `}`, so one-line
        // blocks (`server { ssl_ecdh_curve X25519; }`) count too. Strip a
        // leading UTF-8 BOM and `#` comments before splitting on `;` so a
        // commented `; ssl on` in another format (e.g. Apache) is ignored.
        let bytes = file.bytes().strip_prefix(b"\xef\xbb\xbf").unwrap_or(file.bytes());
        bytes.split(|&b| b == b'\n').any(|raw| {
            strip_comment(raw)
                .split(|&b| matches!(b, b'{' | b';' | b'}'))
                .any(|line| {
                    let line = line.trim_ascii_start();
                    let word_len = line
                        .iter()
                        .position(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_'))
                        .unwrap_or(line.len());
                    let (word, rest) = line.split_at(word_len);
                    std::str::from_utf8(word).is_ok_and(|w| Self::tls_directive(w).is_some())
                        && rest.first().is_some_and(|b| b.is_ascii_whitespace())
                        && rest.trim_ascii_start().first() != Some(&b'=')
                })
        })
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let text = limited_text(sink.file().bytes(), limits)?;
        let mut budget = limits.max_nodes;
        for st in statements(text, limits)? {
            budget = budget
                .checked_sub(1)
                .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
            charge_values(&mut budget, &st.args)?;
            let Some(base) = Self::tls_directive(&st.name.text) else {
                continue;
            };
            let d = Draft::new("nginx", &st.name.text, st.name.range.clone());
            match base {
                "ssl_ecdh_curve" if st.name.text == base => match st.args.as_slice() {
                    // `auto`: the library's own list, a member that cannot be named.
                    [list] if list.text == "auto" => d.member(
                        sink,
                        &list.range,
                        UnresolvedReason::ConfigIndirection,
                        "auto",
                        None,
                        None,
                    )?,
                    [list] => groups(sink, &d, list)?,
                    _ => d.listed(sink, &st.name.range, UnresolvedReason::UnsupportedSyntax, None)?,
                },
                "ssl_conf_command" => conf_command(sink, &d, &st.name.range, &st.args)?,
                "ssl_protocols" => enabled(sink, &d, &st.name.range, &st.args)?,
                "ssl_ciphers" => match st.args.as_slice() {
                    [value] => selector(sink, &d, value)?,
                    _ => d.listed(sink, &st.name.range, UnresolvedReason::UnsupportedSyntax, None)?,
                },
                _ if NOT_ALGORITHMS.contains(&base) => {}
                _ if LISTED.contains(&base) => {
                    let reason = if st.args.iter().any(|a| a.text.contains('$')) {
                        UnresolvedReason::ConfigIndirection
                    } else {
                        UnresolvedReason::UnsupportedSyntax
                    };
                    d.listed(sink, &st.name.range, reason, None)?;
                }
                // A TLS directive this extractor does not know: listed, never ignored.
                _ => d.listed(sink, &st.name.range, UnresolvedReason::UnsupportedSyntax, None)?,
            }
        }
        Ok(())
    }
}

/// A directive: `name args… ;` or `name args… {`.
#[derive(Debug)]
struct Statement<'a> {
    name: Token<'a>,
    args: Vec<Token<'a>>,
}

/// Splits nginx configuration text into statements, as nginx's reader does:
/// words separated by whitespace, `"…"` and `'…'` quoting with `\` escapes,
/// `#` comments at the start of a word, `;` ending a directive, `{` and `}`
/// around blocks, and `${name}` inside a word. Nesting deeper than
/// `max_depth` is a budget error; an unclosed quote or block, or a `}` or
/// `;` out of place, is malformed at its byte.
fn statements<'a>(text: &'a str, limits: &Limits) -> Result<Vec<Statement<'a>>, ExtractError> {
    let b = text.as_bytes();
    let malformed = |at: usize| ExtractError::Malformed { at: offset(at) };
    let mut out = Vec::new();
    let mut words: Vec<Token<'a>> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut i = if text.starts_with('\u{feff}') { 3 } else { 0 };
    while let Some(&c) = b.get(i) {
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'#' => i = b[i..].iter().position(|&x| x == b'\n').map_or(b.len(), |n| i + n),
            b';' | b'{' => {
                let mut it = std::mem::take(&mut words).into_iter();
                let name = it.next().ok_or_else(|| malformed(i))?;
                out.push(Statement {
                    name,
                    args: it.collect(),
                });
                if c == b'{' {
                    open.push(i);
                    if u32::try_from(open.len()).map_or(true, |n| n > limits.max_depth) {
                        return Err(ExtractError::LimitExceeded(LimitKind::Depth));
                    }
                }
                i += 1;
            }
            b'}' => {
                if !words.is_empty() || open.pop().is_none() {
                    return Err(malformed(i));
                }
                i += 1;
            }
            b'"' | b'\'' => {
                let mut j = i + 1;
                let mut escaped = false;
                loop {
                    match b.get(j) {
                        Some(b'\\') => {
                            escaped = true;
                            j += 2;
                        }
                        Some(&q) if q == c => break,
                        Some(_) => j += 1,
                        None => return Err(malformed(i)),
                    }
                }
                let inner = text.get(i + 1..j).ok_or_else(|| malformed(i))?;
                // nginx (`ngx_conf_read_token`) wants a separator right after
                // the closing quote; `)` is allowed (for `if ($a != "b") {`).
                if !matches!(
                    b.get(j + 1),
                    None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b')')
                ) {
                    return Err(malformed(j + 1));
                }
                let text = if escaped {
                    Cow::Owned(unescape(inner))
                } else {
                    Cow::Borrowed(inner)
                };
                words.push(Token {
                    range: i..j + 1,
                    plain_at: (!escaped).then_some(i + 1),
                    text,
                });
                i = j + 1;
            }
            _ => {
                let mut j = i;
                while let Some(&x) = b.get(j) {
                    match x {
                        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' => break,
                        b'\\' => j += 2,
                        b'$' if b.get(j + 1) == Some(&b'{') => {
                            j = b[j..].iter().position(|&y| y == b'}').map_or(b.len(), |n| j + n + 1);
                        }
                        _ => j += 1,
                    }
                }
                let j = j.min(b.len());
                let word = text.get(i..j).ok_or_else(|| malformed(i))?;
                words.push(Token {
                    range: i..j,
                    text: Cow::Borrowed(word),
                    plain_at: Some(i),
                });
                i = j;
            }
        }
    }
    if let Some(first) = words.first() {
        return Err(malformed(first.range.start));
    }
    if let Some(&at) = open.last() {
        return Err(malformed(at));
    }
    Ok(out)
}

/// Strips a `#` comment starting at a token boundary outside quotes on one
/// physical line. Used by [`NginxConf::accepts`] before splitting on `;`.
fn strip_comment(line: &[u8]) -> &[u8] {
    let mut quote: Option<u8> = None;
    let mut token_start = true;
    let mut i = 0;
    while let Some(&c) = line.get(i) {
        match quote {
            Some(q) => {
                if c == b'\\' {
                    i += 2;
                } else {
                    if c == q {
                        quote = None;
                    }
                    i += 1;
                }
            }
            None => {
                if c == b'#' && token_start {
                    return line.get(..i).unwrap_or(line);
                }
                if matches!(c, b'"' | b'\'') && token_start {
                    quote = Some(c);
                    token_start = false;
                } else {
                    token_start = matches!(c, b' ' | b'\t' | b'\r' | b';' | b'{' | b'}');
                }
                i += 1;
            }
        }
    }
    line
}

/// `\"`, `\'` and `\\` become the character; other escapes stay as written.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (c, chars.clone().next()) {
            ('\\', Some(n @ ('"' | '\'' | '\\'))) => {
                out.push(n);
                chars.next();
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: 1 << 20,
        max_depth: 8,
        max_nodes: 1000,
    };

    fn words(text: &str) -> Vec<Vec<String>> {
        statements(text, &LIMITS)
            .expect("parses")
            .into_iter()
            .map(|s| {
                std::iter::once(&s.name)
                    .chain(&s.args)
                    .map(|t| t.text.to_string())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn statements_follow_the_nginx_reader() {
        assert_eq!(
            words("http { server { ssl_ecdh_curve X25519:prime256v1; # c\n} }"),
            [
                vec!["http"],
                vec!["server"],
                vec!["ssl_ecdh_curve", "X25519:prime256v1"]
            ]
        );
        assert_eq!(
            words("ssl_ciphers \"HIGH:!aNULL\";\nset $a '\\'x';\nreturn 200 ${host}x;"),
            [
                vec!["ssl_ciphers", "HIGH:!aNULL"],
                vec!["set", "$a", "'x"],
                vec!["return", "200", "${host}x"]
            ]
        );
        assert_eq!(words("a#b;"), [vec!["a#b"]], "a # inside a word is not a comment");
    }

    #[test]
    fn broken_text_is_malformed_where_it_breaks() {
        let at = |text: &str| match statements(text, &LIMITS) {
            Err(ExtractError::Malformed { at }) => Some(at),
            _ => None,
        };
        assert_eq!(at("a \"b;"), Some(2), "unclosed quote");
        assert_eq!(at("a { b;"), Some(2), "unclosed block");
        assert_eq!(at("a;}"), Some(2), "a closing brace with no block");
        assert_eq!(at(";"), Some(0), "an empty statement");
        assert_eq!(at("a b"), Some(0), "no ;");
        assert_eq!(at("a \"b\"c;"), Some(5), "no separator after a quote");
        let deep = "a{".repeat(9);
        assert_eq!(
            statements(&deep, &LIMITS).err(),
            Some(ExtractError::LimitExceeded(LimitKind::Depth))
        );
    }
}
