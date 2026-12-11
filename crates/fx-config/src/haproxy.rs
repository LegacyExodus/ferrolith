//! HAProxy: the TLS keywords of the global section and the TLS options of
//! `bind`, `server`, `default-server` and `server-template` lines.
//!
//! Source: HAProxy at `4a39848` (corpus `github-haproxy-haproxy`, read
//! 2026-12-04 and 2026-12-11):
//! - `doc/configuration.txt`: §2.2 for quoting; §3.1 for
//!   `ssl-default-bind-curves`, `-ciphersuites`, `-ciphers`, `-sigalgs`,
//!   `-options` and their `-server-` twins; §5.1 and §5.2 for the `bind` and
//!   `server` options `curves`, `ecdhe`, `ciphersuites`, `ciphers`, `sigalgs`,
//!   `ssl-min-ver`, `no-tlsv10` and the rest.
//! - `src/tools.c:5925-6009` (`parse_line`): double quotes process `\`
//!   escapes (`\"`, `\\`, `\'`, `\ `, `\#`, `\$`, `\t`, `\n`, `\r`), while
//!   single quotes are literal.
//! - `src/cfgparse-listen.c:2572-2652, 3085` and `src/server.c:4426-4483`:
//!   `server-template` shares `parse_server` (3 positional arguments before
//!   options; `server` takes 2; `bind` takes 1; `default-server` takes 0), and
//!   `bind_kw_list` / `srv_kw_list` give every non-TLS 1-argument option whose
//!   value must be skipped so it is never misread as a TLS keyword.
//! - A leading UTF-8 BOM is stripped without shifting byte offsets.
//!
//! Every TLS keyword ends as a fact, a listed fact (Q-E31) or one of
//! [`NOT_ALGORITHMS`]; see the crate docs.

use crate::common::{Draft, limited_text, offset};
use crate::values::{Token, bound, charge_values, groups, reason, selector, suites};
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, ProtocolVersion, Setting,
    UnresolvedReason,
};
use std::borrow::Cow;

/// Reads the TLS settings of HAProxy configuration files.
#[derive(Clone, Copy, Debug, Default)]
pub struct HaproxyCfg;

/// Global `ssl-…` and `tune.ssl.…` keywords that state no algorithm:
/// files, engines, caches, buffer sizes, verification switches.
pub const NOT_ALGORITHMS: &[&str] = &[
    "ssl-engine",
    "ssl-load-extra-del-ext",
    "ssl-load-extra-files",
    "ssl-mode-async",
    "ssl-passphrase-cmd",
    "ssl-provider-path",
    "ssl-server-verify",
    "ssl-skip-self-issued-ca",
    "ssl-workaround-bogus-keylogfile",
    "tune.ssl.cachesize",
    "tune.ssl.capture-buffer-size",
    "tune.ssl.capture-cipherlist-size",
    "tune.ssl.certificate-compression",
    "tune.ssl.force-private-cache",
    "tune.ssl.hard-maxrecord",
    "tune.ssl.keylog",
    "tune.ssl.keyupdate-rate-limit",
    "tune.ssl.ktls-unsafe",
    "tune.ssl.lifetime",
    "tune.ssl.maxrecord",
    "tune.ssl.ocsp-update.maxdelay",
    "tune.ssl.ocsp-update.mindelay",
    "tune.ssl.ssl-ctx-cache-size",
];

/// `bind` and `server` options that take a value and name algorithms.
const VALUE_OPTIONS: &[&str] = &[
    "curves",
    "ecdhe",
    "ciphersuites",
    "ciphers",
    "sigalgs",
    "client-sigalgs",
    "ssl-min-ver",
    "ssl-max-ver",
];

/// Non-TLS 1-argument `bind` options from HAProxy `4a39848` (`bind_kw_list`
/// across `src/{cfgparse,cfgparse-quic,cfgparse-ssl,cfgparse-tcp,cfgparse-unix,
/// cli,ech,listener}.c`). Sorted for binary search; their argument is skipped
/// so `bind :443 name curves ssl-min-ver TLSv1.0` does not read `curves` as an
/// option keyword.
const BIND_SKIP_ONE: &[&str] = &[
    "accept-netscaler-cip",
    "alpn",
    "backlog",
    "ca-file",
    "ca-ignore-err",
    "ca-sign-file",
    "ca-sign-pass",
    "ca-verify-file",
    "cc",
    "crl-file",
    "crt",
    "crt-ignore-err",
    "crt-list",
    "default-crt",
    "ech",
    "expose-fd",
    "gid",
    "group",
    "guid-prefix",
    "http-hardening",
    "id",
    "idle-ping",
    "interface",
    "ktls",
    "label",
    "level",
    "maxconn",
    "mode",
    "mss",
    "name",
    "namespace",
    "nbconn",
    "nice",
    "npn",
    "process",
    "proto",
    "quic-cc-algo",
    "quic-socket",
    "severity-output",
    "shards",
    "tcp-md5sig",
    "tcp-ss",
    "tcp-ut",
    "thread",
    "tls-ticket-keys",
    "uid",
    "user",
    "verify",
];

/// Non-TLS 1-argument `server` / `default-server` / `server-template` options
/// from HAProxy `4a39848` (`srv_kw_list` across `src/{cfgparse,cfgparse-quic,
/// cfgparse-ssl,cfgparse-tcp,check,server,tcpcheck}.c`, plus `source` whose
/// first argument is its address). Sorted for binary search.
const SERVER_SKIP_ONE: &[&str] = &[
    "addr",
    "agent-addr",
    "agent-inter",
    "agent-port",
    "agent-send",
    "alpn",
    "ca-file",
    "cc",
    "check-alpn",
    "check-pool-conn-name",
    "check-proto",
    "check-sni",
    "cookie",
    "crl-file",
    "crt",
    "downinter",
    "error-limit",
    "fall",
    "fastinter",
    "from",
    "guid",
    "hash-key",
    "healthcheck",
    "http-hardening",
    "id",
    "idle-ping",
    "init-addr",
    "init-state",
    "inter",
    "ktls",
    "log-bufsize",
    "log-proto",
    "max-reuse",
    "maxconn",
    "maxqueue",
    "minconn",
    "namespace",
    "npn",
    "observe",
    "on-error",
    "on-marked-down",
    "on-marked-up",
    "pool-conn-name",
    "pool-low-conn",
    "pool-max-conn",
    "pool-purge-delay",
    "port",
    "proto",
    "proxy-v2-options",
    "quic-cc-algo",
    "redir",
    "resolve-net",
    "resolve-opts",
    "resolve-prefer",
    "resolvers",
    "rise",
    "shard",
    "slowstart",
    "sni",
    "socks4",
    "source",
    "tcp-md5sig",
    "tcp-ut",
    "track",
    "verify",
    "verifyhost",
    "weight",
    "ws",
];

fn is_global_tls(word: &str) -> bool {
    word.starts_with("ssl-") || word.starts_with("tune.ssl.")
}

fn is_proxy_line(word: &str) -> bool {
    matches!(word, "bind" | "server" | "default-server" | "server-template")
}

/// Number of positional arguments before options (`cfgparse-listen.c:2652`,
/// `server.c:3777-3953`).
fn proxy_prefix_args(line: &str) -> usize {
    match line {
        "bind" => 1,
        "server" => 2,
        "server-template" => 3,
        _ => 0,
    }
}

fn takes_ignored_arg(line: &str, name: &str) -> bool {
    let table = if line == "bind" { BIND_SKIP_ONE } else { SERVER_SKIP_ONE };
    table.binary_search(&name).is_ok()
}

fn has_proxy_tls_option(line: &str, args: &[Token<'_>]) -> bool {
    let mut i = proxy_prefix_args(line);
    while let Some(opt) = args.get(i) {
        let name = opt.text.as_ref();
        if VALUE_OPTIONS.contains(&name) || switch(name).is_some() {
            return true;
        }
        i += 1;
        if takes_ignored_arg(line, name) {
            i += 1;
        }
    }
    false
}

impl Extractor for HaproxyCfg {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-haproxy").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    /// A text file named `*.cfg` or `haproxy.cfg*` with a global TLS keyword
    /// or a `bind`/`server`/`default-server`/`server-template` line carrying a
    /// TLS option.
    fn accepts(&self, file: &FileInput<'_>) -> bool {
        let name = file.path().as_str().rsplit('/').next().unwrap_or_default();
        if !file.is_text() || !(name.ends_with(".cfg") || name.starts_with("haproxy.cfg")) {
            return false;
        }
        let bytes = file.bytes().strip_prefix(b"\xef\xbb\xbf").unwrap_or(file.bytes());
        bytes.split(|&b| b == b'\n').any(|raw| {
            let trimmed = raw.trim_ascii_start();
            let first_len = trimmed
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(trimmed.len());
            let Ok(first) = std::str::from_utf8(trimmed.get(..first_len).unwrap_or_default()) else {
                return false;
            };
            if is_global_tls(first) {
                return true;
            }
            if !is_proxy_line(first) {
                return false;
            }
            let Ok(line) = std::str::from_utf8(raw) else {
                return false;
            };
            match words(line, 0) {
                Ok(toks) => toks
                    .split_first()
                    .is_some_and(|(_, args)| has_proxy_tls_option(first, args)),
                // Broken quoting on a proxy line that mentions a TLS option:
                // accept so `extract` reports it `malformed` instead of skipping.
                Err(_) => raw
                    .split(u8::is_ascii_whitespace)
                    .filter(|w| !w.is_empty())
                    .skip(1 + proxy_prefix_args(first))
                    .filter_map(|w| std::str::from_utf8(w).ok())
                    .any(|o| VALUE_OPTIONS.contains(&o) || switch(o).is_some()),
            }
        })
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let text = limited_text(sink.file().bytes(), limits)?;
        let mut budget = limits.max_nodes;
        let (body, mut start) = match text.strip_prefix('\u{feff}') {
            Some(rest) => (rest, 3),
            None => (text, 0),
        };
        for raw in body.split('\n') {
            let line_start = start;
            start += raw.len() + 1;
            let words = words(raw, line_start)?;
            let Some((first, args)) = words.split_first() else {
                continue;
            };
            budget = budget
                .checked_sub(1)
                .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
            charge_values(&mut budget, args)?;
            let keyword = first.text.as_ref();
            if is_proxy_line(keyword) {
                options(sink, keyword, args)?;
            } else if is_global_tls(keyword) {
                global(sink, first, args)?;
            }
        }
        Ok(())
    }
}

/// A global keyword: `ssl-default-bind-curves X25519MLKEM768:X25519`.
fn global(sink: &mut FactSink<'_>, first: &Token<'_>, args: &[Token<'_>]) -> Result<(), ExtractError> {
    let keyword = first.text.as_ref();
    let d = Draft::new("haproxy", keyword, first.range.clone());
    let side = keyword
        .strip_prefix("ssl-default-bind-")
        .or_else(|| keyword.strip_prefix("ssl-default-server-"));
    match (side, args) {
        (Some("curves"), [list]) => groups(sink, &d, list),
        (Some("ciphersuites"), [list]) => suites(sink, &d, list),
        (Some("ciphers"), [list]) => selector(sink, &d, list),
        (Some("options"), _) => {
            // Only the version settings among the options name anything.
            let mut i = 0;
            while let Some(opt) = args.get(i) {
                i += version_option(sink, &d, opt, args.get(i + 1))?.max(1);
            }
            Ok(())
        }
        _ if NOT_ALGORITHMS.contains(&keyword) => Ok(()),
        // Signature algorithms, DH parameters, the security level, providers,
        // and any TLS keyword this extractor does not know.
        _ => {
            let why = if args.iter().any(|a| a.text.contains('$')) {
                "$"
            } else {
                ""
            };
            d.listed(sink, &first.range, reason(why), None)
        }
    }
}

/// The TLS options of a `bind`, `server`, `default-server` or
/// `server-template` line.
fn options(sink: &mut FactSink<'_>, line: &str, args: &[Token<'_>]) -> Result<(), ExtractError> {
    let mut i = proxy_prefix_args(line);
    while let Some(opt) = args.get(i) {
        let name = opt.text.as_ref();
        let d = Draft::new("haproxy", name, opt.range.clone());
        let d = d.with_command(line);
        let used = version_option(sink, &d, opt, args.get(i + 1))?;
        if used > 0 {
            i += used;
            continue;
        }
        i += 1;
        if VALUE_OPTIONS.contains(&name) {
            let Some(value) = args.get(i) else {
                d.listed(sink, &opt.range, UnresolvedReason::UnsupportedSyntax, None)?;
                continue;
            };
            i += 1;
            match name {
                "curves" | "ecdhe" => groups(sink, &d, value)?,
                "ciphersuites" => suites(sink, &d, value)?,
                "ciphers" => selector(sink, &d, value)?,
                // sigalgs, client-sigalgs.
                _ => d.listed(sink, &opt.range, reason(&value.text), None)?,
            }
        } else if takes_ignored_arg(line, name) {
            i += 1;
        }
    }
    Ok(())
}

/// A version setting (§5.1): `ssl-min-ver V` and `ssl-max-ver V` are bounds;
/// `no-X` turns one version off; `force-X` makes X the only one. Returns
/// how many words it used, 0 when `opt` is not one.
fn version_option(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    opt: &Token<'_>,
    next: Option<&Token<'_>>,
) -> Result<usize, ExtractError> {
    let name = opt.text.as_ref();
    let bound_setting = match name {
        "ssl-min-ver" => Some(Setting::MinVersion),
        "ssl-max-ver" => Some(Setting::MaxVersion),
        _ => None,
    };
    if let Some(setting) = bound_setting {
        return match next {
            Some(value) => bound(sink, d, value, setting).map(|()| 2),
            None => d
                .listed(sink, &opt.range, UnresolvedReason::UnsupportedSyntax, None)
                .map(|()| 1),
        };
    }
    match switch(name) {
        Some((setting, version)) => d.setting(sink, &opt.range, setting, vec![version], &[]).map(|()| 1),
        None => Ok(0),
    }
}

/// `no-tlsv10` → TLS 1.0 turned off; `force-tlsv12` → TLS 1.2 only.
fn switch(word: &str) -> Option<(Setting, ProtocolVersion)> {
    let (setting, rest) = match (word.strip_prefix("no-"), word.strip_prefix("force-")) {
        (Some(rest), _) => (Setting::DisabledVersions, rest),
        (None, Some(rest)) => (Setting::Versions, rest),
        (None, None) => return None,
    };
    let version = match rest {
        "sslv3" => ProtocolVersion::Ssl3,
        "tlsv10" => ProtocolVersion::Tls10,
        "tlsv11" => ProtocolVersion::Tls11,
        "tlsv12" => ProtocolVersion::Tls12,
        "tlsv13" => ProtocolVersion::Tls13,
        _ => return None,
    };
    Some((setting, version))
}

/// The words of one line (§2.2): space and tab separate them; `\` escapes
/// one character; `"…"` quotes weakly and `'…'` strongly; an unquoted,
/// unescaped `#` starts a comment. A word with no quote or escape lines up
/// with the file; any other spans its whole text. An unclosed quote is
/// malformed at the quote.
fn words(line: &str, at: usize) -> Result<Vec<Token<'_>>, ExtractError> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        while matches!(b.get(i), Some(b' ' | b'\t' | b'\r')) {
            i += 1;
        }
        match b.get(i) {
            None | Some(b'#') => return Ok(out),
            Some(_) => {}
        }
        let start = i;
        let mut text = String::new();
        let mut plain = true;
        while let Some(&c) = b.get(i) {
            match c {
                b' ' | b'\t' | b'\r' | b'#' => break,
                b'\\' => {
                    plain = false;
                    let next = line.get(i + 1..).and_then(|s| s.chars().next());
                    text.extend(next);
                    i += 1 + next.map_or(0, char::len_utf8);
                }
                b'\'' => {
                    plain = false;
                    let close = b[i + 1..]
                        .iter()
                        .position(|&x| x == b'\'')
                        .ok_or(ExtractError::Malformed { at: offset(at + i) })?;
                    text.push_str(line.get(i + 1..i + 1 + close).unwrap_or_default());
                    i += close + 2;
                }
                b'"' => {
                    plain = false;
                    let mut j = i + 1;
                    loop {
                        match b.get(j) {
                            Some(b'"') => {
                                i = j + 1;
                                break;
                            }
                            Some(b'\\') => match b.get(j + 1) {
                                Some(&esc @ (b'"' | b'\\' | b'\'' | b' ' | b'#' | b'$')) => {
                                    text.push(char::from(esc));
                                    j += 2;
                                }
                                Some(b't') => {
                                    text.push('\t');
                                    j += 2;
                                }
                                Some(b'n') => {
                                    text.push('\n');
                                    j += 2;
                                }
                                Some(b'r') => {
                                    text.push('\r');
                                    j += 2;
                                }
                                Some(_) => {
                                    text.push('\\');
                                    j += 1;
                                }
                                None => return Err(ExtractError::Malformed { at: offset(at + i) }),
                            },
                            Some(_) => {
                                let run = b[j..]
                                    .iter()
                                    .position(|x| matches!(x, b'"' | b'\\'))
                                    .map_or(b.len(), |n| j + n);
                                text.push_str(line.get(j..run).unwrap_or_default());
                                j = run;
                            }
                            None => return Err(ExtractError::Malformed { at: offset(at + i) }),
                        }
                    }
                }
                _ => {
                    let run = b[i..]
                        .iter()
                        .position(|x| matches!(x, b' ' | b'\t' | b'\r' | b'#' | b'\\' | b'"' | b'\''))
                        .map_or(b.len(), |n| i + n);
                    text.push_str(line.get(i..run).unwrap_or_default());
                    i = run;
                }
            }
        }
        out.push(Token {
            range: at + start..at + i,
            plain_at: plain.then_some(at + start),
            text: if plain {
                Cow::Borrowed(line.get(start..i).unwrap_or_default())
            } else {
                Cow::Owned(text)
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_tables_are_sorted_and_disjoint_from_tls_options() {
        for table in [BIND_SKIP_ONE, SERVER_SKIP_ONE] {
            for pair in table.windows(2) {
                assert!(pair[0] < pair[1], "unsorted skip table: {} >= {}", pair[0], pair[1]);
            }
            for &kw in table {
                assert!(!VALUE_OPTIONS.contains(&kw), "{kw} is in both skip and VALUE_OPTIONS");
                assert!(switch(kw).is_none(), "{kw} is in both skip and switch");
            }
        }
    }
}
