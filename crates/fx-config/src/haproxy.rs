//! HAProxy: the TLS keywords of the global section and the TLS options of
//! `bind`, `server` and `default-server` lines.
//!
//! Source: HAProxy's `doc/configuration.txt` (corpus `github-haproxy-haproxy`,
//! read 2026-12-04): §2.2 for quoting; §3.1 for `ssl-default-bind-curves`,
//! `-ciphersuites`, `-ciphers`, `-sigalgs`, `-options` and their `-server-`
//! twins; §5.1 and §5.2 for the `bind` and `server` options `curves`,
//! `ecdhe`, `ciphersuites`, `ciphers`, `sigalgs`, `ssl-min-ver`, `no-tlsv10`
//! and the rest.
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

fn is_global_tls(word: &str) -> bool {
    word.starts_with("ssl-") || word.starts_with("tune.ssl.")
}

fn is_proxy_line(word: &str) -> bool {
    matches!(word, "bind" | "server" | "default-server")
}

impl Extractor for HaproxyCfg {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-haproxy").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    /// A text file named `*.cfg` or `haproxy.cfg*` with a global TLS keyword
    /// or a `bind`/`server` line carrying a TLS option.
    fn accepts(&self, file: &FileInput<'_>) -> bool {
        let name = file.path().as_str().rsplit('/').next().unwrap_or_default();
        if !file.is_text() || !(name.ends_with(".cfg") || name.starts_with("haproxy.cfg")) {
            return false;
        }
        file.bytes().split(|&b| b == b'\n').any(|line| {
            let mut words = line
                .split(u8::is_ascii_whitespace)
                .filter(|w| !w.is_empty())
                .map(|w| std::str::from_utf8(w).unwrap_or_default());
            match words.next() {
                Some(w) if is_global_tls(w) => true,
                Some(w) if is_proxy_line(w) => words.any(|o| VALUE_OPTIONS.contains(&o) || switch(o).is_some()),
                Some(_) | None => false,
            }
        })
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let text = limited_text(sink.file().bytes(), limits)?;
        let mut budget = limits.max_nodes;
        let mut start = 0;
        for raw in text.split('\n') {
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

/// The TLS options of a `bind`, `server` or `default-server` line.
fn options(sink: &mut FactSink<'_>, line: &str, args: &[Token<'_>]) -> Result<(), ExtractError> {
    let mut i = 0;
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
        if !VALUE_OPTIONS.contains(&name) {
            continue;
        }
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
                b'"' | b'\'' => {
                    plain = false;
                    let close = b[i + 1..]
                        .iter()
                        .position(|&x| x == c)
                        .ok_or(ExtractError::Malformed { at: offset(at + i) })?;
                    text.push_str(line.get(i + 1..i + 1 + close).unwrap_or_default());
                    i += close + 2;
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
