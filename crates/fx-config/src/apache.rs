//! Apache httpd: the TLS directives of `mod_ssl`.
//!
//! Source: <https://httpd.apache.org/docs/2.4/mod/mod_ssl.html>, read
//! 2026-12-04. Directive names match without case. `SSLCipherSuite` takes an
//! optional protocol: with `TLSv1.3` the value is a list of TLS 1.3 suites,
//! otherwise an OpenSSL cipher string. `SSLOpenSSLConfCmd` passes one OpenSSL
//! configuration command, as nginx's `ssl_conf_command` does.
//!
//! Every `SSL…` directive ends as a fact, a listed fact (Q-E31) or one of
//! [`NOT_ALGORITHMS`]; see the crate docs. `Include` is never followed (R11).

use crate::common::{Draft, limited_text, offset};
use crate::tls;
use crate::values::{Token, charge_values, conf_command, enabled, selector, suites};
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, ProtocolVersion, Setting,
    UnresolvedReason,
};
use std::borrow::Cow;

/// Reads the `mod_ssl` directives of Apache httpd configuration files.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApacheConf;

/// `mod_ssl` directives that state no algorithm (lowercase): certificate and
/// key files, revocation, OCSP and stapling, caches, switches, verification.
pub const NOT_ALGORITHMS: &[&str] = &[
    "sslcacertificatefile",
    "sslcacertificatepath",
    "sslcadnrequestfile",
    "sslcadnrequestpath",
    "sslcarevocationcheck",
    "sslcarevocationfile",
    "sslcarevocationpath",
    "sslcertificatechainfile",
    "sslcertificatefile",
    "sslcertificatekeyfile",
    "sslcompression",
    "sslcryptodevice",
    "sslengine",
    "sslfips",
    "sslhonorcipherorder",
    "sslinsecurerenegotiation",
    "sslocspdefaultresponder",
    "sslocspenable",
    "sslocspnoverify",
    "sslocspoverrideresponder",
    "sslocspproxyurl",
    "sslocsprespondercertificatefile",
    "sslocsprespondertimeout",
    "sslocspresponsemaxage",
    "sslocspresponsetimeskew",
    "sslocspuserequestnonce",
    "ssloptions",
    "sslpassphrasedialog",
    "sslproxycacertificatefile",
    "sslproxycacertificatepath",
    "sslproxycarevocationcheck",
    "sslproxycarevocationfile",
    "sslproxycarevocationpath",
    "sslproxycheckpeercn",
    "sslproxycheckpeerexpire",
    "sslproxycheckpeername",
    "sslproxyengine",
    "sslproxymachinecertificatechainfile",
    "sslproxymachinecertificatefile",
    "sslproxymachinecertificatepath",
    "sslproxyverify",
    "sslproxyverifydepth",
    "sslrandomseed",
    "sslrenegbuffersize",
    "sslrequire",
    "sslrequiressl",
    "sslsessioncache",
    "sslsessioncachetimeout",
    "sslsessionticketkeyfile",
    "sslsessiontickets",
    "sslstaplingcache",
    "sslstaplingerrorcachetimeout",
    "sslstaplingfaketrylater",
    "sslstaplingforceurl",
    "sslstaplingrespondertimeout",
    "sslstaplingresponsemaxage",
    "sslstaplingresponsetimeskew",
    "sslstaplingreturnrespondererrors",
    "sslstaplingstandardcachetimeout",
    "sslstrictsnivhostcheck",
    "sslusername",
    "sslusestapling",
    "sslverifyclient",
    "sslverifydepth",
    "sslvhostsnipolicy",
];

/// `SSL` and letters only: `mod_ssl`'s naming. nginx's `ssl_…` never matches.
fn is_ssl_directive(word: &str) -> bool {
    word.len() > 3
        && word.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("ssl"))
        && word.bytes().all(|b| b.is_ascii_alphabetic())
}

impl Extractor for ApacheConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-apache").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    /// A text file named `*.conf`, `*.conf.in` or `.htaccess` in which a line
    /// starts with a `mod_ssl` directive.
    fn accepts(&self, file: &FileInput<'_>) -> bool {
        let name = file.path().as_str().rsplit('/').next().unwrap_or_default();
        if !file.is_text() || !(name.ends_with(".conf") || name.ends_with(".conf.in") || name == ".htaccess") {
            return false;
        }
        file.bytes().split(|&b| b == b'\n').any(|line| {
            let mut words = line.trim_ascii_start().splitn(2, |b| b.is_ascii_whitespace());
            let first = words.next().and_then(|w| std::str::from_utf8(w).ok());
            first.is_some_and(is_ssl_directive) && words.next().is_some()
        })
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let text = limited_text(sink.file().bytes(), limits)?;
        let mut budget = limits.max_nodes;
        let mut depth: u32 = 0;
        for line in logical_lines(text) {
            budget = budget
                .checked_sub(1)
                .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
            let trimmed = line.text.trim_start();
            let at = line.start + (line.text.len() - trimmed.len());
            if trimmed.starts_with("</") {
                depth = depth.checked_sub(1).ok_or(ExtractError::Malformed { at: offset(at) })?;
                continue;
            }
            if trimmed.starts_with('<') {
                depth = depth.saturating_add(1);
                if depth > limits.max_depth {
                    return Err(ExtractError::LimitExceeded(LimitKind::Depth));
                }
                continue;
            }
            let lead = line.text.len() - trimmed.len();
            let words = words(trimmed, at, line.aligned.saturating_sub(lead))?;
            let Some((name, args)) = words.split_first() else {
                continue;
            };
            charge_values(&mut budget, args)?;
            if !is_ssl_directive(&name.text) {
                continue;
            }
            let d = Draft::new("httpd", &name.text, name.range.clone());
            let indirect = args.iter().any(|a| a.text.contains("${"));
            let reason = if indirect {
                UnresolvedReason::ConfigIndirection
            } else {
                UnresolvedReason::UnsupportedSyntax
            };
            match name.text.to_ascii_lowercase().as_str() {
                "sslopensslconfcmd" => conf_command(sink, &d, &name.range, args)?,
                "sslciphersuite" | "sslproxyciphersuite" => match args {
                    [protocol, list] if protocol.text.eq_ignore_ascii_case("TLSv1.3") => suites(sink, &d, list)?,
                    // An OpenSSL cipher string, for every protocol or for "SSL" (up to TLS 1.2).
                    [spec] => selector(sink, &d, spec)?,
                    [protocol, spec] if protocol.text.eq_ignore_ascii_case("SSL") => selector(sink, &d, spec)?,
                    _ => d.listed(sink, &name.range, reason, None)?,
                },
                "sslprotocol" | "sslproxyprotocol" => protocol(sink, &d, &name.range, args)?,
                lower if NOT_ALGORITHMS.contains(&lower) => {}
                // The SRP directives, and any mod_ssl directive this extractor
                // does not know.
                _ => d.listed(sink, &name.range, reason, None)?,
            }
        }
        if depth > 0 {
            return Err(ExtractError::Malformed { at: offset(text.len()) });
        }
        Ok(())
    }
}

/// `SSLProtocol` (mod_ssl, case-insensitive names): a plain list is the
/// enabled set; `-X` entries, after `all` or alone, turn versions off
/// relative to the build's default (`disabled-versions`, since `all` itself
/// depends on the OpenSSL build). Any other mix of `+` and `-` is listed.
fn protocol(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    directive: &std::ops::Range<usize>,
    args: &[Token<'_>],
) -> Result<(), ExtractError> {
    let signed = |t: &Token<'_>| t.text.starts_with(['+', '-']);
    if !args.is_empty() && !args.iter().any(|t| signed(t) || t.text.eq_ignore_ascii_case("all")) {
        return enabled(sink, d, directive, args);
    }
    let rest = match args.split_first() {
        Some((first, rest)) if first.text.eq_ignore_ascii_case("all") => rest,
        _ => args,
    };
    let off: Option<Vec<ProtocolVersion>> = rest
        .iter()
        .map(|t| t.text.strip_prefix('-').and_then(tls::version))
        .collect();
    match (off, rest.first(), rest.last()) {
        (Some(v), Some(first), Some(last)) => d.setting(
            sink,
            &(first.range.start..last.range.end),
            Setting::DisabledVersions,
            v,
            &[],
        ),
        _ => d.listed(sink, directive, UnresolvedReason::UnsupportedSyntax, None),
    }
}

/// One configuration line: physical lines joined where one ends in `\`.
struct Line<'a> {
    start: usize,
    text: Cow<'a, str>,
    /// Bytes of `text` that line up with the file: all of it, or the first
    /// physical part of a joined line.
    aligned: usize,
}

/// The logical lines of the file, without blank lines and `#` comments. A
/// joined line no longer lines up with the file after its first part, so its
/// words are placed by the first part (`words`).
fn logical_lines(text: &str) -> Vec<Line<'_>> {
    let mut out: Vec<Line<'_>> = Vec::new();
    let mut pending: Option<Line<'_>> = None;
    let mut start = 0;
    for raw in text.split('\n') {
        let line_start = start;
        start += raw.len() + 1;
        let (body, continues) = match raw.strip_suffix('\\') {
            Some(body) => (body, true),
            None => (raw, false),
        };
        let line = match pending.take() {
            Some(mut p) => {
                p.text.to_mut().push(' ');
                p.text.to_mut().push_str(body);
                p
            }
            None => Line {
                start: line_start,
                text: Cow::Borrowed(body),
                aligned: body.len(),
            },
        };
        if continues {
            pending = Some(line);
            continue;
        }
        let t = line.text.trim_start();
        if !(t.is_empty() || t.starts_with('#')) {
            out.push(line);
        }
    }
    if let Some(p) = pending {
        out.push(p);
    }
    out
}

/// The words of a line, as `ap_getword_conf` splits them: whitespace between
/// words, `"…"` or `'…'` around a word with `\` escaping the quote. Ranges
/// are into the file for a word inside the first `aligned` bytes; a word of
/// a joined line beyond them spans those bytes instead.
fn words<'a>(line: &'a str, at: usize, aligned: usize) -> Result<Vec<Token<'a>>, ExtractError> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let (text, end, plain) = if c == b'"' || c == b'\'' {
            let mut j = i + 1;
            let mut escaped = false;
            loop {
                match b.get(j) {
                    Some(b'\\') if b.get(j + 1) == Some(&c) => {
                        escaped = true;
                        j += 2;
                    }
                    Some(&q) if q == c => break,
                    Some(_) => j += 1,
                    None => return Err(ExtractError::Malformed { at: offset(at + i) }),
                }
            }
            let inner = line.get(i + 1..j).unwrap_or_default();
            let quote = char::from(c);
            let text = if escaped {
                Cow::Owned(inner.replace(&format!("\\{quote}"), &quote.to_string()))
            } else {
                Cow::Borrowed(inner)
            };
            (text, j + 1, !escaped)
        } else {
            let j = b[i..]
                .iter()
                .position(u8::is_ascii_whitespace)
                .map_or(b.len(), |n| i + n);
            (Cow::Borrowed(line.get(i..j).unwrap_or_default()), j, true)
        };
        let content = if plain && c != b'"' && c != b'\'' { i } else { i + 1 };
        out.push(if end <= aligned {
            Token {
                range: at + i..at + end,
                plain_at: plain.then_some(at + content),
                text,
            }
        } else {
            Token {
                range: at..at + aligned,
                plain_at: None,
                text,
            }
        });
        i = end;
    }
    Ok(out)
}
