//! strongSwan IPsec configuration extractor (`swanctl.conf` and `ipsec.conf`,
//! ARCHITECTURE §3, QUEUE B-02d), read from the file's bytes alone (ADR-0004).
//!
//! Primary sources, read 2026-12-19 at strongSwan commit
//! `e7573555010415c0e743dbaed72cf77a98d406b4` (corpus `github-strongswan-strongswan`):
//! - `swanctl.conf` syntax (comments, double-quoted strings, escapes, `\\\r?\n`
//!   continuations, `include`, sections, `: ref` inheritance, space-joined
//!   multi-part values): `src/libstrongswan/settings/settings_lexer.l:68-233`
//!   and `src/libstrongswan/settings/settings_parser.y:120-205`.
//! - `swanctl.conf` documented options: `src/swanctl/swanctl.opt:1-1505`.
//! - `ipsec.conf` syntax (legacy `version`, `@#` hex IDs, column-0 sections,
//!   indented `STRING = value` including quoted keywords, double-quoted
//!   strings, escapes, `include`): `src/starter/parser/lexer.l:64-157` and
//!   `src/starter/parser/parser.y:103-207`.
//! - `ipsec.conf` keyword table: `src/starter/keywords.txt:27-168`.
//! - Proposal lists, strict `!`, `default`, `-` transform splitting:
//!   `src/libcharon/plugins/vici/vici_config.c:590-611`,
//!   `src/libcharon/plugins/stroke/stroke_config.c:140-193`,
//!   `src/libstrongswan/crypto/proposal/proposal.c:1330-1370`.
//! - Static transform keywords (153 entries, including `mlkem512`, `mlkem768`,
//!   `mlkem1024`) and RFC 9370 `ke<1-7>_<method>` dynamic parser:
//!   `src/libstrongswan/crypto/proposal/proposal_keywords_static.txt:33-185`
//!   and `src/libstrongswan/crypto/key_exchange.c:498-534`.
//!
//! - Authentication methods and public-key/signature constraints (`auth`,
//!   `leftauth*`, `rightauth*`, `authby`):
//!   `src/libcharon/plugins/vici/vici_config.c:1166-1222`,
//!   `src/libcharon/plugins/stroke/stroke_config.c:524-603`,
//!   `src/libstrongswan/credentials/auth_cfg.c:612-665`,
//!   `src/starter/args.c:96-108`,
//!   `src/starter/starterstroke.c:238-279`.
//!
//! Includes are never followed (ADR-0004, R11, D6): every `include` emits a
//! `config-indirection` fact. Every unknown keyword or unknown transform is
//! listed as `unsupported-syntax`, never silently ignored (QUEUE B-02).

use crate::common::{Draft, Use, offset};
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, Role, Symbol, UnresolvedReason,
    UsageContext,
};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

/// strongSwan `swanctl.conf` and `ipsec.conf` extractor (`config-strongswan`).
#[derive(Clone, Copy, Debug, Default)]
pub struct StrongswanConf;

/// Accepted filename suffixes after `swanctl.conf` or `ipsec.conf`.
/// Refuses manpage templates (`.5`, `.5.in`, `.5.head.in`, `.5.tail.in`).
const CONFIG_SUFFIXES: &[&str] = &[".in", ".default", ".example", ".dist", ".sample"];

/// Documented non-proposal keys of `swanctl.conf` (`src/swanctl/swanctl.opt`,
/// at `e75735550104`). Sorted and unique (checked by a unit test).
///
/// `auth` is handled separately: plain methods (`pubkey`, `psk`, `eap`,
/// `eap-<method>` without `:`, `xauth`, `xauth-<backend>`) emit nothing, while
/// signature/key constraints (`rsa-2048-sha1`, `rsa/pss-sha512`, `pubkey-sha384`,
/// `eap-tls:ecdsa-384-sha384`) are listed as `unsupported-syntax`.
pub const SWANCTL_NOT_ALGORITHMS: &[&str] = &[
    "aaa_id",
    "addrs",
    "aggressive",
    "ca_id",
    "cacert",
    "cacerts",
    "cert_policy",
    "cert_uri_base",
    "certs",
    "childless",
    "close_action",
    "copy_df",
    "copy_dscp",
    "copy_ecn",
    "crl_uris",
    "dpd_action",
    "dpd_delay",
    "dpd_timeout",
    "dscp",
    "eap_id",
    "encap",
    "file",
    "fragmentation",
    "groups",
    "handle",
    "hostaccess",
    "hw_offload",
    "icmp",
    "id",
    "if_id_in",
    "if_id_out",
    "inactivity",
    "interface",
    "ipcomp",
    "keyingtries",
    "label",
    "label_mode",
    "life_bytes",
    "life_packets",
    "life_time",
    "local_addrs",
    "local_port",
    "local_ts",
    "mark_in",
    "mark_in_sa",
    "mark_out",
    "mediated_by",
    "mediation",
    "mediation_peer",
    "mobike",
    "mode",
    "module",
    "ocsp",
    "ocsp_uris",
    "over_time",
    "per_cpu_sas",
    "pin",
    "policies",
    "policies_fwd_out",
    "pools",
    "ppk_id",
    "ppk_required",
    "priority",
    "pubkeys",
    "pull",
    "rand_bytes",
    "rand_packets",
    "rand_time",
    "reauth_time",
    "rekey_bytes",
    "rekey_packets",
    "rekey_time",
    "remote_addrs",
    "remote_port",
    "remote_ts",
    "replay_window",
    "reqid",
    "revocation",
    "round",
    "secret",
    "send_cert",
    "send_certreq",
    "set_mark_in",
    "set_mark_out",
    "sha256_96",
    "slot",
    "start_action",
    "tfc_padding",
    "unique",
    "updown",
    "version",
    "vips",
    "xauth_id",
];

/// Pool attribute keys allowed inside `pools.<name>` (`swanctl.opt:1441-1449`).
const POOL_ATTRIBUTES: &[&str] = &[
    "addrs",
    "dhcp",
    "dns",
    "nbns",
    "netmask",
    "p_cscf",
    "server",
    "split_exclude",
    "split_include",
    "subnet",
];

/// Documented non-proposal keys of `ipsec.conf` (`src/starter/keywords.txt` at
/// `e75735550104`, regular and deprecated). Sorted and unique.
pub const IPSEC_NOT_ALGORITHMS: &[&str] = &[
    "aaa_identity",
    "aggressive",
    "also",
    "auto",
    "cacert",
    "cachecrls",
    "certuribase",
    "charondebug",
    "charonstart",
    "closeaction",
    "compress",
    "crlcheckinterval",
    "crluri",
    "crluri1",
    "crluri2",
    "dpdaction",
    "dpddelay",
    "dpdtimeout",
    "dumpdir",
    "eap",
    "eap_identity",
    "force_keepalive",
    "forceencaps",
    "fragicmp",
    "fragmentation",
    "hidetos",
    "ikedscp",
    "ikelifetime",
    "inactivity",
    "installpolicy",
    "interfaces",
    "keep_alive",
    "keyexchange",
    "keyingtries",
    "keylife",
    "klipsdebug",
    "ldapbase",
    "ldaphost",
    "left",
    "leftallowany",
    "leftca",
    "leftca2",
    "leftcert",
    "leftcert2",
    "leftcertpolicy",
    "leftdns",
    "leftfirewall",
    "leftgroups",
    "leftgroups2",
    "lefthostaccess",
    "leftid",
    "leftid2",
    "leftikeport",
    "leftnexthop",
    "leftprotoport",
    "leftrsasigkey",
    "leftsendcert",
    "leftsigkey",
    "leftsourceip",
    "leftsubnet",
    "leftsubnetwithin",
    "leftupdown",
    "lifebytes",
    "lifepackets",
    "lifetime",
    "marginbytes",
    "marginpackets",
    "margintime",
    "mark",
    "mark_in",
    "mark_out",
    "me_peerid",
    "mediated_by",
    "mediation",
    "mobike",
    "modeconfig",
    "nat_traversal",
    "nocrsend",
    "ocspuri",
    "ocspuri1",
    "ocspuri2",
    "overridemtu",
    "packetdefault",
    "pfs",
    "pfsgroup",
    "pkcs11initargs",
    "pkcs11keepstate",
    "pkcs11module",
    "pkcs11proxy",
    "plutodebug",
    "plutostart",
    "plutostderrlog",
    "postpluto",
    "prepluto",
    "reauth",
    "rekey",
    "rekeyfuzz",
    "rekeymargin",
    "replay_window",
    "reqid",
    "right",
    "rightallowany",
    "rightca",
    "rightca2",
    "rightcert",
    "rightcert2",
    "rightcertpolicy",
    "rightdns",
    "rightfirewall",
    "rightgroups",
    "rightgroups2",
    "righthostaccess",
    "rightid",
    "rightid2",
    "rightikeport",
    "rightnexthop",
    "rightprotoport",
    "rightrsasigkey",
    "rightsendcert",
    "rightsigkey",
    "rightsourceip",
    "rightsubnet",
    "rightsubnetwithin",
    "rightupdown",
    "sha256_96",
    "strictcrlpolicy",
    "tfc",
    "type",
    "uniqueids",
    "virtual_private",
    "xauth",
    "xauth_identity",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Swanctl,
    Ipsec,
}

impl Extractor for StrongswanConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-strongswan").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        // 2: pinned from B-02d on schema 1.4 (A-64 counting starts at 2).
        // 3: schema 1.5 (B-02f).
        3
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && format_of_path(file.path().as_str()).is_some()
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        if u64::try_from(bytes.len()).map_or(true, |n| n > limits.max_bytes) {
            return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
        }
        let Some(fmt) = format_of_path(sink.file().path().as_str()) else {
            return Ok(());
        };
        let mut budget = limits.max_nodes;
        match fmt {
            Format::Swanctl => extract_swanctl(bytes, sink, limits.max_depth, &mut budget),
            Format::Ipsec => extract_ipsec(bytes, sink, &mut budget),
        }
    }
}

/// Identifies strongSwan configuration files from their repository path.
///
/// Accepts:
/// - `swanctl.conf` and `swanctl.conf.{in,default,example,dist,sample}`;
/// - `*.conf` directly under `swanctl/conf.d/`;
/// - `ipsec.conf` and `ipsec.conf.{in,default,example,dist,sample}`.
pub(crate) fn format_of_path(path: &str) -> Option<Format> {
    let mut rev = path.rsplit('/');
    let base = rev.next()?;
    let parent = rev.next();
    let grandparent = rev.next();
    let lower = base.to_ascii_lowercase();

    if lower == "swanctl.conf" {
        return Some(Format::Swanctl);
    }
    if let Some(rest) = lower.strip_prefix("swanctl.conf")
        && CONFIG_SUFFIXES.contains(&rest)
    {
        return Some(Format::Swanctl);
    }
    if lower.ends_with(".conf")
        && parent.is_some_and(|d| d.eq_ignore_ascii_case("conf.d"))
        && grandparent.is_some_and(|g| g.eq_ignore_ascii_case("swanctl"))
    {
        return Some(Format::Swanctl);
    }

    if lower == "ipsec.conf" {
        return Some(Format::Ipsec);
    }
    if let Some(rest) = lower.strip_prefix("ipsec.conf")
        && CONFIG_SUFFIXES.contains(&rest)
    {
        return Some(Format::Ipsec);
    }
    None
}

fn spend(budget: &mut u64) -> Result<(), ExtractError> {
    *budget = budget
        .checked_sub(1)
        .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
    Ok(())
}

fn safe_symbol(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|s| Symbol::new(*s).is_ok())
        .unwrap_or("unknown")
}

/// A parsed value, kept as raw bytes so Latin-1 bytes never abort the file.
struct Value<'a> {
    bytes: Cow<'a, [u8]>,
    range: Range<usize>,
    /// True when `bytes` is a single verbatim slice at `range` (no quotes,
    /// escapes, or multi-part space joins), so sub-ranges map directly.
    verbatim: bool,
}

impl<'a> Value<'a> {
    fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.bytes.as_ref()).ok()
    }

    fn inner(&self, sub: &Range<usize>) -> Range<usize> {
        if self.verbatim {
            (self.range.start + sub.start)..(self.range.start + sub.end)
        } else {
            self.range.clone()
        }
    }
}

/// Scans a double-quoted string (`<str>` state in both `settings_lexer.l:200-232`
/// and `src/starter/parser/lexer.l:127-157`). `pos` points to the opening `"`.
/// Returns `(decoded_bytes, end_offset_after_closing_quote)`.
fn scan_quoted(bytes: &[u8], pos: usize, ignore_cr: bool) -> Result<(Vec<u8>, usize), ExtractError> {
    let mut i = pos + 1;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Ok((out, i + 1));
        }
        if ignore_cr && b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(ExtractError::Malformed { at: offset(pos) });
            }
            match bytes[i + 1] {
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'\n' => {
                    // `\\\n` merges lines (`settings_lexer.l:227`, `lexer.l:152`).
                    i += 2;
                }
                b'\r' if bytes.get(i + 2) == Some(&b'\n') => {
                    // `\\\r\n` merges lines.
                    i += 3;
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    Err(ExtractError::Malformed { at: offset(pos) })
}

/// Scans an `include` target (`<inc>` state in `settings_lexer.l:162-198` and
/// `lexer.l:91-125`). `allow_brace_stop` is true for `swanctl.conf` (`}` ends
/// an unquoted include pattern).
fn scan_include(bytes: &[u8], mut i: usize, allow_brace_stop: bool) -> Result<(Value<'_>, usize), ExtractError> {
    let start = i;
    if bytes.get(i) == Some(&b'"') {
        let (decoded, end) = scan_quoted(bytes, i, allow_brace_stop)?;
        return Ok((
            Value {
                bytes: Cow::Owned(decoded),
                range: start..end,
                verbatim: false,
            },
            end,
        ));
    }
    let mut buf: Option<Vec<u8>> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' && allow_brace_stop {
            if buf.is_none() {
                buf = Some(bytes[start..i].to_vec());
            }
            i += 1;
            continue;
        }
        if matches!(b, b'#' | b'\n' | b'\t' | b' ') || (allow_brace_stop && b == b'}') {
            break;
        }
        if b == b'"' {
            // Inline quoted segment in `<inc>` (`settings_lexer.l:186`, `lexer.l:113`).
            let (decoded, end) = scan_quoted(bytes, i, allow_brace_stop)?;
            let owned = buf.get_or_insert_with(|| bytes[start..i].to_vec());
            owned.extend_from_slice(&decoded);
            return Ok((
                Value {
                    bytes: Cow::Owned(buf.unwrap_or_default()),
                    range: start..end,
                    verbatim: false,
                },
                end,
            ));
        }
        if b == b'\\' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'"' | b'#' | b'}' | b' ') {
            let owned = buf.get_or_insert_with(|| bytes[start..i].to_vec());
            owned.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        if let Some(ref mut owned) = buf {
            owned.push(b);
        }
        i += 1;
    }
    let range = start..i;
    let val = match buf {
        Some(owned) => Value {
            bytes: Cow::Owned(owned),
            range,
            verbatim: false,
        },
        None => Value {
            bytes: Cow::Borrowed(&bytes[start..i]),
            range,
            verbatim: true,
        },
    };
    Ok((val, i))
}

// ============================================================================
// swanctl.conf parser (`settings_lexer.l` + `settings_parser.y`)
// ============================================================================

fn is_swanctl_name_byte(b: u8) -> bool {
    !matches!(
        b,
        b'#' | b'{' | b'}' | b':' | b'.' | b',' | b'=' | b'"' | b'\r' | b'\n' | b'\t' | b' '
    )
}

fn skip_swanctl_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        return i;
    }
}

/// Scans a `swanctl.conf` setting value (`<val>` state in `settings_lexer.l:125-160`,
/// joined by a single space per `settings_parser.y:186-188`).
fn scan_swanctl_value(bytes: &[u8], mut i: usize) -> Result<(Option<Value<'_>>, usize), ExtractError> {
    let mut first_start: Option<usize> = None;
    let mut last_end: usize = i;
    let mut single_unquoted: Option<Range<usize>> = None;
    let mut joined: Option<Vec<u8>> = None;
    let mut parts: usize = 0;

    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
        if i >= bytes.len() || matches!(bytes[i], b'#' | b'}' | b'\n') {
            break;
        }
        let part_start = i;
        if first_start.is_none() {
            first_start = Some(part_start);
        }
        if bytes[i] == b'"' {
            let (decoded, end) = scan_quoted(bytes, i, true)?;
            if parts == 0 {
                joined = Some(decoded);
            } else {
                let buf = joined.get_or_insert_with(|| {
                    single_unquoted
                        .as_ref()
                        .map_or_else(Vec::new, |r| bytes[r.clone()].to_vec())
                });
                buf.push(b' ');
                buf.extend_from_slice(&decoded);
            }
            single_unquoted = None;
            last_end = end;
            i = end;
            parts += 1;
        } else {
            while i < bytes.len() && !matches!(bytes[i], b'#' | b'}' | b'"' | b'\r' | b'\n' | b'\t' | b' ') {
                i += 1;
            }
            let part_end = i;
            if parts == 0 {
                single_unquoted = Some(part_start..part_end);
            } else {
                let buf =
                    joined.get_or_insert_with(|| single_unquoted.take().map_or_else(Vec::new, |r| bytes[r].to_vec()));
                buf.push(b' ');
                buf.extend_from_slice(&bytes[part_start..part_end]);
            }
            last_end = part_end;
            parts += 1;
        }
    }

    let val = match (first_start, single_unquoted, joined) {
        (Some(start), Some(r), None) => Some(Value {
            bytes: Cow::Borrowed(&bytes[r]),
            range: start..last_end,
            verbatim: true,
        }),
        (Some(start), _, Some(buf)) => Some(Value {
            bytes: Cow::Owned(buf),
            range: start..last_end,
            verbatim: false,
        }),
        _ => None,
    };
    Ok((val, i))
}

fn trim_ascii_hws(mut raw: &[u8]) -> &[u8] {
    while raw.first().is_some_and(|b| matches!(b, b' ' | b'\t')) {
        raw = &raw[1..];
    }
    while raw.last().is_some_and(|b| matches!(b, b' ' | b'\t')) {
        raw = &raw[..raw.len() - 1];
    }
    raw
}

/// Returns true iff an `auth` / `leftauth*` / `rightauth*` value names a plain
/// authentication method with no public-key, curve, key-size, or signature-hash
/// constraint (`vici_config.c:1166-1222`, `stroke_config.c:524-603`,
/// `auth_cfg.c:612-665`).
fn is_plain_auth_method(raw: &[u8], ipsec: bool) -> bool {
    let v = trim_ascii_hws(raw);
    if v.is_empty() {
        return false;
    }
    if v.eq_ignore_ascii_case(b"pubkey") || v.eq_ignore_ascii_case(b"psk") {
        return true;
    }
    if ipsec
        && (v.eq_ignore_ascii_case(b"secret") || v.eq_ignore_ascii_case(b"any") || v.eq_ignore_ascii_case(b"never"))
    {
        return true;
    }
    if v.eq_ignore_ascii_case(b"xauth") || (v.len() > 6 && v[..6].eq_ignore_ascii_case(b"xauth-")) {
        return true;
    }
    // `eap` / `eap-<method>` without `:` carries no public-key constraint
    // (`vici_config.c:1203-1208`, `stroke_config.c:557-562`).
    if (v.eq_ignore_ascii_case(b"eap") || (v.len() > 4 && v[..4].eq_ignore_ascii_case(b"eap-"))) && !v.contains(&b':') {
        return true;
    }
    false
}

/// Returns true iff an `ipsec.conf` `authby` value is one of the 10 legacy
/// `LST_authby` entries (`src/starter/args.c:96-108`), which `starterstroke.c:238-279`
/// maps to plain `"pubkey"` / `"psk"` / `"xauth"` (or `"never"`) with no
/// signature-algorithm constraint.
fn is_plain_authby(raw: &[u8]) -> bool {
    let v = trim_ascii_hws(raw);
    matches!(
        v,
        b"psk"
            | b"secret"
            | b"pubkey"
            | b"rsa"
            | b"rsasig"
            | b"ecdsa"
            | b"ecdsasig"
            | b"xauthpsk"
            | b"xauthrsasig"
            | b"never"
    )
}

fn is_swanctl_known_non_algo(key: &str, sections: &[Vec<u8>]) -> bool {
    if SWANCTL_NOT_ALGORITHMS.binary_search(&key).is_ok() {
        return true;
    }
    // `secrets.<type>.id<suffix>` (`swanctl.opt:1291`).
    if sections.first().is_some_and(|s| s.as_slice() == b"secrets") && key.starts_with("id") {
        return true;
    }
    // `pools.<name>.<attr>` (`swanctl.opt:1441-1449`): named attributes or numeric IDs.
    if sections.first().is_some_and(|s| s.as_slice() == b"pools")
        && (POOL_ATTRIBUTES.binary_search(&key).is_ok() || (!key.is_empty() && key.bytes().all(|b| b.is_ascii_digit())))
    {
        return true;
    }
    false
}

fn extract_swanctl(
    bytes: &[u8],
    sink: &mut FactSink<'_>,
    max_depth: u32,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let mut i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
    let mut sections: Vec<Vec<u8>> = Vec::new();

    loop {
        i = skip_swanctl_ws_and_comments(bytes, i);
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'}' {
            if sections.pop().is_none() {
                return Err(ExtractError::Malformed { at: offset(i) });
            }
            i += 1;
            continue;
        }
        // Quotes at statement/key position fail `is_swanctl_name_byte` below (`settings_lexer.l:97-100`).
        spend(budget)?;

        // Check `"include"[\t ]+/[^=]` (`settings_lexer.l:92-95`).
        if bytes[i..].starts_with(b"include") && bytes.get(i + 7).is_some_and(|b| matches!(b, b' ' | b'\t')) {
            let inc_start = i;
            let mut j = i + 7;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if bytes.get(j) != Some(&b'=') {
                let (val, next) = scan_include(bytes, j, true)?;
                let dir_range = inc_start..val.range.end.max(j);
                let d = Draft::new_in(UsageContext::Ipsec, "strongswan", "include", dir_range);
                let at = if val.range.is_empty() {
                    inc_start..next
                } else {
                    val.range.clone()
                };
                d.listed(sink, &at, UnresolvedReason::ConfigIndirection, val.as_str())?;
                i = next;
                continue;
            }
        }

        // Scan `NAME` (`settings_lexer.l:68, 102`).
        let name_start = i;
        while i < bytes.len() && is_swanctl_name_byte(bytes[i]) {
            i += 1;
        }
        if i == name_start {
            return Err(ExtractError::Malformed { at: offset(name_start) });
        }
        let name_bytes = &bytes[name_start..i];

        i = skip_swanctl_ws_and_comments(bytes, i);
        if i >= bytes.len() {
            return Err(ExtractError::Malformed { at: offset(name_start) });
        }

        match bytes[i] {
            b'{' => {
                if u32::try_from(sections.len()).map_or(true, |d| d >= max_depth) {
                    return Err(ExtractError::LimitExceeded(LimitKind::Depth));
                }
                sections.push(name_bytes.to_vec());
                i += 1;
            }
            b':' => {
                // Section reference `NAME : ref (, ref)* {` (`settings_parser.y:151-170`).
                i += 1;
                loop {
                    i = skip_swanctl_ws_and_comments(bytes, i);
                    let r_start = i;
                    while i < bytes.len() && (is_swanctl_name_byte(bytes[i]) || bytes[i] == b'.') {
                        i += 1;
                    }
                    if i == r_start {
                        return Err(ExtractError::Malformed { at: offset(r_start) });
                    }
                    spend(budget)?;
                    i = skip_swanctl_ws_and_comments(bytes, i);
                    if bytes.get(i) == Some(&b',') {
                        i += 1;
                        continue;
                    }
                    break;
                }
                if bytes.get(i) != Some(&b'{') {
                    return Err(ExtractError::Malformed { at: offset(i) });
                }
                if u32::try_from(sections.len()).map_or(true, |d| d >= max_depth) {
                    return Err(ExtractError::LimitExceeded(LimitKind::Depth));
                }
                sections.push(name_bytes.to_vec());
                i += 1;
            }
            b'=' => {
                i += 1;
                let (val, next) = scan_swanctl_value(bytes, i)?;
                let dir_end = val.as_ref().map_or(i, |v| v.range.end);
                let directive_range = name_start..dir_end;
                let key_utf8 = std::str::from_utf8(name_bytes).ok();
                let sym = safe_symbol(name_bytes);

                match key_utf8 {
                    Some("proposals" | "esp_proposals" | "ah_proposals") => {
                        let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, directive_range.clone());
                        match val {
                            Some(ref v) => emit_proposals(sink, &d, v, false, budget)?,
                            None => d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, None)?,
                        }
                    }
                    Some("auth") => {
                        if !val
                            .as_ref()
                            .is_some_and(|v| is_plain_auth_method(v.bytes.as_ref(), false))
                        {
                            let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, directive_range.clone());
                            let name = val.as_ref().and_then(Value::as_str);
                            d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, name)?;
                        }
                    }
                    Some(k) if is_swanctl_known_non_algo(k, &sections) => {}
                    _ => {
                        // Unknown keyword: list as `unsupported-syntax`, never silent (QUEUE B-02).
                        let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, directive_range.clone());
                        d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, key_utf8)?;
                    }
                }
                i = next;
            }
            _ => {
                return Err(ExtractError::Malformed { at: offset(i) });
            }
        }
    }

    if !sections.is_empty() {
        return Err(ExtractError::Malformed {
            at: offset(bytes.len()),
        });
    }
    Ok(())
}

// ============================================================================
// ipsec.conf parser (`src/starter/parser/lexer.l` + `parser.y`)
// ============================================================================

/// One scanned `ipsec.conf` `STRING` token.
struct IpsecToken<'a> {
    bytes: Cow<'a, [u8]>,
    range: Range<usize>,
    verbatim: bool,
    next: usize,
}

/// Scans one `STRING` token of `ipsec.conf` (`lexer.l:81-89`): either a
/// double-quoted string or `(@#)?[^"#= \t\n]+`.
fn scan_ipsec_string(bytes: &[u8], mut i: usize) -> Result<Option<IpsecToken<'_>>, ExtractError> {
    if i >= bytes.len() || matches!(bytes[i], b'\n' | b'\r' | b'=' | b' ' | b'\t') {
        return Ok(None);
    }
    if bytes[i] == b'#' {
        return Ok(None);
    }
    let start = i;
    if bytes[i] == b'"' {
        let (decoded, end) = scan_quoted(bytes, i, false)?;
        return Ok(Some(IpsecToken {
            bytes: Cow::Owned(decoded),
            range: start..end,
            verbatim: false,
            next: end,
        }));
    }
    if bytes[i..].starts_with(b"@#") {
        i += 2;
    }
    while i < bytes.len() && !matches!(bytes[i], b'"' | b'#' | b'=' | b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i == start {
        return Ok(None);
    }
    Ok(Some(IpsecToken {
        bytes: Cow::Borrowed(&bytes[start..i]),
        range: start..i,
        verbatim: true,
        next: i,
    }))
}

/// Skips to the next `\n` (or EOF), returning the index after `\n` (or `bytes.len()`).
fn skip_to_eol(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    if i < bytes.len() { i + 1 } else { i }
}

fn extract_ipsec(bytes: &[u8], sink: &mut FactSink<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let mut i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };

    while i < bytes.len() {
        let line_start = i;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let indented = i > line_start;
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'\r' {
            i += 1;
            if bytes.get(i) == Some(&b'\n') {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\n' {
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            i = skip_to_eol(bytes, i);
            continue;
        }

        // Legacy `^[\t ]*"version"[^\n]*$` (`lexer.l:64`).
        if bytes[i..].starts_with(b"version")
            && bytes
                .get(i + 7)
                .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            i = skip_to_eol(bytes, i);
            continue;
        }

        spend(budget)?;

        // `"include"[\t ]+/[^=]` (`lexer.l:76-79`).
        if bytes[i..].starts_with(b"include") && bytes.get(i + 7).is_some_and(|b| matches!(b, b' ' | b'\t')) {
            let inc_start = i;
            let mut j = i + 7;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if bytes.get(j) != Some(&b'=') {
                let (val, next) = scan_include(bytes, j, false)?;
                let dir_range = inc_start..val.range.end.max(j);
                let d = Draft::new_in(UsageContext::Ipsec, "strongswan", "include", dir_range);
                let at = if val.range.is_empty() {
                    inc_start..next
                } else {
                    val.range.clone()
                };
                d.listed(sink, &at, UnresolvedReason::ConfigIndirection, val.as_str())?;
                i = skip_to_eol(bytes, next);
                continue;
            }
        }

        if !indented {
            // Section header at column 0: `config setup`, `conn <name>`, `ca <name>` (`lexer.l:72-74`).
            let is_section = bytes[i..].starts_with(b"config setup")
                || (bytes[i..].starts_with(b"conn") && bytes.get(i + 4).is_some_and(|b| matches!(b, b' ' | b'\t')))
                || (bytes[i..].starts_with(b"ca") && bytes.get(i + 2).is_some_and(|b| matches!(b, b' ' | b'\t')));
            if is_section {
                i = skip_to_eol(bytes, i);
                continue;
            }
            // Unrecognized non-indented line: list as `unsupported-syntax`, never drop silently.
            let end = bytes[i..]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map_or(bytes.len(), |k| i + k);
            let dir_range = i..end;
            let d = Draft::new_in(UsageContext::Ipsec, "strongswan", "unknown", dir_range.clone());
            d.listed(sink, &dir_range, UnresolvedReason::UnsupportedSyntax, None)?;
            i = skip_to_eol(bytes, end);
            continue;
        }

        // Indented setting: `STRING = value` (`parser.y:156-190`, `lexer.l:81-89`).
        let key_start = i;
        let Some(key_tok) = scan_ipsec_string(bytes, i)? else {
            let end = bytes[i..]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map_or(bytes.len(), |k| i + k);
            let dir_range = i..end;
            let d = Draft::new_in(UsageContext::Ipsec, "strongswan", "unknown", dir_range.clone());
            d.listed(sink, &dir_range, UnresolvedReason::UnsupportedSyntax, None)?;
            i = skip_to_eol(bytes, end);
            continue;
        };
        let (key_bytes, key_range, next_after_key) = (key_tok.bytes, key_tok.range, key_tok.next);
        i = next_after_key;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') || key_bytes.is_empty() {
            let end = bytes[i..]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map_or(bytes.len(), |k| i + k);
            let dir_range = key_start..end.max(key_range.end);
            let sym = safe_symbol(key_bytes.as_ref());
            let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, dir_range.clone());
            d.listed(sink, &dir_range, UnresolvedReason::UnsupportedSyntax, None)?;
            i = skip_to_eol(bytes, end);
            continue;
        }
        i += 1; // consume '='

        // Collect zero or more `STRING` tokens joined by a single space (`parser.y:192-207`).
        let mut first_val_start: Option<usize> = None;
        let mut last_val_end: usize = i;
        let mut single_unquoted: Option<Range<usize>> = None;
        let mut joined: Option<Vec<u8>> = None;
        let mut parts: usize = 0;
        let mut syntax_error = false;

        loop {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= bytes.len() || matches!(bytes[i], b'\n' | b'\r' | b'#') {
                break;
            }
            if let Some(tok) = scan_ipsec_string(bytes, i)? {
                if first_val_start.is_none() {
                    first_val_start = Some(tok.range.start);
                }
                if parts == 0 && tok.verbatim {
                    single_unquoted = Some(tok.range.clone());
                } else {
                    let buf = joined
                        .get_or_insert_with(|| single_unquoted.take().map_or_else(Vec::new, |r| bytes[r].to_vec()));
                    if parts > 0 {
                        buf.push(b' ');
                    }
                    buf.extend_from_slice(tok.bytes.as_ref());
                }
                last_val_end = tok.range.end;
                i = tok.next;
                parts += 1;
            } else {
                // Unexpected `=` inside an unquoted value (`parser.y:192-207`,
                // `lexer.l:81-89`): syntax error; never emit partial proven facts.
                syntax_error = true;
                break;
            }
        }

        if syntax_error {
            let end = bytes[i..]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map_or(bytes.len(), |k| i + k);
            let dir_range = key_start..end.max(key_range.end);
            let sym = safe_symbol(key_bytes.as_ref());
            let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, dir_range.clone());
            d.listed(sink, &dir_range, UnresolvedReason::UnsupportedSyntax, None)?;
            i = skip_to_eol(bytes, end);
            continue;
        }

        let val = match (first_val_start, single_unquoted, joined) {
            (Some(start), Some(r), None) => Some(Value {
                bytes: Cow::Borrowed(&bytes[r]),
                range: start..last_val_end,
                verbatim: true,
            }),
            (Some(start), _, Some(buf)) => Some(Value {
                bytes: Cow::Owned(buf),
                range: start..last_val_end,
                verbatim: false,
            }),
            _ => None,
        };

        let directive_range = key_start..last_val_end.max(key_range.end);
        let key_utf8 = std::str::from_utf8(key_bytes.as_ref()).ok();
        let sym = safe_symbol(key_bytes.as_ref());

        match key_utf8 {
            Some("ike" | "esp" | "ah") => {
                let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, directive_range.clone());
                match val {
                    Some(ref v) => emit_proposals(sink, &d, v, true, budget)?,
                    None => d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, None)?,
                }
            }
            Some("leftauth" | "leftauth2" | "rightauth" | "rightauth2") => {
                if !val
                    .as_ref()
                    .is_some_and(|v| is_plain_auth_method(v.bytes.as_ref(), true))
                {
                    let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, directive_range.clone());
                    let name = val.as_ref().and_then(Value::as_str);
                    d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, name)?;
                }
            }
            Some("authby") => {
                if !val.as_ref().is_some_and(|v| is_plain_authby(v.bytes.as_ref())) {
                    let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, directive_range.clone());
                    let name = val.as_ref().and_then(Value::as_str);
                    d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, name)?;
                }
            }
            Some(k) if IPSEC_NOT_ALGORITHMS.binary_search(&k).is_ok() => {}
            _ => {
                let d = Draft::new_in(UsageContext::Ipsec, "strongswan", sym, directive_range.clone());
                d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, key_utf8)?;
            }
        }

        i = skip_to_eol(bytes, i);
    }
    Ok(())
}

// ============================================================================
// Proposal & transform parsing (`proposal.c`, `proposal_keywords_static.txt`)
// ============================================================================

/// Emits facts for a comma-separated list of strongSwan proposals.
///
/// When `ipsec_strict_bang` is true (`ipsec.conf`, `stroke_config.c:149-191`),
/// a trailing `!` makes the list strict; without `!`, strongSwan appends its
/// built-in default proposals at the end, emitted as a trailing `default`
/// `ConfigIndirection` member.
fn emit_proposals(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    val: &Value<'_>,
    ipsec_strict_bang: bool,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let raw = val.bytes.as_ref();
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let mut start = 0;
    while start < end && matches!(raw[start], b' ' | b'\t') {
        start += 1;
    }
    if start >= end {
        return d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, None);
    }

    let strict = if ipsec_strict_bang && raw[end - 1] == b'!' {
        end -= 1;
        true
    } else {
        !ipsec_strict_bang
    };

    let mut pos: u64 = 0;
    let mut seg_start = start;
    for i in start..=end {
        if i < end && raw[i] != b',' {
            continue;
        }
        let mut p_start = seg_start;
        let mut p_end = i;
        seg_start = i + 1;
        while p_start < p_end && matches!(raw[p_start], b' ' | b'\t') {
            p_start += 1;
        }
        while p_end > p_start && matches!(raw[p_end - 1], b' ' | b'\t') {
            p_end -= 1;
        }
        if p_start >= p_end {
            continue;
        }
        spend(budget)?;
        pos = pos.saturating_add(1);
        let prop = &raw[p_start..p_end];
        let prop_range = val.inner(&(p_start..p_end));

        if !ipsec_strict_bang && prop.eq_ignore_ascii_case(b"default") {
            let name = std::str::from_utf8(prop).ok();
            d.listed_at(sink, &prop_range, UnresolvedReason::ConfigIndirection, name, Some(pos))?;
            continue;
        }

        emit_one_proposal(sink, d, val, p_start, p_end, pos, budget)?;
    }

    if pos == 0 {
        return d.listed(sink, &val.range, UnresolvedReason::UnsupportedSyntax, val.as_str());
    }

    if !strict {
        spend(budget)?;
        d.listed_at(
            sink,
            &val.range,
            UnresolvedReason::ConfigIndirection,
            Some("default"),
            Some(pos.saturating_add(1)),
        )?;
    }
    Ok(())
}

/// Emits facts for one `-`-separated proposal (`proposal.c:1336`).
fn emit_one_proposal(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    val: &Value<'_>,
    start: usize,
    end: usize,
    proposal_pos: u64,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let raw = val.bytes.as_ref();
    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut seg_start = start;
    let mut any = false;

    for i in start..=end {
        if i < end && raw[i] != b'-' {
            continue;
        }
        let mut t_start = seg_start;
        let mut t_end = i;
        seg_start = i + 1;
        while t_start < t_end && raw[t_start] == b' ' {
            t_start += 1;
        }
        while t_end > t_start && raw[t_end - 1] == b' ' {
            t_end -= 1;
        }
        if t_start >= t_end {
            continue;
        }
        spend(budget)?;
        let tok_bytes = &raw[t_start..t_end];
        if !seen.insert(tok_bytes) {
            continue;
        }
        any = true;
        let tok_range = val.inner(&(t_start..t_end));
        let Ok(tok) = std::str::from_utf8(tok_bytes) else {
            d.listed_at(
                sink,
                &tok_range,
                UnresolvedReason::UnsupportedSyntax,
                None,
                Some(proposal_pos),
            )?;
            continue;
        };

        match classify_transform(tok) {
            Transform::Skip => {}
            Transform::Mapped(m) => {
                d.used(
                    sink,
                    &tok_range,
                    &Use {
                        id: m.primary,
                        role: m.role,
                        name: tok,
                        position: Some(proposal_pos),
                        tuple: None,
                        mode: m.mode,
                        key_bits: m.key_bits,
                    },
                )?;
                if let Some(hash) = m.hash {
                    d.used(
                        sink,
                        &tok_range,
                        &Use {
                            id: hash,
                            role: Role::Hash,
                            name: tok,
                            position: Some(proposal_pos),
                            tuple: None,
                            mode: None,
                            key_bits: None,
                        },
                    )?;
                }
            }
            Transform::Unregistered(role) => {
                d.member_in_role(
                    sink,
                    &tok_range,
                    role,
                    UnresolvedReason::UnsupportedSyntax,
                    tok,
                    Some(proposal_pos),
                    None,
                )?;
            }
            Transform::Unknown => {
                d.listed_at(
                    sink,
                    &tok_range,
                    UnresolvedReason::UnsupportedSyntax,
                    Some(tok),
                    Some(proposal_pos),
                )?;
            }
        }
    }

    if !any {
        let prop_range = val.inner(&(start..end));
        d.listed_at(
            sink,
            &prop_range,
            UnresolvedReason::UnsupportedSyntax,
            None,
            Some(proposal_pos),
        )?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapped {
    primary: &'static str,
    role: Role,
    mode: Option<&'static str>,
    key_bits: Option<u64>,
    hash: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transform {
    /// Non-cryptographic flag (`esn`, `noesn`, `none`, `modpnone`, `ke<1-7>_none`).
    Skip,
    /// Mapped to one (or primary + hash) Ferrolith registry id.
    Mapped(Mapped),
    /// Recognized strongSwan transform with no Ferrolith registry id yet.
    Unregistered(Role),
    /// Unrecognized token.
    Unknown,
}

const fn enc(id: &'static str, mode: Option<&'static str>, key_bits: Option<u64>) -> Transform {
    Transform::Mapped(Mapped {
        primary: id,
        role: Role::SymmetricEncryption,
        mode,
        key_bits,
        hash: None,
    })
}

const fn mac(id: &'static str, hash: Option<&'static str>) -> Transform {
    Transform::Mapped(Mapped {
        primary: id,
        role: Role::Mac,
        mode: None,
        key_bits: None,
        hash,
    })
}

const fn ke(id: &'static str, key_bits: Option<u64>) -> Transform {
    Transform::Mapped(Mapped {
        primary: id,
        role: Role::KeyEstablishment,
        mode: None,
        key_bits,
        hash: None,
    })
}

/// Maps a strongSwan `KEY_EXCHANGE_METHOD` transform (`proposal_keywords_static.txt:152-183`).
fn classify_ke(tok: &str) -> Option<Transform> {
    Some(match tok {
        "none" | "modpnone" => Transform::Skip,
        "modpnull" | "gost256" | "gost512" => Transform::Unregistered(Role::KeyEstablishment),
        "modp768" => ke("dh", Some(768)),
        "modp1024" | "modp1024s160" => ke("dh", Some(1024)),
        "modp1536" => ke("dh", Some(1536)),
        "modp2048" | "modp2048s224" | "modp2048s256" => ke("dh", Some(2048)),
        "modp3072" => ke("dh", Some(3072)),
        "modp4096" => ke("dh", Some(4096)),
        "modp6144" => ke("dh", Some(6144)),
        "modp8192" => ke("dh", Some(8192)),
        // Small prime curves without a dedicated registry id map to generic `ecdh`
        // (matching `tls.rs:51-55`, A-50 / GA-13) so rules flag them.
        "ecp192" | "ecp224" | "ecp224bp" => ke("ecdh", None),
        "ecp256" => ke("ecdh-p256", None),
        "ecp384" => ke("ecdh-p384", None),
        "ecp521" => ke("ecdh-p521", None),
        "ecp256bp" => ke("ecdh-brainpoolp256r1", None),
        "ecp384bp" => ke("ecdh-brainpoolp384r1", None),
        "ecp512bp" => ke("ecdh-brainpoolp512r1", None),
        "curve25519" | "x25519" => ke("x25519", None),
        "curve448" | "x448" => ke("x448", None),
        "mlkem512" => ke("ml-kem-512", None),
        "mlkem768" => ke("ml-kem-768", None),
        "mlkem1024" => ke("ml-kem-1024", None),
        _ => return None,
    })
}

/// Maps any strongSwan proposal transform (`proposal_keywords_static.txt:33-185`
/// and RFC 9370 `ke<1-7>_<method>` in `key_exchange.c:500-534`).
fn classify_transform(tok: &str) -> Transform {
    // RFC 9370 additional key exchange: `ke<1-7>_<ke_method>` (`key_exchange.c:507-520`).
    let b = tok.as_bytes();
    if b.len() > 4
        && b[0].eq_ignore_ascii_case(&b'k')
        && b[1].eq_ignore_ascii_case(&b'e')
        && (b'1'..=b'7').contains(&b[2])
        && b[3] == b'_'
    {
        return classify_ke(&tok[4..]).unwrap_or(Transform::Unknown);
    }

    if let Some(k) = classify_ke(tok) {
        return k;
    }

    match tok {
        // ESN flags (`proposal_keywords_static.txt:184-185`).
        "esn" | "noesn" => Transform::Skip,

        // Encryption (`proposal_keywords_static.txt:33-127`).
        "null" => enc("null-cipher", None, None),
        "des" => enc("des", Some("cbc"), None),
        "3des" => enc("3des", Some("cbc"), None),
        "aes" | "aes128" => enc("aes-128", Some("cbc"), None),
        "aes192" => enc("aes-192", Some("cbc"), None),
        "aes256" => enc("aes-256", Some("cbc"), None),
        "aes128ctr" => enc("aes-128", Some("ctr"), None),
        "aes192ctr" => enc("aes-192", Some("ctr"), None),
        "aes256ctr" => enc("aes-256", Some("ctr"), None),
        "aes128ccm8" | "aes128ccm64" | "aes128ccm12" | "aes128ccm96" | "aes128ccm16" | "aes128ccm128" | "aes128ccm" => {
            enc("aes-128", Some("ccm"), None)
        }
        "aes192ccm8" | "aes192ccm64" | "aes192ccm12" | "aes192ccm96" | "aes192ccm16" | "aes192ccm128" | "aes192ccm" => {
            enc("aes-192", Some("ccm"), None)
        }
        "aes256ccm8" | "aes256ccm64" | "aes256ccm12" | "aes256ccm96" | "aes256ccm16" | "aes256ccm128" | "aes256ccm" => {
            enc("aes-256", Some("ccm"), None)
        }
        "aes128gcm8" | "aes128gcm64" | "aes128gcm12" | "aes128gcm96" | "aes128gcm16" | "aes128gcm128" | "aes128gcm" => {
            enc("aes-128", Some("gcm"), None)
        }
        "aes192gcm8" | "aes192gcm64" | "aes192gcm12" | "aes192gcm96" | "aes192gcm16" | "aes192gcm128" | "aes192gcm" => {
            enc("aes-192", Some("gcm"), None)
        }
        "aes256gcm8" | "aes256gcm64" | "aes256gcm12" | "aes256gcm96" | "aes256gcm16" | "aes256gcm128" | "aes256gcm" => {
            enc("aes-256", Some("gcm"), None)
        }
        "chacha20poly1305" | "chacha20poly1305compat" => enc("chacha20-poly1305", None, None),
        "blowfish" | "blowfish128" => enc("blowfish", Some("cbc"), Some(128)),
        "blowfish192" => enc("blowfish", Some("cbc"), Some(192)),
        "blowfish256" => enc("blowfish", Some("cbc"), Some(256)),
        "aes128gmac" | "aes192gmac" | "aes256gmac" | "camellia" | "camellia128" | "camellia192" | "camellia256"
        | "camellia128ctr" | "camellia192ctr" | "camellia256ctr" | "camellia128ccm8" | "camellia128ccm64"
        | "camellia128ccm12" | "camellia128ccm96" | "camellia128ccm16" | "camellia128ccm128" | "camellia192ccm8"
        | "camellia192ccm64" | "camellia192ccm12" | "camellia192ccm96" | "camellia192ccm16" | "camellia192ccm128"
        | "camellia256ccm8" | "camellia256ccm64" | "camellia256ccm12" | "camellia256ccm96" | "camellia256ccm16"
        | "camellia256ccm128" | "cast128" | "serpent" | "serpent128" | "serpent192" | "serpent256" | "twofish"
        | "twofish128" | "twofish192" | "twofish256" => Transform::Unregistered(Role::SymmetricEncryption),

        // Integrity and PRF (`proposal_keywords_static.txt:128-151`).
        "sha" | "sha1" | "sha1_160" | "prfsha1" => mac("hmac", Some("sha-1")),
        "sha256" | "sha2_256" | "sha256_96" | "sha2_256_96" | "prfsha256" => mac("hmac", Some("sha-256")),
        "sha384" | "sha2_384" | "prfsha384" => mac("hmac", Some("sha-384")),
        "sha512" | "sha2_512" | "prfsha512" => mac("hmac", Some("sha-512")),
        "md5" | "md5_128" | "prfmd5" => mac("hmac", Some("md5")),
        "aescmac" | "prfaescmac" => mac("cmac", None),
        "aesxcbc" | "camelliaxcbc" | "prfaesxcbc" | "prfcamelliaxcbc" => Transform::Unregistered(Role::Mac),

        _ => Transform::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fx_core::AlgorithmId;

    #[test]
    fn path_acceptance_covers_swanctl_and_ipsec_and_refuses_manpages() {
        for (p, want) in [
            ("swanctl.conf", Some(Format::Swanctl)),
            ("etc/swanctl/swanctl.conf", Some(Format::Swanctl)),
            ("etc/swanctl/swanctl.conf.in", Some(Format::Swanctl)),
            ("etc/swanctl/swanctl.conf.example", Some(Format::Swanctl)),
            ("etc/swanctl/conf.d/base.conf", Some(Format::Swanctl)),
            ("ipsec.conf", Some(Format::Ipsec)),
            ("etc/ipsec.conf", Some(Format::Ipsec)),
            ("etc/ipsec.conf.in", Some(Format::Ipsec)),
            ("etc/ipsec.conf.sample", Some(Format::Ipsec)),
            ("man/ipsec.conf.5.in", None),
            ("src/swanctl/swanctl.conf.5.head.in", None),
            ("src/swanctl/swanctl.conf.5.tail.in", None),
            ("etc/nginx/conf.d/site.conf", None),
            ("etc/ssh/sshd_config", None),
            ("openssl.cnf", None),
        ] {
            assert_eq!(format_of_path(p), want, "path {p}");
        }
    }

    #[test]
    fn not_algorithm_tables_are_sorted_and_unique() {
        assert!(SWANCTL_NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]));
        assert!(POOL_ATTRIBUTES.windows(2).all(|w| w[0] < w[1]));
        assert!(IPSEC_NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn every_mapped_transform_is_in_the_registry_with_valid_role() {
        let samples = [
            "null",
            "des",
            "3des",
            "aes",
            "aes128",
            "aes192",
            "aes256",
            "aes128ctr",
            "aes256ctr",
            "aes128ccm16",
            "aes192ccm12",
            "aes256ccm8",
            "aes128gcm16",
            "aes192gcm16",
            "aes256gcm16",
            "chacha20poly1305",
            "chacha20poly1305compat",
            "blowfish128",
            "blowfish256",
            "sha1",
            "sha256",
            "sha384",
            "sha512",
            "md5",
            "prfsha256",
            "aescmac",
            "modp768",
            "modp1024",
            "modp1536",
            "modp2048",
            "modp3072",
            "modp4096",
            "modp6144",
            "modp8192",
            "ecp192",
            "ecp224",
            "ecp224bp",
            "ecp256",
            "ecp384",
            "ecp521",
            "ecp256bp",
            "ecp384bp",
            "ecp512bp",
            "curve25519",
            "x25519",
            "curve448",
            "x448",
            "mlkem512",
            "mlkem768",
            "mlkem1024",
            "ke1_mlkem768",
            "KE7_mlkem1024",
            "ke2_x25519",
        ];
        for tok in samples {
            let Transform::Mapped(m) = classify_transform(tok) else {
                panic!("expected Mapped for {tok}");
            };
            let alg = AlgorithmId::new(m.primary).expect("registered primary");
            assert!(alg.info().roles.contains(&m.role), "{tok} role mismatch");
            if let Some(h) = m.hash {
                let ha = AlgorithmId::new(h).expect("registered hash");
                assert!(ha.info().roles.contains(&Role::Hash), "{tok} hash role mismatch");
            }
        }
        assert_eq!(classify_transform("ke8_mlkem768"), Transform::Unknown);
        assert_eq!(classify_transform("ke0_mlkem768"), Transform::Unknown);
        assert_eq!(classify_transform("ke1_aes256"), Transform::Unknown);
        assert_eq!(classify_transform("ke1_none"), Transform::Skip);
        assert_eq!(classify_transform("esn"), Transform::Skip);
        assert_eq!(classify_transform("noesn"), Transform::Skip);
    }
}
