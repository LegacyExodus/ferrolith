//! OpenSSH server (`sshd_config`) and client (`ssh_config`) configuration
//! extractor (ARCHITECTURE §3, QUEUE B-02c), read from the file's bytes alone
//! (ADR-0004).
//!
//! Primary sources, read 2026-12-19 at OpenSSH portable commit
//! `7eb0ba1cbe23449ea2c52d8117f214a571b3af0c` (corpus `github-openssh-openssh-portable`):
//! - Line splitting, `=` separator, quotes, escapes and inline `#` comments:
//!   `servconf.c:1168-1188` (`process_server_config_line_depth`),
//!   `readconf.c:1235-1260` (`process_config_line_depth`),
//!   `misc.c:493-544` (`strdelim_internal`, `strdelim`),
//!   `misc.c:2170-2236` (`argv_split`, `terminate_on_comment = 1`).
//! - Server keywords and aliases: `servconf.h:150-271` (`SSHD_CONFIG_ENTRIES`),
//!   `servconf.c:533-542`, `1396-1432`, `1779-1817`, `2542-2579`.
//! - Client keywords and aliases: `readconf.c:175-325`, `1648-1725`, `2418-2449`,
//!   `2518-2521`.
//! - `+`, `-`, `^` list edits, wildcards and deduplication:
//!   `kex-names.c:201-334` (`kex_names_cat`, `kex_assemble_names`),
//!   `sshd_config.5:566-578, 972-984, 1064-1082`.
//! - Algorithm wire names and mappings:
//!   - KEX: `kex.h:46-61`, `kex-names.c:53-88`; RFC 4253 §8, RFC 4419,
//!     RFC 5656 §4, RFC 8268 §3, RFC 8731 §3, RFC 10042 §2.3 (B-02f).
//!   - Ciphers: `cipher.c:85-110`; RFC 4253 §6.3, RFC 4344, RFC 4345, RFC 5647.
//!   - MACs: `mac.c:58-80`; RFC 4253 §6.4, RFC 6668.
//!   - Public-key / signature algorithms: `sshkey.c:90-152`, `myproposal.h:43-64`;
//!     RFC 4253 §6.6, RFC 5656 §6.2, RFC 8332 §3, RFC 8709 §4.
//!   - Fingerprint digests: `digest-openssl.c:58-65` (`ssh_digest_alg_by_name`).

//! - Non-upstream vendor extensions such as `GSSAPIKexAlgorithms` (added by
//!   Debian/Ubuntu `debian/patches/gssapi.patch` and Fedora `openssh` for
//!   RFC 4462 GSSAPI key exchange; `sshd_config(5)` on `manpages.debian.org`,
//!   checked 2026-12-19) are not in upstream OpenSSH `servconf.h`/`readconf.c`
//!   and are listed as `unsupported-syntax` rather than ignored.

use crate::common::{Draft, Use, offset};
use fx_core::{
    ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, Role, Symbol, UnresolvedReason,
    UsageContext,
};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

/// OpenSSH server (`sshd_config`) and client (`ssh_config`) extractor
/// (`config-ssh`).
#[derive(Clone, Copy, Debug, Default)]
pub struct SshConf;

/// Accepted filename suffixes after `sshd_config.` or `ssh_config.`.
/// Explicitly excludes manpages (`.5`, `.5.in`), docs, and scripts.
const CONFIG_SUFFIXES: &[&str] = &[".in", ".default", ".example", ".dist", ".sample", ".conf"];

/// Known OpenSSH directives that do not configure cryptographic algorithms
/// (paths, forwarding, timeouts, authentication flags, block headers).
/// Listed here for census accountability (`servconf.h:150-335`, `readconf.c:175-325`).
pub const NOT_ALGORITHMS: &[&str] = &[
    "acceptenv",
    "addkeystoagent",
    "addressfamily",
    "afstokenpassing",
    "agentsocketpath",
    "allowagentforwarding",
    "allowgroups",
    "allowstreamlocalforwarding",
    "allowtcpforwarding",
    "allowusers",
    "authenticationmethods",
    "authorizedkeyscommand",
    "authorizedkeyscommanduser",
    "authorizedkeysfile",
    "authorizedkeysfile2",
    "authorizedprincipalscommand",
    "authorizedprincipalscommanduser",
    "authorizedprincipalsfile",
    "banner",
    "batchmode",
    "bindaddress",
    "bindinterface",
    "canonicaldomains",
    "canonicalizefallbacklocal",
    "canonicalizehostname",
    "canonicalizemaxdots",
    "canonicalizepermittedcnames",
    "certificatefile",
    "challengeresponseauthentication",
    "channeltimeout",
    "checkhostip",
    "checkmail",
    "chrootdirectory",
    "clearallforwardings",
    "clientalivecountmax",
    "clientaliveinterval",
    "compression",
    "compressionlevel",
    "connectionattempts",
    "connecttimeout",
    "controlmaster",
    "controlpath",
    "controlpersist",
    "denygroups",
    "denyusers",
    "disableforwarding",
    "dsaauthentication",
    "dynamicforward",
    "enableescapecommandline",
    "enablesshkeysign",
    "escapechar",
    "exitonforwardfailure",
    "exposeauthinfo",
    "fallbacktorsh",
    "forcecommand",
    "forkafterauthentication",
    "forwardagent",
    "forwardx11",
    "forwardx11timeout",
    "forwardx11trusted",
    "gatewayports",
    "globalknownhostsfile",
    "globalknownhostsfile2",
    "gssapiauthentication",
    "gssapicleanupcredentials",
    "gssapidelegatecredentials",
    "gssapistrictacceptorcheck",
    "hashknownhosts",
    "host",
    "hostbasedauthentication",
    "hostbasedusesnamefrompacketonly",
    "hostcertificate",
    "hostdsakey",
    "hostkey",
    "hostkeyagent",
    "hostkeyalias",
    "hostname",
    "identitiesonly",
    "identityagent",
    "identityfile",
    "identityfile2",
    "ignorerhosts",
    "ignoreunknown",
    "ignoreuserknownhosts",
    "ipqos",
    "kbdinteractiveauthentication",
    "kbdinteractivedevices",
    "keepalive",
    "kerberosauthentication",
    "kerberosgetafstoken",
    "kerberosorlocalpasswd",
    "kerberostgtpassing",
    "kerberosticketcleanup",
    "keyregenerationinterval",
    "knownhostscommand",
    "listenaddress",
    "localcommand",
    "localforward",
    "logingracetime",
    "loglevel",
    "logverbose",
    "match",
    "maxauthtries",
    "maxsessions",
    "maxstartups",
    "modulifile",
    "nohostauthenticationforlocalhost",
    "numberofpasswordprompts",
    "obscurekeystroketiming",
    "pamservicename",
    "passwordauthentication",
    "permitblacklistedkeys",
    "permitemptypasswords",
    "permitlisten",
    "permitlocalcommand",
    "permitopen",
    "permitremoteopen",
    "permitrootlogin",
    "permittty",
    "permittunnel",
    "permituserenvironment",
    "permituserrc",
    "persourcemaxstartups",
    "persourcenetblocksize",
    "persourcepenalties",
    "persourcepenaltyexemptlist",
    "pidfile",
    "pkcs11provider",
    "port",
    "preferredauthentications",
    "printlastlog",
    "printmotd",
    "protocol",
    "proxycommand",
    "proxyjump",
    "proxyusefdpass",
    "pubkeyauthentication",
    "pubkeyauthoptions",
    "rdomain",
    "refuseconnection",
    "rekeylimit",
    "remotecommand",
    "remoteforward",
    "requesttty",
    "reversemappingcheck",
    "revokedhostkeys",
    "revokedkeys",
    "rhostsauthentication",
    "rhostsrsaauthentication",
    "rsaauthentication",
    "securitykeyprovider",
    "sendenv",
    "serveralivecountmax",
    "serveraliveinterval",
    "serverkeybits",
    "sessiontype",
    "setenv",
    "skeyauthentication",
    "smartcarddevice",
    "sshdauthpath",
    "sshdsessionpath",
    "stdinnull",
    "streamlocalbindmask",
    "streamlocalbindunlink",
    "stricthostkeychecking",
    "strictmodes",
    "subsystem",
    "syslogfacility",
    "tag",
    "tcpkeepalive",
    "tisauthentication",
    "trustedusercakeys",
    "tunnel",
    "tunneldevice",
    "unusedconnectiontimeout",
    "updatehostkeys",
    "usedns",
    "uselogin",
    "usepam",
    "useprivilegedport",
    "useprivilegeseparation",
    "user",
    "userknownhostsfile",
    "userknownhostsfile2",
    "useroaming",
    "usersh",
    "verifyhostkeydns",
    "verifyreversemapping",
    "versionaddendum",
    "visualhostkey",
    "warnweakcrypto",
    "x11displayoffset",
    "x11forwarding",
    "x11uselocalhost",
    "xauthlocation",
];

impl Extractor for SshConf {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("config-ssh").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        // 2: pinned from B-02c (A-64 counting starts at 2).
        // 3: schema 1.4; quoted keywords, raw-byte Latin-1 safety, unknown keywords listed (#103 review).
        // 4: schema 1.5; RFC 10042 SSH hybrid key exchanges (B-02f).
        4
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && is_ssh_config_path(file.path().as_str())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        if u64::try_from(bytes.len()).map_or(true, |n| n > limits.max_bytes) {
            return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
        }
        let mut budget = limits.max_nodes;
        extract_bytes(bytes, sink, &mut budget)
    }
}

/// Whether `path` names an OpenSSH server or client configuration file.
///
/// Matches:
/// - `sshd_config`, `ssh_config`, or those with a known config suffix
///   (`.in`, `.default`, `.example`, `.dist`, `.sample`, `.conf`);
/// - `.ssh/config` or `ssh/config`;
/// - `*.conf` directly under `sshd_config.d/` or `ssh_config.d/`.
pub(crate) fn is_ssh_config_path(path: &str) -> bool {
    let mut rev = path.rsplit('/');
    let Some(base) = rev.next() else { return false };
    let parent = rev.next();
    let lower = base.to_ascii_lowercase();
    if lower == "sshd_config" || lower == "ssh_config" {
        return true;
    }
    for prefix in ["sshd_config", "ssh_config"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && CONFIG_SUFFIXES.contains(&rest)
        {
            return true;
        }
    }
    if let Some(dir) = parent {
        let dir_lower = dir.to_ascii_lowercase();
        if lower == "config" && (dir_lower == ".ssh" || dir_lower == "ssh") {
            return true;
        }
        if lower.ends_with(".conf") && (dir_lower == "sshd_config.d" || dir_lower == "ssh_config.d") {
            return true;
        }
    }
    false
}

/// Which algorithm family a directive configures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListKind {
    Kex,
    Cipher,
    Mac,
    Pubkey,
}

impl ListKind {
    fn role(self) -> Role {
        match self {
            Self::Kex => Role::KeyEstablishment,
            Self::Cipher => Role::SymmetricEncryption,
            Self::Mac => Role::Mac,
            Self::Pubkey => Role::DigitalSignature,
        }
    }
}

/// One parsed argument token from `argv_split`, kept as raw bytes so Latin-1
/// bytes in comments or unrelated directives never abort the file.
struct Arg<'a> {
    bytes: Cow<'a, [u8]>,
    range: Range<usize>,
    /// True when `bytes` is a verbatim slice of the source at `range` (no quotes
    /// or escapes removed), so sub-ranges map directly to file offsets.
    verbatim: bool,
}

impl<'a> Arg<'a> {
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

/// Result of splitting the leading keyword per OpenSSH `strdelim_internal(s, 1)`.
#[derive(Debug, PartialEq, Eq)]
enum Keyword<'a> {
    Parsed {
        name: Cow<'a, [u8]>,
        range: Range<usize>,
        rest: usize,
    },
    Unreadable,
}

fn spend(budget: &mut u64) -> Result<(), ExtractError> {
    *budget = budget
        .checked_sub(1)
        .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
    Ok(())
}

/// Returns `s` when it is valid UTF-8 and accepted as a `Symbol`, otherwise `"unknown"`.
fn safe_symbol(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|s| Symbol::new(*s).is_ok())
        .unwrap_or("unknown")
}

/// Lists any unexpected extra argument words on single-argument crypto directives.
fn list_extra_args(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    extras: &[Arg<'_>],
    budget: &mut u64,
) -> Result<(), ExtractError> {
    for extra in extras {
        spend(budget)?;
        d.listed(sink, &extra.range, UnresolvedReason::UnsupportedSyntax, extra.as_str())?;
    }
    Ok(())
}

fn extract_bytes(bytes: &[u8], sink: &mut FactSink<'_>, budget: &mut u64) -> Result<(), ExtractError> {
    let mut pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
    while pos < bytes.len() {
        let line_start = pos;
        let line_end = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| pos + i);
        pos = if line_end < bytes.len() {
            line_end + 1
        } else {
            bytes.len()
        };

        // Strip trailing whitespace (`servconf.c:1164`, `readconf.c:1230`).
        let mut end = line_end;
        while end > line_start && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\x0c') {
            end -= 1;
        }
        // Skip leading whitespace.
        let mut start = line_start;
        while start < end && matches!(bytes[start], b' ' | b'\t' | b'\r') {
            start += 1;
        }
        if start >= end || bytes[start] == b'#' {
            continue;
        }

        spend(budget)?;

        let line = &bytes[start..end];
        let (kw_bytes, kw_range, rest_offset) = match split_keyword(line, start) {
            Keyword::Parsed { name, range, rest } => (name, range, rest),
            Keyword::Unreadable => {
                let directive_range = start..end;
                let d = Draft::new_in(UsageContext::Ssh, "openssh", "unknown", directive_range.clone());
                d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, None)?;
                continue;
            }
        };
        let directive_range = kw_range.start..end;
        let rest = &bytes[rest_offset..end];
        let kw_utf8 = std::str::from_utf8(kw_bytes.as_ref()).ok();
        let lower = kw_utf8.map(str::to_ascii_lowercase);
        let sym = safe_symbol(kw_bytes.as_ref());

        let list_kind = match lower.as_deref() {
            Some("kexalgorithms") => Some(ListKind::Kex),
            Some("ciphers") => Some(ListKind::Cipher),
            Some("macs") => Some(ListKind::Mac),
            Some(
                "hostkeyalgorithms"
                | "pubkeyacceptedalgorithms"
                | "pubkeyacceptedkeytypes"
                | "casignaturealgorithms"
                | "hostbasedacceptedalgorithms"
                | "hostbasedacceptedkeytypes"
                | "hostbasedkeytypes",
            ) => Some(ListKind::Pubkey),
            _ => None,
        };

        if let Some(kind) = list_kind {
            let d = Draft::new_in(UsageContext::Ssh, "openssh", sym, directive_range.clone());
            let args = argv_split(rest, rest_offset)?;
            let Some(arg) = args.first() else {
                d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, None)?;
                continue;
            };
            emit_list(sink, &d, kind, arg, budget)?;
            list_extra_args(sink, &d, &args[1..], budget)?;
            continue;
        }

        match lower.as_deref() {
            Some("fingerprinthash") => {
                let d = Draft::new_in(UsageContext::Ssh, "openssh", sym, directive_range.clone());
                let args = argv_split(rest, rest_offset)?;
                match args.first() {
                    Some(arg) => match arg.as_str().and_then(fingerprint_hash) {
                        Some(id) => {
                            d.used_single(sink, &arg.range, id, Role::Hash, arg.as_str().unwrap_or_default())?
                        }
                        None => d.listed(sink, &arg.range, UnresolvedReason::UnsupportedSyntax, arg.as_str())?,
                    },
                    None => d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, None)?,
                }
                if args.len() > 1 {
                    list_extra_args(sink, &d, &args[1..], budget)?;
                }
            }
            Some("requiredrsasize" | "cipher") => {
                let d = Draft::new_in(UsageContext::Ssh, "openssh", sym, directive_range.clone());
                let args = argv_split(rest, rest_offset)?;
                match args.first() {
                    Some(arg) => d.listed(sink, &arg.range, UnresolvedReason::UnsupportedSyntax, arg.as_str())?,
                    None => d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, None)?,
                }
                if args.len() > 1 {
                    list_extra_args(sink, &d, &args[1..], budget)?;
                }
            }
            Some("include") => {
                let d = Draft::new_in(UsageContext::Ssh, "openssh", sym, directive_range.clone());
                let args = argv_split(rest, rest_offset)?;
                if args.is_empty() {
                    d.listed(sink, &directive_range, UnresolvedReason::ConfigIndirection, None)?;
                } else {
                    for arg in &args {
                        spend(budget)?;
                        d.listed(sink, &arg.range, UnresolvedReason::ConfigIndirection, arg.as_str())?;
                    }
                }
            }
            Some(k) if NOT_ALGORITHMS.binary_search(&k).is_ok() => {
                // Known non-algorithm OpenSSH keyword (`servconf.h`, `readconf.c`).
            }
            _ => {
                // Unknown or vendor-patched keyword (e.g. Debian `GSSAPIKexAlgorithms`):
                // list as `unsupported-syntax`, never drop in silence (QUEUE B-02).
                let d = Draft::new_in(UsageContext::Ssh, "openssh", sym, directive_range.clone());
                d.listed(sink, &directive_range, UnresolvedReason::UnsupportedSyntax, kw_utf8)?;
            }
        }
    }
    Ok(())
}

/// Splits the leading keyword and optional `=` separator per OpenSSH's
/// `strdelim_internal(s, 1)` (`misc.c:498-536`).
///
/// Handles both unquoted keywords (`Ciphers=…`, `Ciphers …`) and quoted
/// keywords (`"Ciphers" …`, `Ci"phers" …`). After a closing `"`, OpenSSH
/// skips whitespace only (not `=`, `misc.c:518`). Empty quotes, unclosed
/// quotes, and a leading `=` return [`Keyword::Unreadable`] so the caller
/// lists the line rather than dropping it silently.
fn split_keyword(line: &[u8], base: usize) -> Keyword<'_> {
    let mut i = 0;
    while i < line.len() && !matches!(line[i], b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'"') {
        i += 1;
    }
    if i < line.len() && line[i] == b'"' {
        let Some(rel_close) = line[i + 1..].iter().position(|&b| b == b'"') else {
            return Keyword::Unreadable;
        };
        let close = i + 1 + rel_close;
        let name = if i == 0 {
            Cow::Borrowed(&line[1..close])
        } else {
            let mut v = Vec::with_capacity(close - 1);
            v.extend_from_slice(&line[..i]);
            v.extend_from_slice(&line[i + 1..close]);
            Cow::Owned(v)
        };
        if name.is_empty() {
            return Keyword::Unreadable;
        }
        let range = base..(base + close + 1);
        let mut after = close + 1;
        while after < line.len() && matches!(line[after], b' ' | b'\t' | b'\r') {
            after += 1;
        }
        return Keyword::Parsed {
            name,
            range,
            rest: base + after,
        };
    }
    if i == 0 {
        return Keyword::Unreadable;
    }
    let name = Cow::Borrowed(&line[..i]);
    let range = base..(base + i);
    // OpenSSH `strdelim_internal` allows at most one `=` between keyword and value.
    let mut saw_eq = false;
    if i < line.len() && line[i] == b'=' {
        saw_eq = true;
        i += 1;
    }
    while i < line.len() && matches!(line[i], b' ' | b'\t' | b'\r') {
        i += 1;
    }
    if !saw_eq && i < line.len() && line[i] == b'=' {
        i += 1;
        while i < line.len() && matches!(line[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
    }
    Keyword::Parsed {
        name,
        range,
        rest: base + i,
    }
}

/// Tokenizes arguments per OpenSSH's `argv_split(s, ..., terminate_on_comment = 1)`
/// (`misc.c:2170-2236`), operating on raw bytes so non-UTF-8 bytes never abort
/// the file.
///
/// Supports `'...'` and `"..."` quotes, `\'`, `\"`, `\\`, and unquoted `\ `
/// escapes, and stops at an unquoted `#` at the start of a token. An unclosed
/// quote returns `ExtractError::Malformed`.
fn argv_split(bytes: &[u8], base: usize) -> Result<Vec<Arg<'_>>, ExtractError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'#' {
            break;
        }
        let start = i;
        let mut quote: u8 = 0;
        let mut escaped_or_quoted = false;
        let mut buf: Option<Vec<u8>> = None;

        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\'
                && i + 1 < bytes.len()
                && (matches!(bytes[i + 1], b'\'' | b'"' | b'\\') || (quote == 0 && bytes[i + 1] == b' '))
            {
                if buf.is_none() {
                    buf = Some(bytes[start..i].to_vec());
                }
                escaped_or_quoted = true;
                i += 1;
                if let Some(ref mut owned) = buf {
                    owned.push(bytes[i]);
                }
                i += 1;
                continue;
            }
            if quote == 0 && matches!(b, b' ' | b'\t') {
                break;
            }
            if quote == 0 && matches!(b, b'"' | b'\'') {
                if buf.is_none() {
                    buf = Some(bytes[start..i].to_vec());
                }
                escaped_or_quoted = true;
                quote = b;
                i += 1;
                continue;
            }
            if quote != 0 && b == quote {
                quote = 0;
                i += 1;
                continue;
            }
            if let Some(ref mut owned) = buf {
                owned.push(b);
            }
            i += 1;
        }
        if quote != 0 {
            return Err(ExtractError::Malformed {
                at: offset(base + start),
            });
        }
        let range = (base + start)..(base + i);
        let tok = match buf {
            Some(owned) => Cow::Owned(owned),
            None => Cow::Borrowed(&bytes[start..i]),
        };
        out.push(Arg {
            bytes: tok,
            range,
            verbatim: !escaped_or_quoted,
        });
    }
    Ok(out)
}

/// Emits facts for a comma-separated SSH algorithm list (`kex_assemble_names`,
/// `kex-names.c:241-334`), handling `+`, `-`, `^` list edits and wildcards.
fn emit_list(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    kind: ListKind,
    arg: &Arg<'_>,
    budget: &mut u64,
) -> Result<(), ExtractError> {
    let raw = arg.bytes.as_ref();
    if raw.is_empty() {
        return d.listed(sink, &arg.range, UnresolvedReason::UnsupportedSyntax, None);
    }
    let role = kind.role();
    let first = raw[0];
    match first {
        b'-' => {
            // `-list` removes algorithms from the build default (`kex-names.c:266-273`).
            // Never emit removed algorithms as used; record the list as config-indirection
            // because the remaining set depends on the build's default list.
            if raw.len() == 1 {
                return d.listed(sink, &arg.range, UnresolvedReason::UnsupportedSyntax, arg.as_str());
            }
            match arg.as_str() {
                Some(s) => d.member_in_role(
                    sink,
                    &arg.range,
                    role,
                    UnresolvedReason::ConfigIndirection,
                    s,
                    None,
                    None,
                ),
                None => d.listed(sink, &arg.range, UnresolvedReason::ConfigIndirection, None),
            }
        }
        b'+' => {
            // `+list` appends to the build default (`kex-names.c:258-265`):
            // defaults precede every named item, so named items have unresolved positions.
            if raw.len() == 1 {
                return d.listed(sink, &arg.range, UnresolvedReason::UnsupportedSyntax, arg.as_str());
            }
            let prefix_range = arg.inner(&(0..1));
            d.member_in_role(
                sink,
                &prefix_range,
                role,
                UnresolvedReason::ConfigIndirection,
                "default",
                Some(1),
                None,
            )?;
            emit_elements(sink, d, kind, arg, 1, None, budget)?;
            Ok(())
        }
        b'^' => {
            // `^list` prepends to the build default (`kex-names.c:274-281`):
            // named items come first at known positions, followed by build defaults.
            if raw.len() == 1 {
                return d.listed(sink, &arg.range, UnresolvedReason::UnsupportedSyntax, arg.as_str());
            }
            let next_pos = emit_elements(sink, d, kind, arg, 1, Some(0), budget)?;
            let prefix_range = arg.inner(&(0..1));
            d.member_in_role(
                sink,
                &prefix_range,
                role,
                UnresolvedReason::ConfigIndirection,
                "default",
                next_pos.map(|p| p.saturating_add(1)),
                None,
            )
        }
        _ => {
            let emitted = emit_elements(sink, d, kind, arg, 0, Some(0), budget)?;
            if emitted == Some(0) {
                d.listed(sink, &arg.range, UnresolvedReason::UnsupportedSyntax, arg.as_str())?;
            }
            Ok(())
        }
    }
}

/// Emits each comma-separated element in `arg.bytes[start..]`.
/// Returns the last assigned position (or `None` once positions become unknown).
fn emit_elements(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    kind: ListKind,
    arg: &Arg<'_>,
    start: usize,
    mut place: Option<u64>,
    budget: &mut u64,
) -> Result<Option<u64>, ExtractError> {
    let bytes = arg.bytes.as_ref();
    let role = kind.role();
    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut seg_start = start;
    let mut any = false;

    for i in start..=bytes.len() {
        if i < bytes.len() && bytes[i] != b',' {
            continue;
        }
        let elem_bytes = &bytes[seg_start..i];
        let elem_range = arg.inner(&(seg_start..i));
        seg_start = i + 1;
        if elem_bytes.is_empty() {
            continue;
        }
        spend(budget)?;
        // OpenSSH deduplicates case-sensitively (`kex_names_cat`, `kex-names.c:219-221`).
        if !seen.insert(elem_bytes) {
            continue;
        }
        any = true;
        let pos = place.map(|p| p.saturating_add(1));
        place = pos;

        let Ok(elem) = std::str::from_utf8(elem_bytes) else {
            d.listed(sink, &elem_range, UnresolvedReason::UnsupportedSyntax, None)?;
            continue;
        };

        // Negated entries are invalid in explicit / `+` / `^` lists (`kex-names.c:298`).
        if elem.starts_with('!') {
            d.member_in_role(
                sink,
                &elem_range,
                role,
                UnresolvedReason::UnsupportedSyntax,
                elem,
                pos,
                None,
            )?;
            continue;
        }
        // Wildcard patterns expand against the build's supported list (`kex-names.c:304`),
        // so the pattern itself is config-indirection and subsequent positions are unknown.
        if elem.contains('*') || elem.contains('?') {
            d.member_in_role(
                sink,
                &elem_range,
                role,
                UnresolvedReason::ConfigIndirection,
                elem,
                pos,
                None,
            )?;
            place = None;
            continue;
        }

        match map_algorithm(kind, elem) {
            Some(mapped) => {
                d.used(
                    sink,
                    &elem_range,
                    &Use {
                        id: mapped.primary,
                        role,
                        name: elem,
                        position: pos,
                        tuple: None,
                        mode: mapped.mode,
                        key_bits: mapped.key_bits,
                    },
                )?;
                if let Some(hash) = mapped.hash {
                    d.used(
                        sink,
                        &elem_range,
                        &Use {
                            id: hash,
                            role: Role::Hash,
                            name: elem,
                            position: pos,
                            tuple: None,
                            mode: None,
                            key_bits: None,
                        },
                    )?;
                }
            }
            None => {
                d.member_in_role(
                    sink,
                    &elem_range,
                    role,
                    UnresolvedReason::UnsupportedSyntax,
                    elem,
                    pos,
                    None,
                )?;
            }
        }
    }

    if !any {
        return Ok(Some(0));
    }
    Ok(place)
}

/// One SSH algorithm mapped onto Ferrolith registry ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapped {
    primary: &'static str,
    mode: Option<&'static str>,
    key_bits: Option<u64>,
    hash: Option<&'static str>,
}

const fn m(
    primary: &'static str,
    mode: Option<&'static str>,
    key_bits: Option<u64>,
    hash: Option<&'static str>,
) -> Mapped {
    Mapped {
        primary,
        mode,
        key_bits,
        hash,
    }
}

/// Maps an exact (case-sensitive) OpenSSH wire algorithm name onto Ferrolith
/// registry ids (`algo.rs`). Names without a registry id (`sntrup761*`,
/// `umac-*`, `ssh-mldsa44-ed25519*`) return `None` so callers list them as
/// `unsupported-syntax`.
fn map_algorithm(kind: ListKind, name: &str) -> Option<Mapped> {
    match kind {
        ListKind::Kex => match name {
            // RFC 4253 §8, RFC 8268 §3, OpenSSH `kex.h:46-52`
            "diffie-hellman-group1-sha1" => Some(m("dh", None, Some(1024), Some("sha-1"))),
            "diffie-hellman-group14-sha1" => Some(m("dh", None, Some(2048), Some("sha-1"))),
            "diffie-hellman-group14-sha256" => Some(m("dh", None, Some(2048), Some("sha-256"))),
            "diffie-hellman-group15-sha512" => Some(m("dh", None, Some(3072), Some("sha-512"))),
            "diffie-hellman-group16-sha512" => Some(m("dh", None, Some(4096), Some("sha-512"))),
            "diffie-hellman-group17-sha512" => Some(m("dh", None, Some(6144), Some("sha-512"))),
            "diffie-hellman-group18-sha512" => Some(m("dh", None, Some(8192), Some("sha-512"))),
            // RFC 4419 (DH group exchange: modulus size is negotiated from moduli)
            "diffie-hellman-group-exchange-sha1" => Some(m("dh", None, None, Some("sha-1"))),
            "diffie-hellman-group-exchange-sha256" => Some(m("dh", None, None, Some("sha-256"))),
            // RFC 5656 §4, §6.2.1
            "ecdh-sha2-nistp256" => Some(m("ecdh-p256", None, None, Some("sha-256"))),
            "ecdh-sha2-nistp384" => Some(m("ecdh-p384", None, None, Some("sha-384"))),
            "ecdh-sha2-nistp521" => Some(m("ecdh-p521", None, None, Some("sha-512"))),
            // RFC 8731 §3
            "curve25519-sha256" | "curve25519-sha256@libssh.org" => Some(m("x25519", None, None, Some("sha-256"))),
            "curve448-sha512" => Some(m("x448", None, None, Some("sha-512"))),
            // RFC 10042 §2.3.1-§2.3.3; OpenSSH `kex.h:60-61`, `kex-names.c:70-71, 82-85`
            "mlkem768nistp256-sha256" => Some(m("mlkem768nistp256-sha256", None, None, Some("sha-256"))),
            "mlkem1024nistp384-sha384" => Some(m("mlkem1024nistp384-sha384", None, None, Some("sha-384"))),
            "mlkem768x25519-sha256" => Some(m("mlkem768x25519-sha256", None, None, Some("sha-256"))),
            _ => None,
        },
        ListKind::Cipher => match name {
            // OpenSSH `cipher.c:85-110`, RFC 4253 §6.3, RFC 4344, RFC 4345, RFC 5647
            "3des-cbc" => Some(m("3des", Some("cbc"), None, None)),
            "aes128-cbc" => Some(m("aes-128", Some("cbc"), None, None)),
            "aes192-cbc" => Some(m("aes-192", Some("cbc"), None, None)),
            "aes256-cbc" | "rijndael-cbc@lysator.liu.se" => Some(m("aes-256", Some("cbc"), None, None)),
            "aes128-ctr" => Some(m("aes-128", Some("ctr"), None, None)),
            "aes192-ctr" => Some(m("aes-192", Some("ctr"), None, None)),
            "aes256-ctr" => Some(m("aes-256", Some("ctr"), None, None)),
            "aes128-gcm@openssh.com" | "AEAD_AES_128_GCM" => Some(m("aes-128", Some("gcm"), None, None)),
            "aes256-gcm@openssh.com" | "AEAD_AES_256_GCM" => Some(m("aes-256", Some("gcm"), None, None)),
            "chacha20-poly1305@openssh.com" => Some(m("chacha20-poly1305", None, None, None)),
            "blowfish-cbc" => Some(m("blowfish", Some("cbc"), None, None)),
            "blowfish-ctr" => Some(m("blowfish", Some("ctr"), None, None)),
            "arcfour" => Some(m("rc4", None, None, None)),
            "arcfour128" => Some(m("rc4", None, Some(128), None)),
            "arcfour256" => Some(m("rc4", None, Some(256), None)),
            "none" => Some(m("null-cipher", None, None, None)),
            _ => None,
        },
        ListKind::Mac => match name {
            // OpenSSH `mac.c:58-80`, RFC 4253 §6.4, RFC 6668
            "hmac-sha1" | "hmac-sha1-96" | "hmac-sha1-etm@openssh.com" | "hmac-sha1-96-etm@openssh.com" => {
                Some(m("hmac", None, None, Some("sha-1")))
            }
            "hmac-sha2-256" | "hmac-sha2-256-etm@openssh.com" => Some(m("hmac", None, None, Some("sha-256"))),
            "hmac-sha2-512" | "hmac-sha2-512-etm@openssh.com" => Some(m("hmac", None, None, Some("sha-512"))),
            "hmac-md5" | "hmac-md5-96" | "hmac-md5-etm@openssh.com" | "hmac-md5-96-etm@openssh.com" => {
                Some(m("hmac", None, None, Some("md5")))
            }
            "hmac-ripemd160" | "hmac-ripemd160@openssh.com" | "hmac-ripemd160-etm@openssh.com" => {
                Some(m("hmac", None, None, Some("ripemd-160")))
            }
            _ => None,
        },
        ListKind::Pubkey => match name {
            // OpenSSH `sshkey.c:90-152`, `myproposal.h:43-64`, RFC 4253 §6.6, RFC 5656, RFC 8332, RFC 8709
            "ssh-rsa" | "ssh-rsa-cert-v01@openssh.com" => Some(m("rsa", None, None, Some("sha-1"))),
            "rsa-sha2-256" | "rsa-sha2-256-cert-v01@openssh.com" => Some(m("rsa", None, None, Some("sha-256"))),
            "rsa-sha2-512" | "rsa-sha2-512-cert-v01@openssh.com" => Some(m("rsa", None, None, Some("sha-512"))),
            "ssh-dss" | "ssh-dss-cert-v01@openssh.com" => Some(m("dsa", None, None, Some("sha-1"))),
            "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
            | "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
                Some(m("ecdsa-p256", None, None, Some("sha-256")))
            }
            "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp384-cert-v01@openssh.com" => {
                Some(m("ecdsa-p384", None, None, Some("sha-384")))
            }
            "ecdsa-sha2-nistp521" | "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
                Some(m("ecdsa-p521", None, None, Some("sha-512")))
            }
            "ssh-ed25519"
            | "ssh-ed25519-cert-v01@openssh.com"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ssh-ed25519-cert-v01@openssh.com" => Some(m("ed25519", None, None, None)),
            "ssh-ed448" => Some(m("ed448", None, None, None)),
            _ => None,
        },
    }
}

/// Maps `FingerprintHash` digest names (`digest-openssl.c:58-65`, case-insensitive).
fn fingerprint_hash(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "md5" => Some("md5"),
        "sha1" => Some("sha-1"),
        "sha256" => Some("sha-256"),
        "sha384" => Some("sha-384"),
        "sha512" => Some("sha-512"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fx_core::AlgorithmId;

    #[test]
    fn path_acceptance_covers_configs_and_refuses_manpages() {
        for ok in [
            "sshd_config",
            "etc/ssh/sshd_config",
            "ssh_config",
            "sshd_config.in",
            "ssh_config.default",
            "sshd_config.example",
            "root/.ssh/config",
            ".ssh/config",
            "etc/ssh/config",
            "etc/ssh/sshd_config.d/99-hardening.conf",
            "ssh_config.d/custom.conf",
        ] {
            assert!(is_ssh_config_path(ok), "should accept {ok}");
        }
        for no in [
            "sshd_config.5",
            "ssh_config.5",
            "sshd_config.5.in",
            "ssh-host-config",
            "nginx.conf",
            "etc/nginx/conf.d/site.conf",
            "openssl.cnf",
            "config",
            "sshd_config.bak",
        ] {
            assert!(!is_ssh_config_path(no), "should refuse {no}");
        }
    }

    #[test]
    fn split_keyword_handles_whitespace_equals_and_quotes() {
        fn p(name: &[u8], range: Range<usize>, rest: usize) -> Keyword<'_> {
            Keyword::Parsed {
                name: Cow::Borrowed(name),
                range,
                rest,
            }
        }
        assert_eq!(split_keyword(b"Ciphers aes256-ctr", 0), p(b"Ciphers", 0..7, 8));
        assert_eq!(split_keyword(b"Ciphers=aes256-ctr", 10), p(b"Ciphers", 10..17, 18));
        assert_eq!(split_keyword(b"Ciphers = aes256-ctr", 0), p(b"Ciphers", 0..7, 10));
        assert_eq!(split_keyword(b"Ciphers==aes256-ctr", 0), p(b"Ciphers", 0..7, 8));
        assert_eq!(split_keyword(b"Ciphers", 0), p(b"Ciphers", 0..7, 7));
        assert_eq!(split_keyword(b"\"Ciphers\" 3des-cbc", 0), p(b"Ciphers", 0..9, 10));
        assert_eq!(split_keyword(b"\"Ciphers\"=3des-cbc", 0), p(b"Ciphers", 0..9, 9));
        assert_eq!(
            split_keyword(b"Ci\"phers\" 3des-cbc", 0),
            Keyword::Parsed {
                name: Cow::Owned(b"Ciphers".to_vec()),
                range: 0..9,
                rest: 10,
            }
        );
        assert_eq!(split_keyword(b"\"\" 3des-cbc", 0), Keyword::Unreadable);
        assert_eq!(split_keyword(b"\"Ciphers 3des-cbc", 0), Keyword::Unreadable);
        assert_eq!(split_keyword(b"=3des-cbc", 0), Keyword::Unreadable);
    }

    #[test]
    fn argv_split_handles_quotes_escapes_and_inline_comments() {
        let a = argv_split(b"\"aes256-gcm@openssh.com,aes256-ctr\" # comment", 10).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].as_str(), Some("aes256-gcm@openssh.com,aes256-ctr"));
        assert_eq!(a[0].range, 10..45);
        assert!(!a[0].verbatim);

        let b = argv_split(b"foo\\ bar 'baz\\'qux' # ignored", 0).unwrap();
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].as_str(), Some("foo bar"));
        assert_eq!(b[1].as_str(), Some("baz'qux"));

        // `#` inside a token is not a comment (`misc.c:2183`).
        let c = argv_split(b"foo#bar # real comment", 0).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].as_str(), Some("foo#bar"));
        assert!(c[0].verbatim);

        assert!(matches!(
            argv_split(b"\"unclosed", 5),
            Err(ExtractError::Malformed { at: 5 })
        ));
    }

    #[test]
    fn every_mapped_id_is_in_the_registry() {
        let samples = [
            (ListKind::Kex, "diffie-hellman-group1-sha1"),
            (ListKind::Kex, "diffie-hellman-group14-sha1"),
            (ListKind::Kex, "diffie-hellman-group14-sha256"),
            (ListKind::Kex, "diffie-hellman-group15-sha512"),
            (ListKind::Kex, "diffie-hellman-group16-sha512"),
            (ListKind::Kex, "diffie-hellman-group17-sha512"),
            (ListKind::Kex, "diffie-hellman-group18-sha512"),
            (ListKind::Kex, "diffie-hellman-group-exchange-sha1"),
            (ListKind::Kex, "diffie-hellman-group-exchange-sha256"),
            (ListKind::Kex, "ecdh-sha2-nistp256"),
            (ListKind::Kex, "ecdh-sha2-nistp384"),
            (ListKind::Kex, "ecdh-sha2-nistp521"),
            (ListKind::Kex, "curve25519-sha256"),
            (ListKind::Kex, "curve25519-sha256@libssh.org"),
            (ListKind::Kex, "curve448-sha512"),
            (ListKind::Kex, "mlkem768nistp256-sha256"),
            (ListKind::Kex, "mlkem1024nistp384-sha384"),
            (ListKind::Kex, "mlkem768x25519-sha256"),
            (ListKind::Cipher, "3des-cbc"),
            (ListKind::Cipher, "aes128-cbc"),
            (ListKind::Cipher, "aes192-cbc"),
            (ListKind::Cipher, "aes256-cbc"),
            (ListKind::Cipher, "rijndael-cbc@lysator.liu.se"),
            (ListKind::Cipher, "aes128-ctr"),
            (ListKind::Cipher, "aes192-ctr"),
            (ListKind::Cipher, "aes256-ctr"),
            (ListKind::Cipher, "aes128-gcm@openssh.com"),
            (ListKind::Cipher, "aes256-gcm@openssh.com"),
            (ListKind::Cipher, "chacha20-poly1305@openssh.com"),
            (ListKind::Cipher, "blowfish-cbc"),
            (ListKind::Cipher, "blowfish-ctr"),
            (ListKind::Cipher, "arcfour"),
            (ListKind::Cipher, "arcfour128"),
            (ListKind::Cipher, "arcfour256"),
            (ListKind::Cipher, "none"),
            (ListKind::Mac, "hmac-sha1"),
            (ListKind::Mac, "hmac-sha2-256"),
            (ListKind::Mac, "hmac-sha2-512"),
            (ListKind::Mac, "hmac-md5"),
            (ListKind::Mac, "hmac-ripemd160"),
            (ListKind::Pubkey, "ssh-rsa"),
            (ListKind::Pubkey, "rsa-sha2-256"),
            (ListKind::Pubkey, "rsa-sha2-512"),
            (ListKind::Pubkey, "ssh-dss"),
            (ListKind::Pubkey, "ecdsa-sha2-nistp256"),
            (ListKind::Pubkey, "ecdsa-sha2-nistp384"),
            (ListKind::Pubkey, "ecdsa-sha2-nistp521"),
            (ListKind::Pubkey, "ssh-ed25519"),
            (ListKind::Pubkey, "ssh-ed448"),
        ];
        for (kind, name) in samples {
            let mapped = map_algorithm(kind, name).unwrap_or_else(|| panic!("unmapped {name}"));
            let p = AlgorithmId::new(mapped.primary).expect("registered primary");
            assert!(p.info().roles.contains(&kind.role()), "{name} primary role mismatch");
            if let Some(h) = mapped.hash {
                let ha = AlgorithmId::new(h).expect("registered hash");
                assert!(ha.info().roles.contains(&Role::Hash), "{name} hash role mismatch");
            }
        }
        for h in ["md5", "sha1", "sha256", "sha384", "sha512"] {
            let id = fingerprint_hash(h).expect("mapped");
            let a = AlgorithmId::new(id).expect("registered");
            assert!(a.info().roles.contains(&Role::Hash));
        }
    }

    #[test]
    fn rfc_10042_hybrids_map_with_hashes_and_case_sensitivity() {
        assert_eq!(
            map_algorithm(ListKind::Kex, "mlkem768nistp256-sha256"),
            Some(m("mlkem768nistp256-sha256", None, None, Some("sha-256")))
        );
        assert_eq!(
            map_algorithm(ListKind::Kex, "mlkem1024nistp384-sha384"),
            Some(m("mlkem1024nistp384-sha384", None, None, Some("sha-384")))
        );
        assert_eq!(
            map_algorithm(ListKind::Kex, "mlkem768x25519-sha256"),
            Some(m("mlkem768x25519-sha256", None, None, Some("sha-256")))
        );
        // Wire names are case-sensitive in OpenSSH (`kex-names.c`); non-NIST hybrids stay unmapped.
        assert_eq!(map_algorithm(ListKind::Kex, "MLKEM768X25519-SHA256"), None);
        assert_eq!(map_algorithm(ListKind::Kex, "sntrup761x25519-sha512"), None);
    }

    #[test]
    fn not_algorithms_is_sorted_and_unique() {
        assert!(
            NOT_ALGORITHMS.windows(2).all(|w| w[0] < w[1]),
            "NOT_ALGORITHMS must stay sorted and unique"
        );
    }
}
