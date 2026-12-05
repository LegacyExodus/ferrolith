//! TLS names shared by every server format: OpenSSL group lists and TLS 1.3
//! cipher suites, mapped onto registry ids (ADR-0008).
//!
//! Sources, read 2026-12-04 at OpenSSL commit `fc9cc24` (corpus):
//! - group names and aliases: `providers/common/capabilities.c`;
//! - case-insensitive matching on either name: `ssl/t1_lib.c` (the
//!   `OPENSSL_strcasecmp` on `tlsname` and `realname`);
//! - the list grammar (`:` between groups, `/` between tuples, the `*`, `?`
//!   and `-` prefixes, `DEFAULT`): `doc/man3/SSL_CTX_set1_curves.pod`.
//!
//! TLS 1.3 suites: RFC 8446 Appendix B.4; matched without case, as OpenSSL
//! does (`ssl/s3_lib.c`).

use fx_core::ProtocolVersion;
use std::ops::Range;

/// A group or curve name, in any case, to its registry id. `None` for a name
/// the registry has no id for (binary curves, SM2, ML-KEM-512 hybrids, small
/// prime curves): the caller lists it unresolved, never drops it.
pub(crate) fn group_id(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "x25519" => "x25519",
        "x448" => "x448",
        "secp256r1" | "prime256v1" | "p-256" => "ecdh-p256",
        "secp384r1" | "p-384" => "ecdh-p384",
        "secp521r1" | "p-521" => "ecdh-p521",
        "brainpoolp256r1" | "brainpoolp256r1tls13" => "ecdh-brainpoolp256r1",
        "brainpoolp384r1" | "brainpoolp384r1tls13" => "ecdh-brainpoolp384r1",
        "brainpoolp512r1" | "brainpoolp512r1tls13" => "ecdh-brainpoolp512r1",
        "secp256k1" => "ecdh-secp256k1",
        "ffdhe2048" | "ffdhe3072" | "ffdhe4096" | "ffdhe6144" | "ffdhe8192" => "dh",
        "mlkem512" => "ml-kem-512",
        "mlkem768" => "ml-kem-768",
        "mlkem1024" => "ml-kem-1024",
        "x25519mlkem768" => "x25519mlkem768",
        "secp256r1mlkem768" => "secp256r1mlkem768",
        "secp384r1mlkem1024" => "secp384r1mlkem1024",
        "x25519kyber768draft00" => "x25519kyber768draft00",
        _ => return None,
    })
}

/// The size a group's name fixes, for groups whose registry id does not
/// (the `dh` family): the RFC 7919 finite-field groups, Appendix A
/// (`ffdhe2048` is a 2048-bit prime, and so on). Curve and ML-KEM groups
/// carry their size in their id.
pub(crate) fn group_bits(name: &str) -> Option<u64> {
    Some(match name.to_ascii_lowercase().as_str() {
        "ffdhe2048" => 2048,
        "ffdhe3072" => 3072,
        "ffdhe4096" => 4096,
        "ffdhe6144" => 6144,
        "ffdhe8192" => 8192,
        _ => return None,
    })
}

/// One element of a group list, as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    /// The name without its prefixes, as written.
    pub(crate) name: Range<usize>,
    /// 1-based place in the final list, or `None` after `DEFAULT`, whose
    /// expansion depends on the OpenSSL build.
    pub(crate) position: Option<u64>,
    /// 1-based tuple (`/` separates tuples; a list without `/` is one tuple).
    pub(crate) tuple: u64,
    /// `DEFAULT`: the build's own list.
    pub(crate) default: bool,
}

/// Parses an OpenSSL group list. Ranges are into `list`. A group removed
/// with `-` gives nothing (only the groups that remain are configured); one
/// added again later counts at its later place. Empty elements are skipped,
/// as OpenSSL skips them.
pub(crate) fn groups(list: &str) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    let mut tuple: u64 = 1;
    let mut start = 0;
    let bytes = list.as_bytes();
    for end in (0..=bytes.len()).filter(|&i| i == bytes.len() || matches!(bytes.get(i), Some(b':' | b'/'))) {
        let mut name = start..end;
        let mut remove = false;
        // The prefixes `*` (predicted key share), `?` (ignore if missing), `-` (remove).
        while let Some(&b) = bytes.get(name.start).filter(|_| !name.is_empty()) {
            match b {
                b'*' | b'?' => name.start += 1,
                b'-' => {
                    remove = true;
                    name.start += 1;
                }
                _ => break,
            }
        }
        if let Some(text) = list.get(name.clone()).filter(|t| !t.is_empty()) {
            out.retain(|g| !list.get(g.name.clone()).is_some_and(|n| n.eq_ignore_ascii_case(text)));
            if !remove {
                out.push(Group {
                    default: text.eq_ignore_ascii_case("DEFAULT"),
                    name,
                    position: None,
                    tuple,
                });
            }
        }
        if bytes.get(end) == Some(&b'/') {
            tuple = tuple.saturating_add(1);
        }
        start = end.saturating_add(1);
    }
    // Places count over the final list, and stop being known at `DEFAULT`.
    let mut place: Option<u64> = Some(0);
    for g in &mut out {
        if g.default {
            place = None;
        }
        place = place.map(|p| p.saturating_add(1));
        g.position = if g.default { None } else { place };
    }
    out
}

/// A protocol version as nginx (`TLSv1.1`), Apache (`TLSv1.1`), HAProxy
/// (`TLSv1.0`) and OpenSSL (`MinProtocol TLSv1.2`, `DTLSv1.2`) spell it,
/// without case. `None` for anything else, `None` itself included.
pub(crate) fn version(name: &str) -> Option<ProtocolVersion> {
    Some(match name.to_ascii_lowercase().as_str() {
        "sslv2" => ProtocolVersion::Ssl2,
        "sslv3" => ProtocolVersion::Ssl3,
        "tlsv1" | "tlsv1.0" => ProtocolVersion::Tls10,
        "tlsv1.1" => ProtocolVersion::Tls11,
        "tlsv1.2" => ProtocolVersion::Tls12,
        "tlsv1.3" => ProtocolVersion::Tls13,
        "dtlsv1" | "dtlsv1.0" => ProtocolVersion::Dtls10,
        "dtlsv1.2" => ProtocolVersion::Dtls12,
        "dtlsv1.3" => ProtocolVersion::Dtls13,
        _ => return None,
    })
}

/// The tokens of an OpenSSL cipher string, in order: OpenSSL separates them
/// with `:`, and also accepts `,` and spaces (`doc/man1/openssl-ciphers.pod.in`).
pub(crate) fn selector_items(list: &str) -> Vec<&str> {
    list.split([':', ',', ' ']).filter(|t| !t.is_empty()).collect()
}

/// What a TLS 1.3 suite uses: its AEAD, its mode, and the hash of its key
/// schedule (RFC 8446 §7.1), matched without case as OpenSSL matches them
/// (`ssl/s3_lib.c`, `OPENSSL_strcasecmp` on the standard name). `None` for a
/// name RFC 8446 does not define.
pub(crate) fn suite(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match name.to_ascii_uppercase().as_str() {
        "TLS_AES_128_GCM_SHA256" => ("aes-128", "gcm", "sha-256"),
        "TLS_AES_256_GCM_SHA384" => ("aes-256", "gcm", "sha-384"),
        "TLS_CHACHA20_POLY1305_SHA256" => ("chacha20-poly1305", "aead", "sha-256"),
        "TLS_AES_128_CCM_SHA256" => ("aes-128", "ccm", "sha-256"),
        "TLS_AES_128_CCM_8_SHA256" => ("aes-128", "ccm-8", "sha-256"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &str) -> Vec<(&str, Option<u64>, u64)> {
        groups(list)
            .into_iter()
            .map(|g| (&list[g.name], g.position, g.tuple))
            .collect()
    }

    #[test]
    fn group_lists_follow_openssl() {
        assert_eq!(
            names("X25519MLKEM768:X25519"),
            [("X25519MLKEM768", Some(1), 1), ("X25519", Some(2), 1)]
        );
        // The manual's example: three tuples, prefixes stripped.
        assert_eq!(
            names("P-521:*P-256/*P-384/*X25519:P-384:ffdhe2048"),
            [
                ("P-521", Some(1), 1),
                ("P-256", Some(2), 1),
                ("X25519", Some(3), 3),
                ("P-384", Some(4), 3),
                ("ffdhe2048", Some(5), 3)
            ]
        );
        // `-` removes what came before; a later mention adds it back at its new place.
        assert_eq!(names("x25519:secp256r1:-x25519"), [("secp256r1", Some(1), 1)]);
        assert_eq!(names("a:b:-A:a"), [("b", Some(1), 1), ("a", Some(2), 1)]);
        // `DEFAULT`: places after it are not known.
        assert_eq!(
            names("?X25519MLKEM768:DEFAULT:ffdhe3072"),
            [
                ("X25519MLKEM768", Some(1), 1),
                ("DEFAULT", None, 1),
                ("ffdhe3072", None, 1)
            ]
        );
        assert_eq!(names("::x448:"), [("x448", Some(1), 1)]);
        assert!(names("").is_empty());
    }

    #[test]
    fn names_match_without_case_and_unknown_ones_are_none() {
        assert_eq!(group_id("x25519mlkem768"), Some("x25519mlkem768"));
        assert_eq!(group_id("PRIME256V1"), Some("ecdh-p256"));
        assert_eq!(group_id("brainpoolP384r1tls13"), Some("ecdh-brainpoolp384r1"));
        assert_eq!(group_id("sect571r1"), None);
        assert_eq!(group_id("MLKEM512X25519"), None);
        assert_eq!(suite("TLS_AES_256_GCM_SHA384"), Some(("aes-256", "gcm", "sha-384")));
        assert_eq!(suite("tls_aes_256_gcm_sha384"), Some(("aes-256", "gcm", "sha-384")));
        assert_eq!(suite("TLS_SHA256_SHA256"), None);
    }
}
