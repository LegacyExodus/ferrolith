//! TLS names shared by every server format: OpenSSL group lists and TLS 1.3
//! cipher suites, mapped onto registry ids (ADR-0008).
//!
//! Sources, read 2026-12-04 at OpenSSL commit `fc9cc24` (corpus):
//! - group names and aliases: `providers/common/capabilities.c`;
//! - case-insensitive matching on either name: `ssl/t1_lib.c` (the
//!   `OPENSSL_strcasecmp` on `tlsname` and `realname`);
//! - the list grammar (`:` between groups, `/` between tuples, the `*`, `?`
//!   and `-` prefixes, `DEFAULT`): `doc/man3/SSL_CTX_set1_curves.pod`;
//! - how a list is read (duplicates, removal by group, syntax errors):
//!   `gid_cb` and `tls1_set_groups_list` in `ssl/t1_lib.c`; spaces trimmed
//!   and empty elements passed on: `CONF_parse_list` in
//!   `crypto/conf/conf_mod.c`.
//!
//! TLS 1.3 suites: RFC 8446 Appendix B.4; matched without case, as OpenSSL
//! does (`ssl/s3_lib.c`); a repeat ignored and an empty list allowed
//! (`ciphersuite_cb` and `set_ciphersuites` in `ssl/ssl_ciph.c`).

use fx_core::ProtocolVersion;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ops::Range;

/// A group or curve name, in any case, to its registry id. An EC group the
/// registry does not name (the small prime and the binary curves) is the
/// generic `ecdh`, which `a1-flag-curves` judges and never passes (ADR-0009
/// §2, audit GA-13); the fact keeps the name. `None` for a name with no id at
/// all (`curveSM2`, ML-KEM-512 hybrids, unknown names): the caller lists it
/// unresolved, never drops it.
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
        // Every other group whose algorithm is "EC" in capabilities.c, with
        // its aliases (curveSM2's algorithm is "curveSM2", not "EC").
        "secp160k1" | "secp160r1" | "secp160r2" | "secp192k1" | "secp192r1" | "prime192v1" | "p-192" | "secp224k1"
        | "secp224r1" | "p-224" | "sect163k1" | "k-163" | "sect163r1" | "sect163r2" | "b-163" | "sect193r1"
        | "sect193r2" | "sect233k1" | "k-233" | "sect233r1" | "b-233" | "sect239k1" | "sect283k1" | "k-283"
        | "sect283r1" | "b-283" | "sect409k1" | "k-409" | "sect409r1" | "b-409" | "sect571k1" | "k-571"
        | "sect571r1" | "b-571" => "ecdh",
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

/// OpenSSL's buffer for one group name (`GROUP_NAME_BUFFER_LENGTH`, 64
/// with its NUL): a longer name is a syntax error.
const NAME_MAX: usize = 63;

/// The pseudo groups that stand for a built-in list.
const PSEUDO: [&str; 2] = ["DEFAULT", "DEFAULT_SUITE_B"];

/// The bytes C's `isspace` takes in the "C" locale.
fn space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `r` without the spaces at either end.
fn trim(bytes: &[u8], mut r: Range<usize>) -> Range<usize> {
    while r.start < r.end && bytes.get(r.start).copied().is_some_and(space) {
        r.start += 1;
    }
    while r.end > r.start && bytes.get(r.end - 1).copied().is_some_and(space) {
        r.end -= 1;
    }
    r
}

/// The elements of `list[within]` between `sep` bytes, each trimmed of
/// spaces, empty ones included: what `CONF_parse_list` hands its callback.
pub(crate) fn elements(list: &str, within: Range<usize>, sep: u8) -> Vec<Range<usize>> {
    let bytes = list.as_bytes();
    let mut out = Vec::new();
    let mut start = within.start;
    for i in within.clone() {
        if bytes.get(i) == Some(&sep) {
            out.push(trim(bytes, start..i));
            start = i + 1;
        }
    }
    out.push(trim(bytes, start..within.end));
    out
}

/// The group a name stands for, as `tls1_group_name2id` finds it: its TLS
/// name or its provider name, in any case. `P-256`, `prime256v1` and
/// `secp256r1` are one group; `brainpoolP256r1tls13` is not
/// `brainpoolP256r1` (another TLS code point). A name OpenSSL does not know
/// stands for itself.
fn group_key(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let primary = match lower.as_str() {
        "prime256v1" | "p-256" => "secp256r1",
        "p-384" => "secp384r1",
        "p-521" => "secp521r1",
        "prime192v1" | "p-192" => "secp192r1",
        "p-224" => "secp224r1",
        "sm2" => "curvesm2",
        "k-163" => "sect163k1",
        "b-163" => "sect163r2",
        "k-233" => "sect233k1",
        "b-233" => "sect233r1",
        "k-283" => "sect283k1",
        "b-283" => "sect283r1",
        "k-409" => "sect409k1",
        "b-409" => "sect409r1",
        "k-571" => "sect571k1",
        "b-571" => "sect571r1",
        _ => return lower,
    };
    primary.to_owned()
}

/// Parses an OpenSSL group list as `tls1_set_groups_list` reads it. Ranges
/// are into `list`.
///
/// - Tuples (`/`) and names (`:`) are trimmed of spaces.
/// - A group counts once, at its first place: a repeat, under any of its
///   names, adds nothing.
/// - `-` removes the group, under any of its names, from wherever it is;
///   named again later, it counts at its later place.
///
/// `None` when OpenSSL refuses the list: an empty tuple or name, a prefix
/// with no name or given twice, `-` or `?` before a pseudo group, or a name
/// over 63 bytes. A blank list is a valid empty one. Time is n log n in the
/// number of names (audit GA-08).
pub(crate) fn groups(list: &str) -> Option<Vec<Group>> {
    let bytes = list.as_bytes();
    if trim(bytes, 0..bytes.len()).is_empty() {
        return Some(Vec::new());
    }
    // Removal leaves a hole, so a later group keeps its slot and the map its index.
    let mut slots: Vec<Option<Group>> = Vec::new();
    let mut slot_of: BTreeMap<String, usize> = BTreeMap::new();
    for (t, tuple) in elements(list, 0..list.len(), b'/').into_iter().zip(1u64..) {
        // An empty tuple is one empty name, refused below.
        for mut name in elements(list, t, b':') {
            // The prefixes `*` (predicted key share), `-` (remove) and `?`
            // (ignore if unknown), each at most once, in any order.
            let (mut share, mut remove, mut optional) = (false, false, false);
            loop {
                let flag = match bytes.get(name.start).filter(|_| !name.is_empty()) {
                    Some(b'*') => &mut share,
                    Some(b'-') => &mut remove,
                    Some(b'?') => &mut optional,
                    _ => break,
                };
                if std::mem::replace(flag, true) {
                    return None;
                }
                name.start += 1;
            }
            let text = list
                .get(name.clone())
                .filter(|t| !t.is_empty() && t.len() <= NAME_MAX)?;
            if (remove || optional) && PSEUDO.iter().any(|p| text.eq_ignore_ascii_case(p)) {
                return None;
            }
            let key = group_key(text);
            if remove {
                if let Some(slot) = slot_of.remove(&key).and_then(|i| slots.get_mut(i)) {
                    *slot = None;
                }
            } else if let Entry::Vacant(free) = slot_of.entry(key) {
                free.insert(slots.len());
                slots.push(Some(Group {
                    default: text.eq_ignore_ascii_case("DEFAULT"),
                    name,
                    position: None,
                    tuple,
                }));
            }
        }
    }
    let mut out: Vec<Group> = slots.into_iter().flatten().collect();
    // Places count over the final list, and stop being known at `DEFAULT`.
    let mut place: Option<u64> = Some(0);
    for g in &mut out {
        if g.default {
            place = None;
        }
        place = place.map(|p| p.saturating_add(1));
        g.position = if g.default { None } else { place };
    }
    Some(out)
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

/// What a TLS 1.3 suite uses: its cipher (or `null-cipher` for RFC 9150
/// integrity-only suites), its mode (when encrypted), and the hash of its key
/// schedule (RFC 8446 §7.1, RFC 9150 §3), matched without case as OpenSSL
/// matches them (`ssl/s3_lib.c`, `OPENSSL_strcasecmp` on the standard name).
///
/// Primary sources:
/// - RFC 8446 Appendix B.4 (five AEAD suites).
/// - RFC 9150 §3 and OpenSSL `ssl/s3_lib.c:137-174` / `include/openssl/tls1.h:646-647,730-731`
///   at `fc9cc24` (`TLS_SHA256_SHA256` and `TLS_SHA384_SHA384`: `SSL_eNULL` + `SSL_SHA256`/`SSL_SHA384`).
///
/// `None` for any suite whose algorithms the registry does not name (such as
/// `TLS_SM4_GCM_SM3`).
pub(crate) fn suite(name: &str) -> Option<(&'static str, Option<&'static str>, &'static str)> {
    Some(match name.to_ascii_uppercase().as_str() {
        "TLS_AES_128_GCM_SHA256" => ("aes-128", Some("gcm"), "sha-256"),
        "TLS_AES_256_GCM_SHA384" => ("aes-256", Some("gcm"), "sha-384"),
        "TLS_CHACHA20_POLY1305_SHA256" => ("chacha20-poly1305", Some("aead"), "sha-256"),
        "TLS_AES_128_CCM_SHA256" => ("aes-128", Some("ccm"), "sha-256"),
        "TLS_AES_128_CCM_8_SHA256" => ("aes-128", Some("ccm-8"), "sha-256"),
        "TLS_SHA256_SHA256" => ("null-cipher", None, "sha-256"),
        "TLS_SHA384_SHA384" => ("null-cipher", None, "sha-384"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &str) -> Vec<(&str, Option<u64>, u64)> {
        groups(list)
            .expect("OpenSSL takes this list")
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
        // The manual's example: three tuples, prefixes stripped, and the
        // second P-384 "ignored as a duplicate" (the manual's words).
        assert_eq!(
            names("P-521:*P-256/*P-384/*X25519:P-384:ffdhe2048"),
            [
                ("P-521", Some(1), 1),
                ("P-256", Some(2), 1),
                ("P-384", Some(3), 2),
                ("X25519", Some(4), 3),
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
        assert!(names("").is_empty());
    }

    /// GA-19, from `gid_cb` at OpenSSL `fc9cc24`.
    #[test]
    fn group_lists_are_read_as_openssl_reads_them() {
        // Removal and repeats go by group, under any of its names.
        assert_eq!(names("prime256v1:secp384r1:-P-256"), [("secp384r1", Some(1), 1)]);
        assert_eq!(
            names("P-256:SECP256R1:prime256v1:x25519"),
            [("P-256", Some(1), 1), ("x25519", Some(2), 1)]
        );
        // The first place counts; a repeat in a later tuple adds nothing.
        assert_eq!(
            names("X25519MLKEM768:X25519:X25519MLKEM768"),
            [("X25519MLKEM768", Some(1), 1), ("X25519", Some(2), 1)]
        );
        assert_eq!(
            names("x448/X448:x25519"),
            [("x448", Some(1), 1), ("x25519", Some(2), 2)]
        );
        // Removed, then named again: at its later place.
        assert_eq!(names("a:b:-A:a"), [("b", Some(1), 1), ("a", Some(2), 1)]);
        // brainpoolP256r1tls13 is another TLS code point than brainpoolP256r1.
        assert_eq!(names("brainpoolP256r1tls13:-brainpoolP256r1").len(), 1);
        // Spaces around tuples and names are trimmed, not part of the name.
        assert_eq!(
            names(" X25519 : P-256 / x448 "),
            [("X25519", Some(1), 1), ("P-256", Some(2), 1), ("x448", Some(3), 2)]
        );
        // `*DEFAULT` is allowed; spaces alone are an empty list.
        assert_eq!(names("*DEFAULT"), [("DEFAULT", None, 1)]);
        assert!(names(" \t\x0b").is_empty());
        assert!(names("x25519:-x25519").is_empty());
        // Refused: empty names or tuples, bare or repeated prefixes,
        // `-`/`?` on a pseudo group, a name over 63 bytes.
        for bad in [
            "::x448:",
            "x448:",
            ":x448",
            "x448: :x25519",
            "x448/",
            "/x448",
            "x448//x25519",
            "*",
            "-",
            "*?-",
            "**x448",
            "--x448",
            "??x448",
            "*-*x448",
            "-DEFAULT",
            "?default",
            "-DEFAULT_SUITE_B",
        ] {
            assert_eq!(groups(bad), None, "{bad:?}");
        }
        assert!(groups(&"a".repeat(63)).is_some());
        assert_eq!(groups(&"a".repeat(64)), None);
    }

    /// Every alias in OpenSSL's group table (`capabilities.c` at `fc9cc24`)
    /// is its group, and no two groups share a key.
    #[test]
    fn every_openssl_alias_is_its_group() {
        let same = [
            &["secp256r1", "prime256v1", "P-256"][..],
            &["secp384r1", "P-384"],
            &["secp521r1", "P-521"],
            &["secp192r1", "prime192v1", "P-192"],
            &["secp224r1", "P-224"],
            &["curveSM2", "SM2"],
            &["sect163k1", "K-163"],
            &["sect163r2", "B-163"],
            &["sect233k1", "K-233"],
            &["sect233r1", "B-233"],
            &["sect283k1", "K-283"],
            &["sect283r1", "B-283"],
            &["sect409k1", "K-409"],
            &["sect409r1", "B-409"],
            &["sect571k1", "K-571"],
            &["sect571r1", "B-571"],
            &["x25519", "X25519"],
        ];
        let mut keys = std::collections::BTreeSet::new();
        for names in same {
            let key = group_key(names[0]);
            assert!(names.iter().all(|n| group_key(n) == key), "{names:?}");
            assert!(keys.insert(key), "{names:?}");
        }
        for distinct in [
            "brainpoolP256r1",
            "brainpoolP256r1tls13",
            "sect163r1",
            "secp256k1",
            "x448",
        ] {
            assert!(keys.insert(group_key(distinct)), "{distinct}");
        }
    }

    /// A list of a million bytes is read in well under a second; the
    /// quadratic reader took minutes (GA-08).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a complexity test times the reader; the engine never reads a clock (D4)"
    )]
    fn a_long_group_list_is_read_in_n_log_n() {
        let distinct: Vec<String> = (0..120_000).map(|i| format!("g{i}")).collect();
        let list = format!("{}:{}", distinct.join(":"), "x25519:".repeat(60_000) + "x448");
        assert!(list.len() > 1 << 20);
        let started = std::time::Instant::now();
        let read = groups(&list).expect("valid");
        let took = started.elapsed();
        assert_eq!(read.len(), 120_002);
        assert_eq!(
            read.last().map(|g| (&list[g.name.clone()], g.position)),
            Some(("x448", Some(120_002)))
        );
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn names_match_without_case_and_unknown_ones_are_none() {
        assert_eq!(group_id("x25519mlkem768"), Some("x25519mlkem768"));
        assert_eq!(group_id("PRIME256V1"), Some("ecdh-p256"));
        assert_eq!(group_id("brainpoolP384r1tls13"), Some("ecdh-brainpoolp384r1"));
        assert_eq!(group_id("MLKEM512X25519"), None);
        assert_eq!(
            group_id("curveSM2"),
            None,
            "SM2 key exchange, not an EC group in capabilities.c"
        );
        assert_eq!(group_id("SM2"), None);
        assert_eq!(group_id("secp256r1kyber"), None, "an unknown name");
    }

    /// Every group whose algorithm is "EC" in OpenSSL's table
    /// (`providers/common/capabilities.c` at `fc9cc24`, tlsname and realname)
    /// has an id: its registry curve, or the generic `ecdh` (audit GA-13).
    #[test]
    fn every_openssl_ec_group_has_an_id() {
        let registry = [
            ("secp256r1", "ecdh-p256"),
            ("prime256v1", "ecdh-p256"),
            ("P-256", "ecdh-p256"),
            ("secp384r1", "ecdh-p384"),
            ("P-384", "ecdh-p384"),
            ("secp521r1", "ecdh-p521"),
            ("P-521", "ecdh-p521"),
            ("brainpoolP256r1", "ecdh-brainpoolp256r1"),
            ("brainpoolP384r1", "ecdh-brainpoolp384r1"),
            ("brainpoolP512r1", "ecdh-brainpoolp512r1"),
            ("brainpoolP256r1tls13", "ecdh-brainpoolp256r1"),
            ("brainpoolP384r1tls13", "ecdh-brainpoolp384r1"),
            ("brainpoolP512r1tls13", "ecdh-brainpoolp512r1"),
            ("secp256k1", "ecdh-secp256k1"),
        ];
        for (name, id) in registry {
            assert_eq!(group_id(name), Some(id), "{name}");
        }
        for name in [
            "sect163k1",
            "K-163",
            "sect163r1",
            "sect163r2",
            "B-163",
            "sect193r1",
            "sect193r2",
            "sect233k1",
            "K-233",
            "sect233r1",
            "B-233",
            "sect239k1",
            "sect283k1",
            "K-283",
            "sect283r1",
            "B-283",
            "sect409k1",
            "K-409",
            "sect409r1",
            "B-409",
            "sect571k1",
            "K-571",
            "sect571r1",
            "B-571",
            "secp160k1",
            "secp160r1",
            "secp160r2",
            "secp192k1",
            "secp192r1",
            "prime192v1",
            "P-192",
            "secp224k1",
            "secp224r1",
            "P-224",
        ] {
            assert_eq!(group_id(name), Some("ecdh"), "{name}");
        }
        assert_eq!(
            suite("TLS_AES_256_GCM_SHA384"),
            Some(("aes-256", Some("gcm"), "sha-384"))
        );
        assert_eq!(
            suite("tls_aes_256_gcm_sha384"),
            Some(("aes-256", Some("gcm"), "sha-384"))
        );
        // A-61: RFC 9150 integrity-only suites (OpenSSL ssl/s3_lib.c:137-174 at fc9cc24).
        assert_eq!(suite("TLS_SHA256_SHA256"), Some(("null-cipher", None, "sha-256")));
        assert_eq!(suite("tls_sha256_sha256"), Some(("null-cipher", None, "sha-256")));
        assert_eq!(suite("TLS_SHA384_SHA384"), Some(("null-cipher", None, "sha-384")));
        assert_eq!(suite("tls_sha384_sha384"), Some(("null-cipher", None, "sha-384")));
        assert_eq!(suite("TLS_SM4_GCM_SM3"), None, "algorithms outside the registry");
    }
}
