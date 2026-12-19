//! What Java's TLS API (JSSE) takes as names. Tables only.
//!
//! Sources, at `jdk-25-ga`: `sun/security/ssl/{SunJSSE,SSLContextImpl,
//! ProtocolVersion,NamedGroup}.java`. The hybrid groups and ML-KEM alone are
//! from `NamedGroup.java` on the JDK's main branch, read 2026-12-20.

use crate::jca;
use fx_core::ProtocolVersion;

pub(crate) const PACKAGE: &str = "javax.net.ssl";

/// What a list of names holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListOf {
    Versions,
    Suites,
    Groups,
}

/// What `SSLContext.getInstance(name)` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Context {
    /// Its clients offer this version and below.
    Limit(ProtocolVersion),
    /// The provider's defaults.
    Default,
    Other,
}

/// A context's name. Providers match it without case.
pub(crate) fn context(name: &str) -> Context {
    Context::Limit(match name.trim().to_ascii_lowercase().as_str() {
        "tls" | "ssl" | "dtls" | "default" => return Context::Default,
        // SunJSSE: "SSLv3" is an alias of "TLSv1".
        "sslv3" | "tlsv1" => ProtocolVersion::Tls10,
        "tlsv1.1" => ProtocolVersion::Tls11,
        "tlsv1.2" => ProtocolVersion::Tls12,
        "tlsv1.3" => ProtocolVersion::Tls13,
        "dtlsv1.0" => ProtocolVersion::Dtls10,
        "dtlsv1.2" => ProtocolVersion::Dtls12,
        _ => return Context::Other,
    })
}

/// The name of a hello format, not of a version: it enables nothing alone.
pub(crate) const HELLO: &str = "SSLv2Hello";

/// A version's name, which JSSE compares exactly.
pub(crate) fn version(name: &str) -> Option<ProtocolVersion> {
    Some(match name {
        "SSLv3" => ProtocolVersion::Ssl3,
        "TLSv1" => ProtocolVersion::Tls10,
        "TLSv1.1" => ProtocolVersion::Tls11,
        "TLSv1.2" => ProtocolVersion::Tls12,
        "TLSv1.3" => ProtocolVersion::Tls13,
        "DTLSv1.0" => ProtocolVersion::Dtls10,
        "DTLSv1.2" => ProtocolVersion::Dtls12,
        _ => return None,
    })
}

/// A suite's name, by its form: there are some 300.
pub(crate) fn is_suite(name: &str) -> bool {
    (name.starts_with("TLS_") || name.starts_with("SSL_"))
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// A method that sets a list.
pub(crate) fn setter(method: &str) -> Option<ListOf> {
    Some(match method {
        "setEnabledProtocols" | "setProtocols" => ListOf::Versions,
        "setEnabledCipherSuites" | "setCipherSuites" => ListOf::Suites,
        "setNamedGroups" => ListOf::Groups,
        _ => return None,
    })
}

/// A system property that holds a list, separated by commas.
pub(crate) fn property(name: &str) -> Option<ListOf> {
    Some(match name {
        "https.protocols" | "jdk.tls.client.protocols" | "jdk.tls.server.protocols" => ListOf::Versions,
        "https.cipherSuites" | "jdk.tls.client.cipherSuites" | "jdk.tls.server.cipherSuites" => ListOf::Suites,
        "jdk.tls.namedGroups" => ListOf::Groups,
        _ => return None,
    })
}

/// The simple name of a class that has such a method, by its full name.
pub(crate) fn class(full: &str) -> Option<&'static str> {
    let name = full.strip_prefix(PACKAGE)?.strip_prefix('.')?;
    ["SSLSocket", "SSLServerSocket", "SSLEngine", "SSLParameters"]
        .into_iter()
        .find(|c| *c == name)
}

/// A named group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    pub(crate) id: &'static str,
    /// The size of a finite-field group.
    pub(crate) bits: Option<u64>,
    /// A curve without a registry id of its own.
    pub(crate) curve: Option<String>,
}

/// A group's name, which JSSE compares without case.
pub(crate) fn group(name: &str) -> Option<Group> {
    let l = name.to_ascii_lowercase();
    let mut g = Group {
        id: "",
        bits: None,
        curve: None,
    };
    if let Some(bits) = l.strip_prefix("ffdhe") {
        g.id = "dh";
        g.bits = Some(
            bits.parse()
                .ok()
                .filter(|b| [2048, 3072, 4096, 6144, 8192].contains(b))?,
        );
        return Some(g);
    }
    g.id = match l.as_str() {
        "x25519" => "x25519",
        "x448" => "x448",
        "x25519mlkem768" => "x25519mlkem768",
        "secp256r1mlkem768" => "secp256r1mlkem768",
        "secp384r1mlkem1024" => "secp384r1mlkem1024",
        "mlkem512" => "ml-kem-512",
        "mlkem768" => "ml-kem-768",
        "mlkem1024" => "ml-kem-1024",
        _ if l.starts_with("secp") || l.starts_with("sect") => match jca::curve(&l) {
            Ok(suffix) => jca::curve_id("ecdh", suffix),
            Err(other) => {
                g.curve = Some(other);
                "ecdh"
            }
        },
        _ => return None,
    };
    Some(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts() {
        for (name, want) in [
            ("TLS", Context::Default),
            ("ssl", Context::Default),
            ("DTLS", Context::Default),
            ("SSLv3", Context::Limit(ProtocolVersion::Tls10)),
            ("TLSv1", Context::Limit(ProtocolVersion::Tls10)),
            ("TLSv1.1", Context::Limit(ProtocolVersion::Tls11)),
            (" tlsv1.2 ", Context::Limit(ProtocolVersion::Tls12)),
            ("TLSv1.3", Context::Limit(ProtocolVersion::Tls13)),
            ("DTLSv1.0", Context::Limit(ProtocolVersion::Dtls10)),
            ("DTLSv1.2", Context::Limit(ProtocolVersion::Dtls12)),
            ("SSLv2", Context::Other),
        ] {
            assert_eq!(context(name), want, "{name}");
        }
    }

    #[test]
    fn versions_are_exact() {
        for (name, want) in [
            ("SSLv3", Some(ProtocolVersion::Ssl3)),
            ("TLSv1", Some(ProtocolVersion::Tls10)),
            ("TLSv1.1", Some(ProtocolVersion::Tls11)),
            ("TLSv1.2", Some(ProtocolVersion::Tls12)),
            ("TLSv1.3", Some(ProtocolVersion::Tls13)),
            ("DTLSv1.0", Some(ProtocolVersion::Dtls10)),
            ("DTLSv1.2", Some(ProtocolVersion::Dtls12)),
            ("tlsv1.2", None),
            ("TLS", None),
            (HELLO, None),
        ] {
            assert_eq!(version(name), want, "{name}");
        }
    }

    #[test]
    fn suites_by_form() {
        assert!(is_suite("TLS_AES_128_GCM_SHA256") && is_suite("SSL_RSA_WITH_DES_CBC_SHA"));
        assert!(!is_suite("ECDHE-RSA-AES128-SHA") && !is_suite("TLS_ok"));
    }

    #[test]
    fn groups_are_registered() {
        let id = |n: &str| group(n).map(|g| g.id);
        for (name, want) in [
            ("x25519", Some("x25519")),
            ("X448", Some("x448")),
            ("secp256r1", Some("ecdh-p256")),
            ("secp384r1", Some("ecdh-p384")),
            ("secp521r1", Some("ecdh-p521")),
            ("secp256k1", Some("ecdh-secp256k1")),
            ("sect571k1", Some("ecdh")),
            ("ffdhe8192", Some("dh")),
            ("ffdhe1024", None),
            ("X25519MLKEM768", Some("x25519mlkem768")),
            ("SecP256r1MLKEM768", Some("secp256r1mlkem768")),
            ("SecP384r1MLKEM1024", Some("secp384r1mlkem1024")),
            ("MLKEM512", Some("ml-kem-512")),
            ("MLKEM768", Some("ml-kem-768")),
            ("MLKEM1024", Some("ml-kem-1024")),
            ("brainpoolP256r1", None),
        ] {
            assert_eq!(id(name), want, "{name}");
            if let Some(x) = want {
                assert!(fx_core::ALGORITHMS.iter().any(|a| a.id == x), "{x}");
            }
        }
        assert_eq!(group("ffdhe2048").and_then(|g| g.bits), Some(2048));
        assert_eq!(group("sect571k1").and_then(|g| g.curve).as_deref(), Some("sect571k1"));
    }
}
