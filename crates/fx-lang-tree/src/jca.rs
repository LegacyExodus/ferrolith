//! The Java API map (ADR-0012 decision 3): which `getInstance` takes which
//! kind of name, and how a name maps to a registry id. Tables only.
//!
//! Sources, at the versions read:
//! - JDK 25 `sun/security/util/KnownOIDs.java` (tag `jdk-25-ga`): standard
//!   names and aliases.
//! - Java Security Standard Algorithm Names: the grammar of transformations
//!   (`AES/GCM/NoPadding`), signatures (`<digest>with<encryption>`) and
//!   password-based names (`PBEWith<digest or PRF>And<encryption>`).
//! - Names are matched without case, as `java.security.Provider` does.
//!
//! Bouncy Castle spellings are read where they are unambiguous
//! (`RIPEMD160`, `AESCMAC`, `AES/CBC/PKCS7Padding`).

use fx_core::Role;

/// What the name given to an engine class says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Names {
    /// `MessageDigest`.
    Digest,
    /// `Cipher`: a transformation.
    Cipher,
    /// `Signature`.
    Signature,
    /// `Mac`.
    Mac,
    /// `KeyAgreement`.
    Agreement,
    /// `KEM`.
    Kem,
    /// `KDF` (JDK 25).
    Kdf,
    /// `SecretKeyFactory`: a password-based KDF or cipher, or a key type.
    SecretFactory,
    /// `KeyGenerator`: a secret key, sized by `init`.
    SecretKey,
    /// `KeyPairGenerator`: a key pair, sized by `initialize`.
    KeyPair,
    /// `AlgorithmParameterGenerator`: DH or DSA domain parameters, sized by `init`.
    Parameters,
    /// `KeyFactory`: a key of this type, its size unknown here.
    KeyType,
    /// `KeyStore`: a format, which may imply what protects it ([`key_store`]).
    KeyStore,
    /// `SSLContext`: read by `java::tls`.
    TlsContext,
}

/// One JCA engine class.
#[derive(Debug)]
pub(crate) struct Engine {
    /// Its simple name.
    pub(crate) class: &'static str,
    pub(crate) package: &'static str,
    pub(crate) names: Names,
    /// The role every use has, when the class fixes it.
    pub(crate) role: Option<Role>,
    /// The method that sizes the key, if any.
    pub(crate) sized_by: Option<&'static str>,
}

const fn e(
    class: &'static str,
    package: &'static str,
    names: Names,
    role: Option<Role>,
    sized_by: Option<&'static str>,
) -> Engine {
    Engine {
        class,
        package,
        names,
        role,
        sized_by,
    }
}

const SECURITY: &str = "java.security";
const CRYPTO: &str = "javax.crypto";

/// Every engine class read.
pub(crate) const ENGINES: &[Engine] = &[
    e("MessageDigest", SECURITY, Names::Digest, Some(Role::Hash), None),
    e(
        "Signature",
        SECURITY,
        Names::Signature,
        Some(Role::DigitalSignature),
        None,
    ),
    e("KeyPairGenerator", SECURITY, Names::KeyPair, None, Some("initialize")),
    e("KeyFactory", SECURITY, Names::KeyType, None, None),
    e(
        "AlgorithmParameterGenerator",
        SECURITY,
        Names::Parameters,
        None,
        Some("init"),
    ),
    e("Cipher", CRYPTO, Names::Cipher, None, None),
    e("Mac", CRYPTO, Names::Mac, Some(Role::Mac), None),
    e("KeyGenerator", CRYPTO, Names::SecretKey, None, Some("init")),
    e("SecretKeyFactory", CRYPTO, Names::SecretFactory, None, None),
    e(
        "KeyAgreement",
        CRYPTO,
        Names::Agreement,
        Some(Role::KeyEstablishment),
        None,
    ),
    e("KEM", CRYPTO, Names::Kem, Some(Role::KeyEstablishment), None),
    e("KDF", CRYPTO, Names::Kdf, Some(Role::Kdf), None),
    e("KeyStore", SECURITY, Names::KeyStore, None, None),
    e("SSLContext", crate::jsse::PACKAGE, Names::TlsContext, None, None),
];

/// The engine class `class`, by its simple name.
pub(crate) fn engine(class: &str) -> Option<&'static Engine> {
    ENGINES.iter().find(|x| x.class == class)
}

/// What a name states. `None` id: a name the registry does not have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Mapped {
    pub(crate) id: Option<&'static str>,
    pub(crate) role: Option<Role>,
    pub(crate) mode: Option<&'static str>,
    /// The name leaves the mode to the provider (`Cipher.getInstance("AES")`).
    pub(crate) default_mode: bool,
    pub(crate) hash: Option<&'static str>,
    /// The name states a digest the map does not know: said, never dropped.
    pub(crate) other_hash: bool,
    pub(crate) padding: Option<&'static str>,
    /// The key decides more than the name does.
    pub(crate) open: Open,
}

/// What the name leaves to the key or its generator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Open {
    /// Nothing.
    #[default]
    Nothing,
    /// The key size, as `key-bits`.
    Bits,
    /// An AES key size, which is part of the registry id.
    Aes,
    /// An EC curve, for a fixed use (`SHA256withECDSA`, `ECDH`).
    Curve,
    /// An EC key, for either use: ECDSA and ECDH are both possible.
    EcKey,
    /// The parameter set of a generic name: `XDH`, `EdDSA`, `ML-KEM`, `ML-DSA`.
    Set,
}

fn id(id: &'static str, role: Role) -> Mapped {
    Mapped {
        id: Some(id),
        role: Some(role),
        ..Mapped::default()
    }
}

/// Reads `name` as the engine class takes it.
pub(crate) fn map(names: Names, name: &str) -> Mapped {
    let l = name.trim().to_ascii_lowercase();
    match names {
        Names::Digest => digest(&l).map_or_else(Mapped::default, |d| id(d, Role::Hash)),
        Names::Cipher => cipher(&l),
        Names::Signature => signature(&l),
        Names::Mac => mac(&l),
        Names::Agreement => agreement(&l),
        Names::Kem => parameter_set(&l)
            .filter(|m| m.role == Some(Role::KeyEstablishment))
            .unwrap_or_default(),
        Names::Kdf => match l.strip_prefix("hkdf-").and_then(digest) {
            Some(h) => Mapped {
                hash: Some(h),
                ..id("hkdf", Role::Kdf)
            },
            None => Mapped::default(),
        },
        // A key has no mode.
        Names::SecretFactory => Mapped {
            default_mode: false,
            ..cipher(&l)
        },
        Names::SecretKey => match mac(&l) {
            m if m.id == Some("hmac") => Mapped { open: Open::Bits, ..m },
            _ => {
                let mut m = cipher(&l);
                m.default_mode = false;
                if m.role == Some(Role::SymmetricEncryption) {
                    m
                } else {
                    Mapped::default()
                }
            }
        },
        Names::KeyPair | Names::KeyType | Names::Parameters => key(&l),
        // Not names of algorithms.
        Names::KeyStore | Names::TlsContext => Mapped::default(),
    }
}

/// What protects a key store of this type, if the type says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Store {
    /// SHA-1, over the store and as the key cipher's only primitive.
    Jks,
    /// SHA-1 over the store, `PBEWithMD5AndTripleDES` for its keys.
    Jceks,
    /// The store, its token or the JDK's settings decide.
    Open,
    Other,
}

/// A key store's type. JDK 25: `JavaKeyStore`, `JceKeyStore`, `KeyProtector`.
pub(crate) fn key_store(name: &str) -> Store {
    match name.trim().to_ascii_lowercase().as_str() {
        "jks" | "caseexactjks" => Store::Jks,
        "jceks" => Store::Jceks,
        "pkcs12" | "pkcs11" | "dks" | "keychainstore" | "keychainstore-root" => Store::Open,
        l if l.starts_with("windows-my") || l.starts_with("windows-root") => Store::Open,
        _ => Store::Other,
    }
}

/// A digest name, lowercase.
pub(crate) fn digest(l: &str) -> Option<&'static str> {
    Some(match l {
        "md4" => "md4",
        "md5" => "md5",
        "sha" | "sha1" | "sha-1" => "sha-1",
        "sha224" | "sha-224" => "sha-224",
        "sha256" | "sha-256" => "sha-256",
        "sha384" | "sha-384" => "sha-384",
        "sha512" | "sha-512" => "sha-512",
        "sha512/224" | "sha-512/224" => "sha-512/224",
        "sha512/256" | "sha-512/256" => "sha-512/256",
        "sha3-224" => "sha3-224",
        "sha3-256" => "sha3-256",
        "sha3-384" => "sha3-384",
        "sha3-512" => "sha3-512",
        "shake128" | "shake128-256" | "shake128-len" => "shake128",
        "shake256" | "shake256-512" | "shake256-len" => "shake256",
        "ripemd160" | "ripemd-160" => "ripemd-160",
        "blake3-256" => "blake3",
        _ if blake2(l, "blake2b-") => "blake2b",
        _ if blake2(l, "blake2s-") => "blake2s",
        _ => return None,
    })
}

/// `blake2b-256`: a Bouncy Castle digest, sized in bits.
fn blake2(l: &str, prefix: &str) -> bool {
    l.strip_prefix(prefix)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// A cipher transformation, `algorithm[/mode/padding]`, or a
/// password-based cipher name.
fn cipher(l: &str) -> Mapped {
    if let Some(m) = password(l) {
        return m;
    }
    let mut parts = l.splitn(3, '/').map(str::trim);
    let alg = parts.next().unwrap_or("");
    let mode = parts.next();
    let padding = parts.next();
    let block = |x, open| Mapped {
        mode: mode.and_then(mode_name),
        default_mode: mode.is_none(),
        open,
        ..id(x, Role::SymmetricEncryption)
    };
    let wrap = |x, mode, open| Mapped {
        mode: Some(mode),
        open,
        ..id(x, Role::SymmetricEncryption)
    };
    match alg {
        "aes" | "rijndael" => block("aes", Open::Aes),
        "aes_128" => block("aes-128", Open::Nothing),
        "aes_192" => block("aes-192", Open::Nothing),
        "aes_256" => block("aes-256", Open::Nothing),
        "aeswrap" => wrap("aes", "kw", Open::Aes),
        "aeswrap_128" => wrap("aes-128", "kw", Open::Nothing),
        "aeswrap_192" => wrap("aes-192", "kw", Open::Nothing),
        "aeswrap_256" => wrap("aes-256", "kw", Open::Nothing),
        "aeswrappad" => wrap("aes", "kwp", Open::Aes),
        "aeswrappad_128" => wrap("aes-128", "kwp", Open::Nothing),
        "aeswrappad_192" => wrap("aes-192", "kwp", Open::Nothing),
        "aeswrappad_256" => wrap("aes-256", "kwp", Open::Nothing),
        "des" => block("des", Open::Nothing),
        "desede" | "tripledes" => block("3des", Open::Nothing),
        "desedewrap" => wrap("3des", "kw", Open::Nothing),
        "blowfish" => block("blowfish", Open::Nothing),
        "rc2" => block("rc2", Open::Nothing),
        "rc4" | "arcfour" => id("rc4", Role::SymmetricEncryption),
        "chacha20" => id("chacha20", Role::SymmetricEncryption),
        "chacha20-poly1305" => Mapped {
            mode: Some("aead"),
            ..id("chacha20-poly1305", Role::SymmetricEncryption)
        },
        "rsa" => {
            // `OAEPWithSHA-256AndMGF1Padding` names its digest.
            let named = padding.and_then(|p| p.strip_prefix("oaepwith"));
            let hash = named.and_then(|p| p.split_once("andmgf1")).and_then(|(d, _)| digest(d));
            Mapped {
                open: Open::Bits,
                padding: match padding {
                    Some("pkcs1padding") => Some("pkcs1-v1_5"),
                    Some(p) if p.starts_with("oaep") => Some("oaep"),
                    _ => None,
                },
                hash,
                other_hash: named.is_some() && hash.is_none(),
                ..id("rsa", Role::AsymmetricEncryption)
            }
        }
        _ => Mapped::default(),
    }
}

/// A block cipher mode, or `None` for one this map does not know (the fact
/// keeps the name). A number is the feedback size (`CFB8`).
fn mode_name(mode: &str) -> Option<&'static str> {
    Some(match mode {
        "cbc" => "cbc",
        "ecb" => "ecb",
        "ctr" => "ctr",
        "gcm" => "gcm",
        "ccm" => "ccm",
        "cts" => "cts",
        "xts" => "xts",
        "ocb" => "ocb",
        "kw" => "kw",
        "kwp" => "kwp",
        "pcbc" => "pcbc",
        "cfb8" => "cfb8",
        "cfb" | "cfb128" => "cfb",
        "ofb" | "ofb128" => "ofb",
        _ => return None,
    })
}

/// `PBKDF2With<PRF>` or `PBEWith<digest or PRF>And<encryption>`, or `None`
/// when the name is neither.
fn password(l: &str) -> Option<Mapped> {
    if let Some(prf) = l.strip_prefix("pbkdf2with") {
        // Bouncy Castle and Android add how the password becomes bytes.
        let prf = prf.trim_end_matches("and8bit").trim_end_matches("andutf8");
        return Some(match prf_digest(prf) {
            Some(h) => Mapped {
                hash: Some(h),
                ..id("pbkdf2", Role::Kdf)
            },
            None => Mapped::default(),
        });
    }
    let rest = l.strip_prefix("pbewith")?;
    // `PBEWithHmacSHA256`, a Mac's name, states no cipher.
    let (d, enc) = rest.rsplit_once("and")?;
    // `PBEWithSHA1AndRC2_40`, `…AndAES_256/CBC/PKCS5Padding`.
    let enc = enc.split('/').next().unwrap_or(enc);
    let x = match enc {
        "des" => "des",
        "desede" | "tripledes" => "3des",
        "aes_128" => "aes-128",
        "aes_256" => "aes-256",
        "rc2" | "rc2_40" | "rc2_128" => "rc2",
        "rc4_40" | "rc4_128" => "rc4",
        _ => return Some(Mapped::default()),
    };
    let hash = prf_digest(d).or_else(|| digest(d));
    Some(Mapped {
        mode: (x != "rc4").then_some("cbc"),
        hash,
        other_hash: hash.is_none(),
        ..id(x, Role::SymmetricEncryption)
    })
}

/// `hmacsha256`, `hmac-sha256`, `hmac/sha256`: the digest.
fn prf_digest(l: &str) -> Option<&'static str> {
    let d = l.strip_prefix("hmac")?;
    digest(d.strip_prefix(['-', '/']).unwrap_or(d))
}

fn mac(l: &str) -> Mapped {
    let hmac = |h| Mapped {
        hash: Some(h),
        ..id("hmac", Role::Mac)
    };
    if let Some(h) = prf_digest(l)
        .or_else(|| l.strip_prefix("hmacpbe").and_then(digest))
        .or_else(|| l.strip_prefix("pbewith").and_then(prf_digest))
    {
        return hmac(h);
    }
    match l {
        "aescmac" => Mapped {
            id: Some("cmac"),
            role: Some(Role::Mac),
            ..Mapped::default()
        },
        "kmac128" => id("kmac128", Role::Mac),
        "kmac256" => id("kmac256", Role::Mac),
        _ => Mapped::default(),
    }
}

/// `<digest>with<encryption>[and<mgf>][in<format>]`, or a scheme's own name.
fn signature(l: &str) -> Mapped {
    if let Some((d, enc)) = l.split_once("with") {
        let enc = enc.strip_suffix("inp1363format").unwrap_or(enc);
        let (enc, pss) = match enc.strip_suffix("andmgf1") {
            Some(x) => (x, true),
            None => (enc.strip_suffix("/pss").unwrap_or(enc), enc.ends_with("/pss")),
        };
        let (x, open, padding) = match enc {
            "rsa" if pss => ("rsa", Open::Bits, Some("pss")),
            "rsa" | "rsaencryption" => ("rsa", Open::Bits, Some("pkcs1-v1_5")),
            "dsa" => ("dsa", Open::Bits, None),
            "ecdsa" => ("ecdsa", Open::Curve, None),
            _ => return Mapped::default(),
        };
        return Mapped {
            // `NONEwithRSA` signs bytes the caller hashed.
            hash: digest(d),
            other_hash: d != "none" && digest(d).is_none(),
            padding,
            open,
            ..id(x, Role::DigitalSignature)
        };
    }
    match l {
        "rsassa-pss" | "pss" => Mapped {
            open: Open::Bits,
            padding: Some("pss"),
            ..id("rsa", Role::DigitalSignature)
        },
        "dss" | "dsa" => Mapped {
            hash: Some("sha-1"),
            open: Open::Bits,
            ..id("dsa", Role::DigitalSignature)
        },
        "hss/lms" => id("hss", Role::DigitalSignature),
        _ => parameter_set(l)
            .filter(|m| m.role == Some(Role::DigitalSignature))
            .unwrap_or_default(),
    }
}

fn agreement(l: &str) -> Mapped {
    match l {
        "dh" | "diffiehellman" => Mapped {
            open: Open::Bits,
            ..id("dh", Role::KeyEstablishment)
        },
        "ecdh" => Mapped {
            open: Open::Curve,
            ..id("ecdh", Role::KeyEstablishment)
        },
        _ => parameter_set(l)
            .filter(|m| m.role == Some(Role::KeyEstablishment) && !m.id.is_some_and(|x| x.starts_with("ml-kem")))
            .unwrap_or_default(),
    }
}

/// A key type: `KeyPairGenerator`, `KeyFactory`, `AlgorithmParameterGenerator`.
fn key(l: &str) -> Mapped {
    match l {
        // An RSA key may sign or encrypt.
        "rsa" => Mapped {
            id: Some("rsa"),
            open: Open::Bits,
            ..Mapped::default()
        },
        "rsassa-pss" | "pss" => Mapped {
            open: Open::Bits,
            padding: Some("pss"),
            ..id("rsa", Role::DigitalSignature)
        },
        "dsa" => Mapped {
            open: Open::Bits,
            ..id("dsa", Role::DigitalSignature)
        },
        "dh" | "diffiehellman" => Mapped {
            open: Open::Bits,
            ..id("dh", Role::KeyEstablishment)
        },
        "ec" => Mapped {
            id: Some("ecdsa"),
            open: Open::EcKey,
            ..Mapped::default()
        },
        // Bouncy Castle names the use.
        "ecdsa" => Mapped {
            open: Open::Curve,
            ..id("ecdsa", Role::DigitalSignature)
        },
        "ecdh" => Mapped {
            open: Open::Curve,
            ..id("ecdh", Role::KeyEstablishment)
        },
        "hss/lms" => id("hss", Role::DigitalSignature),
        _ => parameter_set(l).unwrap_or_default(),
    }
}

/// A scheme whose name is, or stands for, a parameter set. Also what
/// `NamedParameterSpec` takes. `open` is [`Open::Set`] for a generic name.
pub(crate) fn parameter_set(l: &str) -> Option<Mapped> {
    let sig = Role::DigitalSignature;
    let ke = Role::KeyEstablishment;
    let generic = |x, role| Mapped {
        id: x,
        role: Some(role),
        open: Open::Set,
        ..Mapped::default()
    };
    Some(match l {
        "ed25519" => id("ed25519", sig),
        "ed448" => id("ed448", sig),
        "eddsa" => generic(None, sig),
        "x25519" => id("x25519", ke),
        "x448" => id("x448", ke),
        "xdh" => generic(None, ke),
        "ml-dsa" => generic(Some("ml-dsa"), sig),
        "ml-dsa-44" => id("ml-dsa-44", sig),
        "ml-dsa-65" => id("ml-dsa-65", sig),
        "ml-dsa-87" => id("ml-dsa-87", sig),
        "ml-kem" => generic(Some("ml-kem"), ke),
        "ml-kem-512" => id("ml-kem-512", ke),
        "ml-kem-768" => id("ml-kem-768", ke),
        "ml-kem-1024" => id("ml-kem-1024", ke),
        "slh-dsa" => generic(Some("slh-dsa"), sig),
        _ => {
            let known = fx_core::ALGORITHMS
                .iter()
                .find(|a| a.id == l && l.starts_with("slh-dsa-"))?;
            id(known.id, sig)
        }
    })
}

/// A curve as `ECGenParameterSpec` takes it: the registry suffix, or the
/// name in lower case for a curve without an id.
pub(crate) fn curve(name: &str) -> Result<&'static str, String> {
    let l = name.trim().to_ascii_lowercase();
    Ok(match l.as_str() {
        "secp256r1" | "nist p-256" | "x9.62 prime256v1" | "prime256v1" | "p-256" | "1.2.840.10045.3.1.7" => "p256",
        "secp384r1" | "nist p-384" | "p-384" | "1.3.132.0.34" => "p384",
        "secp521r1" | "nist p-521" | "p-521" | "1.3.132.0.35" => "p521",
        "secp256k1" | "1.3.132.0.10" => "secp256k1",
        "brainpoolp256r1" => "brainpoolp256r1",
        "brainpoolp384r1" => "brainpoolp384r1",
        "brainpoolp512r1" => "brainpoolp512r1",
        _ => return Err(l),
    })
}

/// The curve the JDK picks for a key size (`initialize(256)`).
pub(crate) fn curve_of_size(bits: u64) -> Option<&'static str> {
    match bits {
        256 => Some("p256"),
        384 => Some("p384"),
        521 => Some("p521"),
        _ => None,
    }
}

/// The registry id of a curve's use: `ecdsa-p256`.
pub(crate) fn curve_id(family: &'static str, suffix: &str) -> &'static str {
    fx_core::ALGORITHMS
        .iter()
        .map(|a| a.id)
        .find(|x| x.strip_prefix(family).and_then(|r| r.strip_prefix('-')) == Some(suffix))
        .unwrap_or(family)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[Names] = &[
        Names::Digest,
        Names::Cipher,
        Names::Signature,
        Names::Mac,
        Names::Agreement,
        Names::Kem,
        Names::Kdf,
        Names::SecretFactory,
        Names::SecretKey,
        Names::KeyPair,
        Names::Parameters,
        Names::KeyType,
    ];

    /// JDK 25's names (`KnownOIDs.java`, `jdk-25-ga`) and the standard names
    /// document's, by the class that takes them.
    const JDK: &[(Names, &str, Option<&str>, Option<&str>)] = &[
        (Names::Digest, "SHA", Some("sha-1"), None),
        (Names::Digest, "SHA-256", Some("sha-256"), None),
        (Names::Digest, "sha-512/256", Some("sha-512/256"), None),
        (Names::Digest, "SHAKE128-256", Some("shake128"), None),
        (Names::Digest, "BLAKE2B-512", Some("blake2b"), None),
        (Names::Digest, "BLAKE2B-", None, None),
        (Names::Digest, "MD2", None, None),
        (Names::Cipher, "AES", Some("aes"), None),
        (Names::Cipher, "AES_256/GCM/NoPadding", Some("aes-256"), None),
        (Names::Cipher, "AESWrap_128", Some("aes-128"), None),
        (Names::Cipher, "DESede/CBC/PKCS5Padding", Some("3des"), None),
        (Names::Cipher, "ARCFOUR", Some("rc4"), None),
        (Names::Cipher, "ChaCha20-Poly1305", Some("chacha20-poly1305"), None),
        (
            Names::Cipher,
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            Some("rsa"),
            Some("sha-256"),
        ),
        (Names::Cipher, "RSA/ECB/OAEPPadding", Some("rsa"), None),
        (Names::Cipher, "PBEWithMD5AndDES", Some("des"), Some("md5")),
        (
            Names::Cipher,
            "PBEWithHmacSHA256AndAES_128",
            Some("aes-128"),
            Some("sha-256"),
        ),
        (
            Names::Cipher,
            "PBEWithHmacSHA512/256AndAES_256",
            Some("aes-256"),
            Some("sha-512/256"),
        ),
        (Names::Cipher, "Camellia/CBC/PKCS5Padding", None, None),
        (Names::Signature, "SHA256withRSA", Some("rsa"), Some("sha-256")),
        (
            Names::Signature,
            "SHA256WithRSAEncryption",
            Some("rsa"),
            Some("sha-256"),
        ),
        (Names::Signature, "SHA256withRSAandMGF1", Some("rsa"), Some("sha-256")),
        (Names::Signature, "SHA512withRSA/PSS", Some("rsa"), Some("sha-512")),
        (Names::Signature, "SHA3-256withECDSA", Some("ecdsa"), Some("sha3-256")),
        (
            Names::Signature,
            "SHA256withECDSAinP1363Format",
            Some("ecdsa"),
            Some("sha-256"),
        ),
        (Names::Signature, "NONEwithRSA", Some("rsa"), None),
        (Names::Signature, "SHA1withDSA", Some("dsa"), Some("sha-1")),
        (Names::Signature, "RSASSA-PSS", Some("rsa"), None),
        (Names::Signature, "Ed25519", Some("ed25519"), None),
        (Names::Signature, "EdDSA", None, None),
        (Names::Signature, "ML-DSA", Some("ml-dsa"), None),
        (Names::Signature, "ML-DSA-65", Some("ml-dsa-65"), None),
        (Names::Signature, "HSS/LMS", Some("hss"), None),
        (Names::Signature, "X25519", None, None),
        (Names::Signature, "SHA256withSM2", None, None),
        (Names::Mac, "HmacSHA256", Some("hmac"), Some("sha-256")),
        (Names::Mac, "HMAC-SHA384", Some("hmac"), Some("sha-384")),
        (Names::Mac, "HmacSHA3-256", Some("hmac"), Some("sha3-256")),
        (Names::Mac, "HmacPBESHA256", Some("hmac"), Some("sha-256")),
        (Names::Mac, "PBEWithHmacSHA1", Some("hmac"), Some("sha-1")),
        (Names::Mac, "AESCMAC", Some("cmac"), None),
        (Names::Agreement, "DH", Some("dh"), None),
        (Names::Agreement, "ECDH", Some("ecdh"), None),
        (Names::Agreement, "X25519", Some("x25519"), None),
        (Names::Agreement, "XDH", None, None),
        (Names::Agreement, "ML-KEM-768", None, None),
        (Names::Kem, "ML-KEM-768", Some("ml-kem-768"), None),
        (Names::Kem, "DHKEM", None, None),
        (Names::Kdf, "HKDF-SHA384", Some("hkdf"), Some("sha-384")),
        (
            Names::SecretFactory,
            "PBKDF2WithHmacSHA512",
            Some("pbkdf2"),
            Some("sha-512"),
        ),
        (
            Names::SecretFactory,
            "PBKDF2WithHmacSHA1And8BIT",
            Some("pbkdf2"),
            Some("sha-1"),
        ),
        (Names::SecretFactory, "DESede", Some("3des"), None),
        (Names::SecretKey, "AES", Some("aes"), None),
        (Names::SecretKey, "HmacSHA256", Some("hmac"), Some("sha-256")),
        (Names::SecretKey, "RSA", None, None),
        (Names::KeyPair, "RSA", Some("rsa"), None),
        (Names::KeyPair, "EC", Some("ecdsa"), None),
        (Names::KeyPair, "DiffieHellman", Some("dh"), None),
        (Names::KeyPair, "ML-KEM-1024", Some("ml-kem-1024"), None),
        (Names::KeyPair, "SLH-DSA-SHA2-128s", Some("slh-dsa-sha2-128s"), None),
        (Names::KeyPair, "AES", None, None),
        (Names::KeyType, "rsa", Some("rsa"), None),
    ];

    #[test]
    fn jdk_names_map_to_the_registry() {
        for (names, name, want, hash) in JDK {
            let m = map(*names, name);
            assert_eq!((m.id, m.hash), (*want, *hash), "{names:?} {name}");
            // No case, as `Provider.getService` looks a name up.
            assert_eq!(m, map(*names, &name.to_uppercase()), "{name}");
            assert_eq!(m, map(*names, &name.to_lowercase()), "{name}");
        }
    }

    /// A registry id this map gives exists, and so does each digest.
    #[test]
    fn every_id_is_registered() {
        let known = |x: &str| fx_core::ALGORITHMS.iter().any(|a| a.id == x);
        for names in ALL {
            for (_, name, _, _) in JDK {
                let m = map(*names, name);
                assert!(m.id.is_none_or(known), "{names:?} {name}: {m:?}");
                assert!(m.hash.is_none_or(known), "{names:?} {name}: {m:?}");
            }
        }
        for family in ["ecdsa", "ecdh"] {
            for c in ["secp256r1", "NIST P-384", "secp521r1", "secp256k1", "brainpoolP256r1"] {
                let suffix = curve(c).expect("a registered curve");
                assert_eq!(curve_id(family, suffix), format!("{family}-{suffix}"));
            }
        }
        assert_eq!(curve("sect283k1"), Err("sect283k1".to_owned()));
    }

    #[test]
    fn modes_and_paddings() {
        let m = map(Names::Cipher, "AES/CBC/PKCS5Padding");
        assert_eq!((m.mode, m.default_mode, m.open), (Some("cbc"), false, Open::Aes));
        let m = map(Names::Cipher, "AES");
        assert_eq!((m.mode, m.default_mode), (None, true));
        // Stated, but not a mode this map knows: not the provider's default.
        let m = map(Names::Cipher, "AES/XYZ/NoPadding");
        assert_eq!((m.mode, m.default_mode), (None, false));
        assert_eq!(map(Names::Cipher, "RSA/ECB/PKCS1Padding").padding, Some("pkcs1-v1_5"));
        assert_eq!(map(Names::Cipher, "RSA/ECB/OAEPPadding").padding, Some("oaep"));
        assert_eq!(map(Names::Cipher, "RSA").padding, None);
        assert_eq!(map(Names::Signature, "SHA256withRSAandMGF1").padding, Some("pss"));
        assert_eq!(map(Names::Signature, "SHA256withRSA").padding, Some("pkcs1-v1_5"));
        // A secret key has no mode to default.
        assert!(!map(Names::SecretKey, "AES").default_mode);
    }
}
