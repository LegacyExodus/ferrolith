//! Java's crypto libraries beyond the JCA: Bouncy Castle's own classes and the
//! algorithm names of the JWT libraries. Tables only.
//!
//! Sources: `bcgit/bc-java` at `r1rv87` (its classes, by package); RFC 7518
//! §3.1, §4.1 and §5.1, RFC 8037, RFC 8812 §3.2 and RFC 9864 for JOSE names.

use crate::jca::{self, Mapped, Names, Open};
use fx_core::Role;

pub(crate) const CASTLE: &str = "bouncycastle";

/// What decides the algorithm besides the class.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Takes {
    /// Nothing.
    #[default]
    Nothing,
    /// A number, or this one when there is none: the output size.
    Number(u64, fn(u64) -> Option<&'static str>),
    /// `Argon2Parameters.ARGON2_id`, or `ARGON2_i`.
    Argon2,
    /// A signature's name, as `Signature.getInstance` takes it.
    Signature,
    /// The cipher or the signer it is built around, first.
    Inner,
    /// The generator's one `init` sizes it.
    Init,
}

/// A class of Bouncy Castle.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Class {
    /// What it is; with [`Takes::Inner`], what it adds.
    pub(crate) says: Mapped,
    pub(crate) takes: Takes,
    /// The argument that is a digest, and the one used without it.
    pub(crate) digest: Option<(usize, Option<&'static str>)>,
    /// A block cipher: its mode is another class's.
    pub(crate) block: bool,
    /// It feeds blocks on as they are: ECB, unless a mode is inside.
    pub(crate) buffer: bool,
    /// A mode this map has no name for.
    pub(crate) other_mode: bool,
}

const PACKAGES: &[&str] = &[
    "agreement.kdf",
    "agreement",
    "digests",
    "encodings",
    "engines",
    "generators",
    "kems",
    "macs",
    "modes",
    "paddings",
    "params",
    "signers",
];
/// Where the post-quantum classes were before `r1rv84`.
const OLD_PACKAGES: &[&str] = &["mlkem", "mldsa", "slhdsa", "lms", "xmss"];

/// The package of `full`, without what they share, and the class.
fn split(full: &str) -> Option<(&str, &str)> {
    let path = full.strip_prefix("org.bouncycastle.")?;
    if let Some(rest) = path.strip_prefix("operator.") {
        return rest.split_once('.');
    }
    if let Some(rest) = path.strip_prefix("pqc.crypto.") {
        return rest.split_once('.').filter(|(p, _)| OLD_PACKAGES.contains(p));
    }
    let rest = path.strip_prefix("crypto.")?;
    PACKAGES
        .iter()
        .find_map(|p| Some((*p, rest.strip_prefix(p)?.strip_prefix('.')?)))
        .or(Some(("", rest)))
}

/// The class made by `new`, or by its `newInstance`, and its name.
pub(crate) fn class(full: &str) -> Option<(Class, String)> {
    let (package, name) = split(full)?;
    let class = match package {
        "digests" => digest(name)?,
        "engines" => engine(name)?,
        "modes" | "paddings" | "encodings" | "" => around(name)?,
        "macs" => mac(name)?,
        "generators" | "agreement.kdf" => generator(name)?,
        "agreement" => agreement(name)?,
        "signers" => signer(name)?,
        "kems" => kem(name)?,
        "params" if name == "Argon2Parameters.Builder" => Class {
            takes: Takes::Argon2,
            says: role(Role::Kdf),
            ..Class::default()
        },
        "jcajce" if name == "JcaContentSignerBuilder" => Class {
            takes: Takes::Signature,
            says: role(Role::DigitalSignature),
            ..Class::default()
        },
        "bc" => content_signer(name)?,
        // `pqc.crypto`
        _ => generator(name).or_else(|| signer(name)).or_else(|| kem(name))?,
    };
    Some((class, name.to_owned()))
}

/// The class whose static `method` does the work, and its name.
pub(crate) fn call(full: &str, method: &str) -> Option<(Class, String)> {
    let (package, name) = split(full)?;
    let says = match (package, name, method) {
        ("generators", "SCrypt", "generate") => id("scrypt", Role::Kdf),
        ("generators", "BCrypt", "generate")
        | ("generators", "OpenBSDBCrypt", "generate" | "checkPassword" | "doCheckPassword") => id("bcrypt", Role::Kdf),
        ("", "util.DigestFactory", _) => {
            let l = method.strip_prefix("create")?.to_ascii_lowercase();
            // `createSHA3_256`, `createSHA512_256`.
            let l = l.replace('_', if l.starts_with("sha3") { "-" } else { "/" });
            let says = Mapped {
                id: jca::digest(&l),
                role: Some(Role::Hash),
                ..Mapped::default()
            };
            return Some((plain(says), method.to_owned()));
        }
        _ => return None,
    };
    Some((plain(says), name.to_owned()))
}

fn plain(says: Mapped) -> Class {
    Class {
        says,
        ..Class::default()
    }
}

fn id(id: &'static str, role: Role) -> Mapped {
    Mapped {
        id: Some(id),
        role: Some(role),
        ..Mapped::default()
    }
}

fn role(role: Role) -> Mapped {
    Mapped {
        role: Some(role),
        ..Mapped::default()
    }
}

fn digest(name: &str) -> Option<Class> {
    let hash = |x| plain(id(x, Role::Hash));
    let number = |default, f| Class {
        takes: Takes::Number(default, f),
        ..plain(role(Role::Hash))
    };
    Some(match name {
        "MD4Digest" => hash("md4"),
        "MD5Digest" => hash("md5"),
        "SHA1Digest" => hash("sha-1"),
        "SHA224Digest" => hash("sha-224"),
        "SHA256Digest" => hash("sha-256"),
        "SHA384Digest" => hash("sha-384"),
        "SHA512Digest" => hash("sha-512"),
        "RIPEMD160Digest" => hash("ripemd-160"),
        "Blake2bDigest" => hash("blake2b"),
        "Blake2sDigest" => hash("blake2s"),
        "Blake3Digest" => hash("blake3"),
        "SHA512tDigest" => number(0, |n| match n {
            224 => Some("sha-512/224"),
            256 => Some("sha-512/256"),
            _ => None,
        }),
        "SHA3Digest" => number(256, |n| match n {
            224 => Some("sha3-224"),
            256 => Some("sha3-256"),
            384 => Some("sha3-384"),
            512 => Some("sha3-512"),
            _ => None,
        }),
        "SHAKEDigest" => number(128, |n| match n {
            128 => Some("shake128"),
            256 => Some("shake256"),
            _ => None,
        }),
        _ if name.ends_with("Digest") => plain(role(Role::Hash)),
        _ => return None,
    })
}

fn engine(name: &str) -> Option<Class> {
    let sym = Role::SymmetricEncryption;
    let block = |x, open| Class {
        block: true,
        ..plain(Mapped { open, ..id(x, sym) })
    };
    let wrap = |x, mode, open| {
        plain(Mapped {
            mode: Some(mode),
            open,
            ..id(x, sym)
        })
    };
    let around = |mode| Class {
        takes: Takes::Inner,
        ..plain(Mapped {
            mode: Some(mode),
            ..role(sym)
        })
    };
    Some(match name {
        "AESEngine" | "AESFastEngine" | "AESLightEngine" => block("aes", Open::Aes),
        "DESEngine" => block("des", Open::Nothing),
        "DESedeEngine" => block("3des", Open::Nothing),
        "BlowfishEngine" => block("blowfish", Open::Nothing),
        "RC2Engine" => block("rc2", Open::Nothing),
        "RC4Engine" => plain(id("rc4", sym)),
        "ChaChaEngine" | "ChaCha7539Engine" => plain(id("chacha20", sym)),
        "AESWrapEngine" => wrap("aes", "kw", Open::Aes),
        "AESWrapPadEngine" => wrap("aes", "kwp", Open::Aes),
        "DESedeWrapEngine" => wrap("3des", "kw", Open::Nothing),
        "RC2WrapEngine" => wrap("rc2", "kw", Open::Nothing),
        "RFC3394WrapEngine" => around("kw"),
        "RFC5649WrapEngine" => around("kwp"),
        "NullEngine" => plain(id("null-cipher", sym)),
        // It may encrypt or sign.
        "RSAEngine" | "RSABlindedEngine" | "RSABlindingEngine" => plain(Mapped {
            id: Some("rsa"),
            open: Open::Bits,
            ..Mapped::default()
        }),
        _ if name.ends_with("Engine") => Class::default(),
        _ => return None,
    })
}

/// A mode, a padding or a buffer around a cipher.
fn around(name: &str) -> Option<Class> {
    let sym = Role::SymmetricEncryption;
    let class = |says| Class {
        takes: Takes::Inner,
        ..plain(says)
    };
    let mode = |m| {
        class(Mapped {
            mode: Some(m),
            ..role(sym)
        })
    };
    Some(match name {
        "CBCBlockCipher" => mode("cbc"),
        "CCMBlockCipher" => mode("ccm"),
        "CFBBlockCipher" => mode("cfb"),
        "EAXBlockCipher" => mode("eax"),
        "GCMBlockCipher" => mode("gcm"),
        "GCMSIVBlockCipher" => mode("gcm-siv"),
        "OCBBlockCipher" => mode("ocb"),
        "OFBBlockCipher" => mode("ofb"),
        "SICBlockCipher" => mode("ctr"),
        "CTSBlockCipher" | "NISTCTSBlockCipher" | "OldCTSBlockCipher" => mode("cts"),
        "ChaCha20Poly1305" => plain(Mapped {
            mode: Some("aead"),
            ..id("chacha20-poly1305", sym)
        }),
        "XChaCha20Poly1305" => plain(role(sym)),
        "BufferedBlockCipher" | "DefaultBufferedBlockCipher" | "PaddedBufferedBlockCipher" | "PaddedBlockCipher" => {
            Class {
                buffer: true,
                ..class(role(sym))
            }
        }
        "OAEPEncoding" => Class {
            digest: Some((1, Some("sha-1"))),
            ..class(Mapped {
                padding: Some("oaep"),
                ..role(Role::AsymmetricEncryption)
            })
        },
        // It encrypts with a public key and signs with a private one.
        "PKCS1Encoding" => class(Mapped {
            padding: Some("pkcs1-v1_5"),
            ..Mapped::default()
        }),
        "ISO9796d1Encoding" => class(Mapped::default()),
        _ if name.ends_with("BlockCipher") => Class {
            other_mode: true,
            ..class(role(sym))
        },
        _ => return None,
    })
}

fn mac(name: &str) -> Option<Class> {
    let m = Role::Mac;
    let inner = |says| Class {
        takes: Takes::Inner,
        ..plain(says)
    };
    Some(match name {
        "HMac" | "OldHMac" => Class {
            digest: Some((0, None)),
            ..plain(id("hmac", m))
        },
        "CMac" | "CMacWithIV" => inner(id("cmac", m)),
        "Poly1305" => plain(id("poly1305", m)),
        "KMAC" => Class {
            takes: Takes::Number(0, |n| match n {
                128 => Some("kmac128"),
                256 => Some("kmac256"),
                _ => None,
            }),
            ..plain(role(m))
        },
        _ if name.ends_with("Mac") || name.starts_with("SipHash") => plain(role(m)),
        _ => return None,
    })
}

/// A key pair generator, by the name the JCA has for its keys.
fn key_pair(jca_name: &str) -> Class {
    Class {
        takes: Takes::Init,
        ..plain(jca::map(Names::KeyPair, jca_name))
    }
}

fn generator(name: &str) -> Option<Class> {
    let kdf = Role::Kdf;
    if let Some(keys) = name.strip_suffix("KeyPairGenerator") {
        return Some(match keys {
            "RSA" => key_pair("rsa"),
            "DSA" => key_pair("dsa"),
            "DH" | "DHBasic" => key_pair("dh"),
            "EC" => key_pair("ec"),
            "Ed25519" => key_pair("ed25519"),
            "Ed448" => key_pair("ed448"),
            "X25519" => key_pair("x25519"),
            "X448" => key_pair("x448"),
            "MLKEM" => key_pair("ml-kem"),
            "MLDSA" => key_pair("ml-dsa"),
            "SLHDSA" => key_pair("slh-dsa"),
            "HSS" => plain(id("hss", Role::DigitalSignature)),
            "LMS" => plain(id("lms", Role::DigitalSignature)),
            "XMSS" => plain(id("xmss", Role::DigitalSignature)),
            "XMSSMT" => plain(id("xmss-mt", Role::DigitalSignature)),
            _ => Class::default(),
        });
    }
    let with_digest = |says, default| Class {
        digest: Some((0, default)),
        ..plain(says)
    };
    Some(match name {
        "PKCS5S2ParametersGenerator" => with_digest(id("pbkdf2", kdf), Some("sha-1")),
        "HKDFBytesGenerator" => with_digest(id("hkdf", kdf), None),
        "PKCS5S1ParametersGenerator"
        | "PKCS12ParametersGenerator"
        | "KDF1BytesGenerator"
        | "KDF2BytesGenerator"
        | "ConcatenationKDFGenerator" => with_digest(role(kdf), None),
        "OpenSSLPBEParametersGenerator" => with_digest(role(kdf), Some("md5")),
        _ => return None,
    })
}

fn agreement(name: &str) -> Option<Class> {
    let ke = Role::KeyEstablishment;
    Some(plain(match name {
        "X25519Agreement" => id("x25519", ke),
        "X448Agreement" => id("x448", ke),
        "DHAgreement" | "DHBasicAgreement" => Mapped {
            open: Open::Bits,
            ..id("dh", ke)
        },
        "ECDHBasicAgreement" | "ECDHCBasicAgreement" | "ECDHRawAgreement" | "ECDHCRawAgreement" => Mapped {
            open: Open::Curve,
            ..id("ecdh", ke)
        },
        _ if name.ends_with("Agreement") => role(ke),
        _ => return None,
    }))
}

fn signer(name: &str) -> Option<Class> {
    let sig = Role::DigitalSignature;
    let rsa = |padding| Mapped {
        padding,
        open: Open::Bits,
        ..id("rsa", sig)
    };
    let around = |says| Class {
        takes: Takes::Inner,
        digest: Some((1, None)),
        ..plain(says)
    };
    Some(match name {
        "RSADigestSigner" => Class {
            digest: Some((0, None)),
            ..plain(rsa(Some("pkcs1-v1_5")))
        },
        "PSSSigner" => around(Mapped {
            padding: Some("pss"),
            ..role(sig)
        }),
        "DSADigestSigner" | "GenericSigner" | "ISO9796d2Signer" | "ISO9796d2PSSSigner" | "X931Signer" => {
            around(role(sig))
        }
        "ECDSASigner" => plain(Mapped {
            open: Open::Curve,
            ..id("ecdsa", sig)
        }),
        "DSASigner" => plain(Mapped {
            open: Open::Bits,
            ..id("dsa", sig)
        }),
        "Ed25519Signer" | "Ed25519ctxSigner" | "Ed25519phSigner" => plain(id("ed25519", sig)),
        "Ed448Signer" | "Ed448phSigner" => plain(id("ed448", sig)),
        "MLDSASigner" | "HashMLDSASigner" => plain(id("ml-dsa", sig)),
        "SLHDSASigner" | "HashSLHDSASigner" => plain(id("slh-dsa", sig)),
        "HSSSigner" => plain(id("hss", sig)),
        "LMSSigner" => plain(id("lms", sig)),
        "XMSSSigner" => plain(id("xmss", sig)),
        "XMSSMTSigner" => plain(id("xmss-mt", sig)),
        _ if name.ends_with("Signer") => plain(role(sig)),
        _ => return None,
    })
}

fn kem(name: &str) -> Option<Class> {
    let ke = Role::KeyEstablishment;
    Some(plain(match name {
        "MLKEMGenerator" | "MLKEMExtractor" => id("ml-kem", ke),
        "RSAKEMGenerator" | "RSAKEMExtractor" => Mapped {
            open: Open::Bits,
            ..id("rsa", ke)
        },
        _ if name.ends_with("Generator") || name.ends_with("Extractor") => role(ke),
        _ => return None,
    }))
}

/// `operator.bc`: the digest comes as an identifier, not read here.
fn content_signer(name: &str) -> Option<Class> {
    let sig = Role::DigitalSignature;
    let with = |x, open| {
        plain(Mapped {
            open,
            other_hash: true,
            ..id(x, sig)
        })
    };
    Some(match name {
        "BcRSAContentSignerBuilder" => with("rsa", Open::Bits),
        "BcDSAContentSignerBuilder" => with("dsa", Open::Bits),
        "BcECContentSignerBuilder" => with("ecdsa", Open::Curve),
        "BcHssLmsContentSignerBuilder" => plain(id("hss", sig)),
        "BcEdECContentSignerBuilder" => plain(role(sig)),
        _ => return None,
    })
}

/// Where the JWT libraries keep their algorithms: the class and its library.
const JOSE: &[(&str, &str)] = &[
    ("io.jsonwebtoken.SignatureAlgorithm", "jjwt"),
    ("io.jsonwebtoken.Jwts.SIG", "jjwt"),
    ("io.jsonwebtoken.Jwts.ENC", "jjwt"),
    ("io.jsonwebtoken.Jwts.KEY", "jjwt"),
    ("com.nimbusds.jose.JWSAlgorithm", "nimbus-jose-jwt"),
    ("com.nimbusds.jose.JWEAlgorithm", "nimbus-jose-jwt"),
    ("com.nimbusds.jose.EncryptionMethod", "nimbus-jose-jwt"),
    (
        "org.springframework.security.oauth2.jose.jws.SignatureAlgorithm",
        "spring-security",
    ),
    (
        "org.springframework.security.oauth2.jose.jws.MacAlgorithm",
        "spring-security",
    ),
];

/// A class whose constants name JOSE algorithms: its library.
pub(crate) fn jose_class(full: &str) -> Option<&'static str> {
    JOSE.iter().find(|(c, _)| *c == full).map(|(_, p)| *p)
}

/// Auth0's `Algorithm`, whose methods make them.
pub(crate) fn auth0_class(full: &str) -> Option<&'static str> {
    (full == "com.auth0.jwt.algorithms.Algorithm").then_some("java-jwt")
}

/// What a constant of these classes says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Jose {
    Is(Mapped),
    /// `none` and `dir` name no algorithm.
    Nothing,
    /// A name the map does not know.
    Other,
}

/// A JOSE algorithm by the name its constant has: `-` and `+` as `_`.
pub(crate) fn jose(constant: &str) -> Jose {
    let l = constant.to_ascii_lowercase().replace('_', "-");
    let sha = |bits: &str| match bits {
        "256" => Some("sha-256"),
        "384" => Some("sha-384"),
        "512" => Some("sha-512"),
        _ => None,
    };
    let aes = |bits: &str| match bits {
        "128" => Some("aes-128"),
        "192" => Some("aes-192"),
        "256" => Some("aes-256"),
        _ => None,
    };
    let sig = Role::DigitalSignature;
    let rsa = |padding, hash, r| Mapped {
        padding: Some(padding),
        hash,
        open: Open::Bits,
        ..id("rsa", r)
    };
    let cipher = |x, mode| Mapped {
        mode: Some(mode),
        ..id(x, Role::SymmetricEncryption)
    };
    let enc = Role::AsymmetricEncryption;
    Jose::Is(match l.as_str() {
        "none" | "dir" => return Jose::Nothing,
        "hs256" | "hs384" | "hs512" | "hmac256" | "hmac384" | "hmac512" => Mapped {
            hash: sha(l.trim_start_matches(|c: char| !c.is_ascii_digit())),
            ..id("hmac", Role::Mac)
        },
        "rs256" | "rs384" | "rs512" | "rsa256" | "rsa384" | "rsa512" => rsa(
            "pkcs1-v1_5",
            sha(l.trim_start_matches(|c: char| !c.is_ascii_digit())),
            sig,
        ),
        "ps256" | "ps384" | "ps512" => rsa("pss", l.strip_prefix("ps").and_then(sha), sig),
        "es256" | "ecdsa256" => Mapped {
            hash: Some("sha-256"),
            ..id("ecdsa-p256", sig)
        },
        "es384" | "ecdsa384" => Mapped {
            hash: Some("sha-384"),
            ..id("ecdsa-p384", sig)
        },
        "es512" | "ecdsa512" => Mapped {
            hash: Some("sha-512"),
            ..id("ecdsa-p521", sig)
        },
        "es256k" | "ecdsa256k" => Mapped {
            hash: Some("sha-256"),
            ..id("ecdsa-secp256k1", sig)
        },
        "rsa1-5" => rsa("pkcs1-v1_5", None, enc),
        "rsa-oaep" => rsa("oaep", Some("sha-1"), enc),
        "rsa-oaep-256" | "rsa-oaep-384" | "rsa-oaep-512" => rsa("oaep", l.strip_prefix("rsa-oaep-").and_then(sha), enc),
        "ecdh-es" | "ecdh-es-a128kw" | "ecdh-es-a192kw" | "ecdh-es-a256kw" => Mapped {
            open: Open::Curve,
            ..id("ecdh", Role::KeyEstablishment)
        },
        "pbes2-hs256-a128kw" | "pbes2-hs384-a192kw" | "pbes2-hs512-a256kw" => Mapped {
            hash: l.get(8..11).and_then(sha),
            ..id("pbkdf2", Role::Kdf)
        },
        "a128cbc-hs256" | "a192cbc-hs384" | "a256cbc-hs512" => match l.get(1..4).and_then(aes) {
            Some(x) => Mapped {
                hash: l.get(10..).and_then(sha),
                ..cipher(x, "cbc")
            },
            None => return Jose::Other,
        },
        _ => {
            let key = l.strip_prefix('a').and_then(|r| Some((aes(r.get(..3)?)?, r.get(3..)?)));
            match key {
                Some((x, "gcm" | "gcmkw")) => cipher(x, "gcm"),
                Some((x, "kw")) => cipher(x, "kw"),
                _ => match jca::parameter_set(&l) {
                    Some(m) => m,
                    None => return Jose::Other,
                },
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(m: &Mapped, what: &str) {
        let Some(x) = m.id else { return };
        let a = fx_core::ALGORITHMS
            .iter()
            .find(|a| a.id == x)
            .unwrap_or_else(|| panic!("{what}: {x} is not registered"));
        if let Some(r) = m.role {
            assert!(a.roles.contains(&r), "{what}: {x} is not used as {r:?}");
        }
    }

    /// Each class: its full name and what it is.
    const CLASSES: &[(&str, Option<&str>)] = &[
        ("crypto.digests.MD4Digest", Some("md4")),
        ("crypto.digests.MD5Digest", Some("md5")),
        ("crypto.digests.SHA1Digest", Some("sha-1")),
        ("crypto.digests.SHA224Digest", Some("sha-224")),
        ("crypto.digests.SHA256Digest", Some("sha-256")),
        ("crypto.digests.SHA384Digest", Some("sha-384")),
        ("crypto.digests.SHA512Digest", Some("sha-512")),
        ("crypto.digests.RIPEMD160Digest", Some("ripemd-160")),
        ("crypto.digests.Blake2bDigest", Some("blake2b")),
        ("crypto.digests.Blake2sDigest", Some("blake2s")),
        ("crypto.digests.Blake3Digest", Some("blake3")),
        ("crypto.digests.TigerDigest", None),
        ("crypto.engines.AESEngine", Some("aes")),
        ("crypto.engines.AESFastEngine", Some("aes")),
        ("crypto.engines.AESLightEngine", Some("aes")),
        ("crypto.engines.DESEngine", Some("des")),
        ("crypto.engines.DESedeEngine", Some("3des")),
        ("crypto.engines.BlowfishEngine", Some("blowfish")),
        ("crypto.engines.RC2Engine", Some("rc2")),
        ("crypto.engines.RC4Engine", Some("rc4")),
        ("crypto.engines.ChaChaEngine", Some("chacha20")),
        ("crypto.engines.ChaCha7539Engine", Some("chacha20")),
        ("crypto.engines.AESWrapEngine", Some("aes")),
        ("crypto.engines.AESWrapPadEngine", Some("aes")),
        ("crypto.engines.DESedeWrapEngine", Some("3des")),
        ("crypto.engines.RC2WrapEngine", Some("rc2")),
        ("crypto.engines.NullEngine", Some("null-cipher")),
        ("crypto.engines.RSAEngine", Some("rsa")),
        ("crypto.engines.RSABlindedEngine", Some("rsa")),
        ("crypto.engines.TwofishEngine", None),
        ("crypto.modes.ChaCha20Poly1305", Some("chacha20-poly1305")),
        ("crypto.macs.HMac", Some("hmac")),
        ("crypto.macs.CMac", Some("cmac")),
        ("crypto.macs.Poly1305", Some("poly1305")),
        ("crypto.macs.SipHash", None),
        ("crypto.generators.PKCS5S2ParametersGenerator", Some("pbkdf2")),
        ("crypto.generators.HKDFBytesGenerator", Some("hkdf")),
        ("crypto.generators.PKCS12ParametersGenerator", None),
        ("crypto.generators.RSAKeyPairGenerator", Some("rsa")),
        ("crypto.generators.DSAKeyPairGenerator", Some("dsa")),
        ("crypto.generators.DHKeyPairGenerator", Some("dh")),
        ("crypto.generators.ECKeyPairGenerator", Some("ecdsa")),
        ("crypto.generators.Ed25519KeyPairGenerator", Some("ed25519")),
        ("crypto.generators.Ed448KeyPairGenerator", Some("ed448")),
        ("crypto.generators.X25519KeyPairGenerator", Some("x25519")),
        ("crypto.generators.X448KeyPairGenerator", Some("x448")),
        ("crypto.generators.MLKEMKeyPairGenerator", Some("ml-kem")),
        ("crypto.generators.MLDSAKeyPairGenerator", Some("ml-dsa")),
        ("crypto.generators.SLHDSAKeyPairGenerator", Some("slh-dsa")),
        ("crypto.generators.HSSKeyPairGenerator", Some("hss")),
        ("crypto.generators.LMSKeyPairGenerator", Some("lms")),
        ("crypto.generators.XMSSKeyPairGenerator", Some("xmss")),
        ("crypto.generators.XMSSMTKeyPairGenerator", Some("xmss-mt")),
        ("pqc.crypto.mlkem.MLKEMKeyPairGenerator", Some("ml-kem")),
        ("pqc.crypto.mlkem.MLKEMExtractor", Some("ml-kem")),
        ("pqc.crypto.mldsa.MLDSASigner", Some("ml-dsa")),
        ("crypto.agreement.X25519Agreement", Some("x25519")),
        ("crypto.agreement.X448Agreement", Some("x448")),
        ("crypto.agreement.DHBasicAgreement", Some("dh")),
        ("crypto.agreement.ECDHBasicAgreement", Some("ecdh")),
        ("crypto.agreement.ECDHCBasicAgreement", Some("ecdh")),
        ("crypto.agreement.ECMQVBasicAgreement", None),
        ("crypto.signers.RSADigestSigner", Some("rsa")),
        ("crypto.signers.ECDSASigner", Some("ecdsa")),
        ("crypto.signers.DSASigner", Some("dsa")),
        ("crypto.signers.Ed25519Signer", Some("ed25519")),
        ("crypto.signers.Ed25519phSigner", Some("ed25519")),
        ("crypto.signers.Ed448Signer", Some("ed448")),
        ("crypto.signers.MLDSASigner", Some("ml-dsa")),
        ("crypto.signers.SLHDSASigner", Some("slh-dsa")),
        ("crypto.signers.HSSSigner", Some("hss")),
        ("crypto.signers.LMSSigner", Some("lms")),
        ("crypto.signers.XMSSSigner", Some("xmss")),
        ("crypto.signers.XMSSMTSigner", Some("xmss-mt")),
        ("crypto.signers.SM2Signer", None),
        ("crypto.kems.MLKEMGenerator", Some("ml-kem")),
        ("crypto.kems.RSAKEMGenerator", Some("rsa")),
        ("crypto.kems.ECIESKEMGenerator", None),
        ("operator.bc.BcRSAContentSignerBuilder", Some("rsa")),
        ("operator.bc.BcDSAContentSignerBuilder", Some("dsa")),
        ("operator.bc.BcECContentSignerBuilder", Some("ecdsa")),
        ("operator.bc.BcHssLmsContentSignerBuilder", Some("hss")),
    ];

    #[test]
    fn classes_are_known_and_registered() {
        for (name, want) in CLASSES {
            let full = format!("org.bouncycastle.{name}");
            let (c, simple) = class(&full).unwrap_or_else(|| panic!("{name} is not read"));
            assert_eq!(c.says.id, *want, "{name}");
            assert!(full.ends_with(&simple), "{name}");
            check(&c.says, name);
        }
    }

    #[test]
    fn helpers_are_not_uses() {
        for name in [
            "org.bouncycastle.crypto.signers.StandardDSAEncoding",
            "org.bouncycastle.crypto.digests.XofUtils",
            "org.bouncycastle.crypto.generators.MGF1BytesGenerator",
            "org.bouncycastle.crypto.params.KeyParameter",
            "org.bouncycastle.asn1.x509.KeyUsage",
            "org.bouncycastle.pqc.crypto.util.PrivateKeyFactory",
            "com.acme.crypto.digests.MD5Digest",
        ] {
            assert!(class(name).is_none(), "{name}");
        }
    }

    #[test]
    fn numbers_pick_the_digest() {
        for (name, n, want) in [
            ("digests.SHA3Digest", 224, Some("sha3-224")),
            ("digests.SHA3Digest", 256, Some("sha3-256")),
            ("digests.SHA3Digest", 384, Some("sha3-384")),
            ("digests.SHA3Digest", 512, Some("sha3-512")),
            ("digests.SHA3Digest", 128, None),
            ("digests.SHAKEDigest", 128, Some("shake128")),
            ("digests.SHAKEDigest", 256, Some("shake256")),
            ("digests.SHA512tDigest", 224, Some("sha-512/224")),
            ("digests.SHA512tDigest", 256, Some("sha-512/256")),
            ("macs.KMAC", 128, Some("kmac128")),
            ("macs.KMAC", 256, Some("kmac256")),
        ] {
            let (c, _) = class(&format!("org.bouncycastle.crypto.{name}")).expect("a class");
            let Takes::Number(_, f) = c.takes else {
                panic!("{name} takes no number")
            };
            assert_eq!(f(n), want, "{name} {n}");
            check(&Mapped { id: f(n), ..c.says }, name);
        }
    }

    #[test]
    fn modes_and_paddings() {
        for (name, mode, padding) in [
            ("modes.CBCBlockCipher", Some("cbc"), None),
            ("modes.CCMBlockCipher", Some("ccm"), None),
            ("modes.CFBBlockCipher", Some("cfb"), None),
            ("modes.EAXBlockCipher", Some("eax"), None),
            ("modes.GCMBlockCipher", Some("gcm"), None),
            ("modes.GCMSIVBlockCipher", Some("gcm-siv"), None),
            ("modes.OCBBlockCipher", Some("ocb"), None),
            ("modes.OFBBlockCipher", Some("ofb"), None),
            ("modes.SICBlockCipher", Some("ctr"), None),
            ("modes.NISTCTSBlockCipher", Some("cts"), None),
            ("engines.RFC3394WrapEngine", Some("kw"), None),
            ("engines.RFC5649WrapEngine", Some("kwp"), None),
            ("encodings.OAEPEncoding", None, Some("oaep")),
            ("encodings.PKCS1Encoding", None, Some("pkcs1-v1_5")),
            ("signers.PSSSigner", None, Some("pss")),
        ] {
            let (c, _) = class(&format!("org.bouncycastle.crypto.{name}")).expect("a class");
            assert!(matches!(c.takes, Takes::Inner), "{name}");
            assert_eq!((c.says.mode, c.says.padding), (mode, padding), "{name}");
        }
        let kgcm = class("org.bouncycastle.crypto.modes.KGCMBlockCipher").expect("a class");
        assert!(kgcm.0.other_mode);
        for buffer in ["BufferedBlockCipher", "paddings.PaddedBufferedBlockCipher"] {
            assert!(
                class(&format!("org.bouncycastle.crypto.{buffer}"))
                    .expect("a class")
                    .0
                    .buffer
            );
        }
    }

    #[test]
    fn static_calls() {
        let id = |c: &str, m: &str| call(&format!("org.bouncycastle.crypto.{c}"), m).map(|(c, _)| c.says.id);
        assert_eq!(id("generators.SCrypt", "generate"), Some(Some("scrypt")));
        assert_eq!(id("generators.BCrypt", "generate"), Some(Some("bcrypt")));
        assert_eq!(id("generators.OpenBSDBCrypt", "checkPassword"), Some(Some("bcrypt")));
        assert_eq!(id("util.DigestFactory", "createSHA3_512"), Some(Some("sha3-512")));
        assert_eq!(id("util.DigestFactory", "createSHA512_256"), Some(Some("sha-512/256")));
        assert_eq!(id("util.DigestFactory", "cloneDigest"), None);
        assert_eq!(id("generators.SCrypt", "toString"), None);
    }

    #[test]
    fn jose_names() {
        for (name, want, hash) in [
            ("HS256", "hmac", Some("sha-256")),
            ("HS384", "hmac", Some("sha-384")),
            ("HMAC512", "hmac", Some("sha-512")),
            ("RS256", "rsa", Some("sha-256")),
            ("RSA384", "rsa", Some("sha-384")),
            ("PS512", "rsa", Some("sha-512")),
            ("ES256", "ecdsa-p256", Some("sha-256")),
            ("ES384", "ecdsa-p384", Some("sha-384")),
            ("ES512", "ecdsa-p521", Some("sha-512")),
            ("ECDSA512", "ecdsa-p521", Some("sha-512")),
            ("ES256K", "ecdsa-secp256k1", Some("sha-256")),
            ("Ed25519", "ed25519", None),
            ("Ed448", "ed448", None),
            ("ML_DSA_87", "ml-dsa-87", None),
            ("RSA1_5", "rsa", None),
            ("RSA_OAEP", "rsa", Some("sha-1")),
            ("RSA_OAEP_512", "rsa", Some("sha-512")),
            ("ECDH_ES", "ecdh", None),
            ("ECDH_ES_A256KW", "ecdh", None),
            ("PBES2_HS512_A256KW", "pbkdf2", Some("sha-512")),
            ("A128CBC_HS256", "aes-128", Some("sha-256")),
            ("A256CBC_HS512", "aes-256", Some("sha-512")),
            ("A192GCM", "aes-192", None),
            ("A256GCMKW", "aes-256", None),
            ("A128KW", "aes-128", None),
        ] {
            let Jose::Is(m) = jose(name) else {
                panic!("{name} is not known")
            };
            assert_eq!((m.id, m.hash), (Some(want), hash), "{name}");
            check(&m, name);
        }
        assert_eq!(jose("NONE"), Jose::Nothing);
        assert_eq!(jose("DIR"), Jose::Nothing);
        assert_eq!(jose("XC20P"), Jose::Other);
        assert_eq!(jose("A128"), Jose::Other);
    }
}
