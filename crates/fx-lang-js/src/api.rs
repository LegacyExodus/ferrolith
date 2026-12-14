//! The API map (ADR-0012 decision 3: a language is a parser, a node-kind map
//! and an API map). Tables only: which function takes which algorithm in
//! which argument, and how a name as written maps to a registry id.
//!
//! Sources, at the versions read:
//! - Node.js `crypto` documentation, v24 (`doc/api/crypto.md`): function
//!   signatures, key types for `generateKeyPair`, `getDiffieHellman` groups.
//! - OpenSSL 3 names, which Node passes through without case
//!   (`EVP_get_cipherbyname`, `EVP_get_digestbyname`, `OBJ_sn2nid`).
//! - W3C Web Cryptography API (Level 2, 2025): algorithm names (matched
//!   without ASCII case, §18.4 "normalize an algorithm"), argument positions.
//! - WICG "Modern Algorithms in the Web Cryptography API" draft (2025):
//!   ML-KEM, ML-DSA, SLH-DSA, ChaCha20-Poly1305, SHA-3, Argon2 names.

use fx_core::Role;

/// What an argument names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Names {
    /// A digest (`createHash`).
    Digest,
    /// HMAC over a digest (`createHmac`).
    Hmac,
    /// A cipher (`createCipheriv`).
    Cipher,
    /// A signature: a digest, or an OpenSSL signature name that may name the
    /// key type too (`RSA-SHA256`). `null` lets the key decide (`sign`).
    Signature,
    /// A key type plus an options object (`generateKeyPair`).
    KeyType,
    /// A secret key type plus `{ length }` (`generateKey`).
    SecretKeyType,
    /// A curve for ECDH (`createECDH`).
    EcdhCurve,
    /// A prime length or prime for finite-field DH (`createDiffieHellman`).
    DhPrime,
    /// A named MODP group (`getDiffieHellman`).
    DhGroup,
    /// An Argon2 variant (`argon2`).
    Argon2,
    /// A WebCrypto algorithm: a name, or an object with `name` and its
    /// parameters.
    WebCrypto,
}

/// What a call does when its algorithm is fixed by the function, not an argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fixed {
    /// The argument says.
    No,
    /// Always this registry id (`publicEncrypt` is RSA only).
    Id(&'static str),
    /// The key decides (`diffieHellman`, `encapsulate`): an unresolved
    /// algorithm with a known role.
    ByKey,
}

/// One function of an API family.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Func {
    /// The name as written.
    pub(crate) name: &'static str,
    /// The argument that names the algorithm, if any.
    pub(crate) arg: Option<usize>,
    /// How to read it.
    pub(crate) names: Names,
    /// The role, when the function fixes it.
    pub(crate) role: Option<Role>,
    /// When the function, not the argument, fixes the algorithm.
    pub(crate) fixed: Fixed,
    /// An argument holding the digest of a KDF (`pbkdf2`'s fifth).
    pub(crate) hash_arg: Option<usize>,
    /// Whether the name alone, on an unknown receiver, is evidence enough
    /// for an inferred fact (`createHash` is; `sign` is not).
    pub(crate) distinctive: bool,
    /// A second argument naming another algorithm (WebCrypto `deriveKey`'s
    /// derived key type, `unwrapKey`'s unwrapped key).
    pub(crate) second: Option<usize>,
}

const fn f(name: &'static str, arg: Option<usize>, names: Names, role: Option<Role>, distinctive: bool) -> Func {
    Func {
        name,
        arg,
        names,
        role,
        fixed: Fixed::No,
        hash_arg: None,
        distinctive,
        second: None,
    }
}

const fn fixed(name: &'static str, fixed: Fixed, role: Role, hash_arg: Option<usize>, distinctive: bool) -> Func {
    Func {
        name,
        arg: None,
        names: Digest,
        role: Some(role),
        fixed,
        hash_arg,
        distinctive,
        second: None,
    }
}

const fn web(name: &'static str, arg: usize, role: Option<Role>, second: Option<usize>) -> Func {
    Func {
        name,
        arg: Some(arg),
        names: WebCrypto,
        role,
        fixed: Fixed::No,
        hash_arg: None,
        distinctive: false,
        second,
    }
}

use Names::*;
use Role::{
    AsymmetricEncryption as Enc, DigitalSignature as Sig, Hash, Kdf, KeyEstablishment as Ke, Mac,
    SymmetricEncryption as Sym,
};

/// `node:crypto` (provider `node:crypto`).
pub(crate) const NODE: &[Func] = &[
    f("createHash", Some(0), Digest, Some(Hash), true),
    f("hash", Some(0), Digest, Some(Hash), false),
    f("createHmac", Some(0), Hmac, Some(Mac), true),
    f("createCipheriv", Some(0), Cipher, Some(Sym), true),
    f("createDecipheriv", Some(0), Cipher, Some(Sym), true),
    // Removed in Node 22, still in old code.
    f("createCipher", Some(0), Cipher, Some(Sym), true),
    f("createDecipher", Some(0), Cipher, Some(Sym), true),
    f("createSign", Some(0), Signature, Some(Sig), true),
    f("createVerify", Some(0), Signature, Some(Sig), true),
    f("sign", Some(0), Signature, Some(Sig), false),
    f("verify", Some(0), Signature, Some(Sig), false),
    f("generateKeyPair", Some(0), KeyType, None, true),
    f("generateKeyPairSync", Some(0), KeyType, None, true),
    f("generateKey", Some(0), SecretKeyType, None, false),
    f("generateKeySync", Some(0), SecretKeyType, None, false),
    f("createECDH", Some(0), EcdhCurve, Some(Ke), true),
    f("createDiffieHellman", Some(0), DhPrime, Some(Ke), true),
    f("createDiffieHellmanGroup", Some(0), DhGroup, Some(Ke), true),
    f("getDiffieHellman", Some(0), DhGroup, Some(Ke), true),
    f("argon2", Some(0), Argon2, Some(Kdf), false),
    f("argon2Sync", Some(0), Argon2, Some(Kdf), true),
    fixed("diffieHellman", Fixed::ByKey, Ke, None, false),
    fixed("encapsulate", Fixed::ByKey, Ke, None, false),
    fixed("decapsulate", Fixed::ByKey, Ke, None, false),
    fixed("publicEncrypt", Fixed::Id("rsa"), Enc, None, true),
    fixed("privateDecrypt", Fixed::Id("rsa"), Enc, None, true),
    fixed("privateEncrypt", Fixed::Id("rsa"), Enc, None, true),
    fixed("publicDecrypt", Fixed::Id("rsa"), Enc, None, true),
    fixed("pbkdf2", Fixed::Id("pbkdf2"), Kdf, Some(4), true),
    fixed("pbkdf2Sync", Fixed::Id("pbkdf2"), Kdf, Some(4), true),
    fixed("scrypt", Fixed::Id("scrypt"), Kdf, None, false),
    fixed("scryptSync", Fixed::Id("scrypt"), Kdf, None, true),
    fixed("hkdf", Fixed::Id("hkdf"), Kdf, Some(0), false),
    fixed("hkdfSync", Fixed::Id("hkdf"), Kdf, Some(0), true),
];

/// `SubtleCrypto` (provider `webcrypto`). The role is the method's when it
/// fixes one; otherwise the algorithm's.
pub(crate) const SUBTLE: &[Func] = &[
    web("encrypt", 0, None, None),
    web("decrypt", 0, None, None),
    web("sign", 0, Some(Sig), None),
    web("verify", 0, Some(Sig), None),
    web("digest", 0, Some(Hash), None),
    web("generateKey", 0, None, None),
    web("importKey", 2, None, None),
    web("deriveBits", 0, None, None),
    web("deriveKey", 0, None, Some(2)),
    web("wrapKey", 3, None, None),
    web("unwrapKey", 3, None, Some(4)),
    // `sharedKeyAlgorithm` is the third and fourth argument (WICG modern algorithms).
    web("encapsulateKey", 0, Some(Ke), Some(2)),
    web("encapsulateBits", 0, Some(Ke), None),
    web("decapsulateKey", 0, Some(Ke), Some(3)),
    web("decapsulateBits", 0, Some(Ke), None),
];

/// The function of `table` named `name`.
pub(crate) fn find(table: &'static [Func], name: &str) -> Option<&'static Func> {
    table.iter().find(|f| f.name == name)
}

/// A name mapped: a registry id, or `None` when the registry has none (the
/// fact is then listed with the name, `unsupported-syntax`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Mapped {
    /// The registry id.
    pub(crate) id: Option<&'static str>,
    /// The mode, for a cipher.
    pub(crate) mode: Option<&'static str>,
    /// The digest a name carries (`RSA-SHA256`, HMAC's hash).
    pub(crate) hash: Option<&'static str>,
    /// A size the name fixes (`modp14`, `aes-256` as WebCrypto `length`).
    pub(crate) key_bits: Option<u64>,
    /// The role the name fixes, when the function does not.
    pub(crate) role: Option<Role>,
}

fn lower(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// An OpenSSL digest name, as `EVP_get_digestbyname` takes it (no case).
pub(crate) fn digest(name: &str) -> Option<&'static str> {
    Some(match lower(name).as_str() {
        "md4" | "rsa-md4" => "md4",
        "md5" | "rsa-md5" | "ssl3-md5" => "md5",
        "sha1" | "sha-1" | "rsa-sha1" | "ssl3-sha1" | "sha1withrsaencryption" => "sha-1",
        "sha224" | "sha-224" | "sha2-224" | "rsa-sha224" | "sha224withrsaencryption" => "sha-224",
        "sha256" | "sha-256" | "sha2-256" | "rsa-sha256" | "sha256withrsaencryption" => "sha-256",
        "sha384" | "sha-384" | "sha2-384" | "rsa-sha384" | "sha384withrsaencryption" => "sha-384",
        "sha512" | "sha-512" | "sha2-512" | "rsa-sha512" | "sha512withrsaencryption" => "sha-512",
        "sha512-224" | "sha-512/224" | "sha2-512/224" | "rsa-sha512/224" => "sha-512/224",
        "sha512-256" | "sha-512/256" | "sha2-512/256" | "rsa-sha512/256" => "sha-512/256",
        "sha3-224" | "rsa-sha3-224" => "sha3-224",
        "sha3-256" | "rsa-sha3-256" => "sha3-256",
        "sha3-384" | "rsa-sha3-384" => "sha3-384",
        "sha3-512" | "rsa-sha3-512" => "sha3-512",
        "shake128" | "shake-128" => "shake128",
        "shake256" | "shake-256" => "shake256",
        "ripemd160" | "ripemd-160" | "ripemd" | "rmd160" | "rsa-ripemd160" => "ripemd-160",
        "blake2b512" => "blake2b",
        "blake2s256" => "blake2s",
        _ => return None,
    })
}

/// An OpenSSL signature name for `createSign`/`sign`: the digest, and the
/// key type when the name states it. A plain digest leaves the key type to
/// the key.
pub(crate) fn signature(name: &str) -> Mapped {
    let l = lower(name);
    let (id, rest): (Option<&'static str>, &str) = if let Some(r) = l.strip_prefix("rsa-") {
        (Some("rsa"), r)
    } else if let Some(r) = l.strip_prefix("ecdsa-with-") {
        (Some("ecdsa"), r)
    } else if let Some(r) = l.strip_prefix("dsa-with-") {
        (Some("dsa"), r)
    } else if let Some(r) = l.strip_prefix("dsa-") {
        (Some("dsa"), r)
    } else if let Some(r) = l.strip_prefix("dsawith") {
        (Some("dsa"), r)
    } else if let Some(r) = l.strip_suffix("withrsaencryption") {
        (Some("rsa"), r)
    } else {
        (None, l.as_str())
    };
    Mapped {
        id,
        hash: digest(rest),
        ..Mapped::default()
    }
}

/// An OpenSSL cipher name, as `EVP_get_cipherbyname` takes it (no case).
/// `None` id: a cipher the registry does not name (Camellia, ARIA, SM4…).
pub(crate) fn cipher(name: &str) -> Mapped {
    let l = lower(name);
    let l = l.strip_prefix("id-").unwrap_or(&l);
    let sym = |id, mode| Mapped {
        id: Some(id),
        mode,
        role: Some(Sym),
        ..Mapped::default()
    };
    // AES: aes-<bits>-<mode>, aes<bits> (CBC), aes-<bits>-cbc-hmac-sha<n>.
    if let Some(rest) = l.strip_prefix("aes") {
        let rest = rest.strip_prefix('-').unwrap_or(rest);
        let (bits, mode) = rest.split_once('-').unwrap_or((rest, "cbc"));
        let id = match bits {
            "128" => "aes-128",
            "192" => "aes-192",
            "256" => "aes-256",
            _ => return Mapped::default(),
        };
        return sym(id, mode_name(mode));
    }
    match l {
        "des" | "des-cbc" | "des-ecb" | "des-cfb" | "des-ofb" | "des-cfb1" | "des-cfb8" => {
            sym("des", mode_name(l.strip_prefix("des-").unwrap_or("cbc")))
        }
        // OpenSSL's aliases: `des3` is DES-EDE3-CBC; `des3-wrap` is the CMS key wrap.
        "des3" => sym("3des", Some("cbc")),
        "des3-wrap" | "smime-alg-cms3deswrap" => sym("3des", Some("kw")),
        _ if l.starts_with("des-ede") => {
            let mode = l.rsplit_once('-').map_or("ecb", |(_, m)| m);
            sym("3des", mode_name(if mode.starts_with("ede") { "ecb" } else { mode }))
        }
        _ if l == "bf" || l == "blowfish" || l.starts_with("bf-") => {
            sym("blowfish", mode_name(l.strip_prefix("bf-").unwrap_or("cbc")))
        }
        // rc2[-<bits>][-<mode>]: CBC when no mode is named (`rc2-40` is RC2-40-CBC).
        _ if l == "rc2" || l.starts_with("rc2-") => {
            let mut rest = l.strip_prefix("rc2").unwrap_or("").trim_start_matches('-');
            let bits = ["40", "64", "128"]
                .into_iter()
                .find(|b| rest == *b || rest.starts_with(&format!("{b}-")));
            if let Some(b) = bits {
                rest = rest[b.len()..].trim_start_matches('-');
            }
            let mut m = sym("rc2", if rest.is_empty() { Some("cbc") } else { mode_name(rest) });
            m.key_bits = bits.and_then(|b| b.parse().ok());
            m
        }
        _ if l == "rc4" || l.starts_with("rc4-") => sym("rc4", None),
        "chacha20" => sym("chacha20", None),
        "chacha20-poly1305" => sym("chacha20-poly1305", Some("aead")),
        _ => Mapped::default(),
    }
}

/// A block cipher mode as OpenSSL spells it, or `None` for one this map does
/// not know (the fact keeps the name).
fn mode_name(mode: &str) -> Option<&'static str> {
    Some(match mode {
        "cbc" => "cbc",
        "ecb" => "ecb",
        "cfb" | "cfb128" => "cfb",
        "cfb1" => "cfb1",
        "cfb8" => "cfb8",
        "ofb" => "ofb",
        "ctr" => "ctr",
        "gcm" => "gcm",
        "ccm" => "ccm",
        "ocb" => "ocb",
        "xts" => "xts",
        "wrap" => "kw",
        "wrap-pad" => "kwp",
        "siv" => "siv",
        "gcm-siv" => "gcm-siv",
        "cbc-hmac-sha1" => "cbc-hmac-sha1",
        "cbc-hmac-sha256" => "cbc-hmac-sha256",
        _ => return None,
    })
}

/// A named curve as Node and OpenSSL take it (`namedCurve`, `createECDH`).
/// Returns the registry suffix (`p256`), or the curve name for a curve the
/// registry has no id for (a generic `ecdsa`/`ecdh` with `curve`, A-50).
pub(crate) fn curve(name: &str) -> Result<&'static str, String> {
    Ok(match lower(name).as_str() {
        "prime256v1" | "secp256r1" | "p-256" | "p256" => "p256",
        "secp384r1" | "p-384" | "p384" => "p384",
        "secp521r1" | "p-521" | "p521" => "p521",
        "secp256k1" => "secp256k1",
        "brainpoolp256r1" => "brainpoolp256r1",
        "brainpoolp384r1" => "brainpoolp384r1",
        "brainpoolp512r1" => "brainpoolp512r1",
        other => return Err(other.to_owned()),
    })
}

/// The registry id of a curve's ECDSA or ECDH use.
pub(crate) fn curve_id(family: &str, suffix: &str) -> &'static str {
    const IDS: &[(&str, &str, &str)] = &[
        ("ecdsa", "p256", "ecdsa-p256"),
        ("ecdsa", "p384", "ecdsa-p384"),
        ("ecdsa", "p521", "ecdsa-p521"),
        ("ecdsa", "secp256k1", "ecdsa-secp256k1"),
        ("ecdsa", "brainpoolp256r1", "ecdsa-brainpoolp256r1"),
        ("ecdsa", "brainpoolp384r1", "ecdsa-brainpoolp384r1"),
        ("ecdsa", "brainpoolp512r1", "ecdsa-brainpoolp512r1"),
        ("ecdh", "p256", "ecdh-p256"),
        ("ecdh", "p384", "ecdh-p384"),
        ("ecdh", "p521", "ecdh-p521"),
        ("ecdh", "secp256k1", "ecdh-secp256k1"),
        ("ecdh", "brainpoolp256r1", "ecdh-brainpoolp256r1"),
        ("ecdh", "brainpoolp384r1", "ecdh-brainpoolp384r1"),
        ("ecdh", "brainpoolp512r1", "ecdh-brainpoolp512r1"),
    ];
    IDS.iter()
        .find(|(f, s, _)| *f == family && *s == suffix)
        .map_or(if family == "ecdsa" { "ecdsa" } else { "ecdh" }, |(_, _, id)| id)
}

/// A key type of `generateKeyPair` (Node v24): the id, or `Err` with the
/// family when the options decide (`ec` by `namedCurve`).
pub(crate) fn key_type(name: &str) -> Option<KeyType> {
    Some(match lower(name).as_str() {
        "rsa" => KeyType::Sized("rsa", None),
        "rsa-pss" => KeyType::Sized("rsa", Some(Sig)),
        "dsa" => KeyType::Sized("dsa", Some(Sig)),
        "dh" => KeyType::Dh,
        "ec" => KeyType::Curve,
        "ed25519" => KeyType::Id("ed25519", Sig),
        "ed448" => KeyType::Id("ed448", Sig),
        "x25519" => KeyType::Id("x25519", Ke),
        "x448" => KeyType::Id("x448", Ke),
        "ml-dsa-44" => KeyType::Id("ml-dsa-44", Sig),
        "ml-dsa-65" => KeyType::Id("ml-dsa-65", Sig),
        "ml-dsa-87" => KeyType::Id("ml-dsa-87", Sig),
        "ml-kem-512" => KeyType::Id("ml-kem-512", Ke),
        "ml-kem-768" => KeyType::Id("ml-kem-768", Ke),
        "ml-kem-1024" => KeyType::Id("ml-kem-1024", Ke),
        other => return slh_dsa(other).map(|id| KeyType::Id(id, Sig)),
    })
}

/// What a key type needs from its options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyType {
    /// Fixed by the name.
    Id(&'static str, Role),
    /// Sized by `modulusLength`; the role, when the type fixes it.
    Sized(&'static str, Option<Role>),
    /// Finite-field DH: `primeLength`, `prime` or `group`.
    Dh,
    /// An EC key: `namedCurve` names the curve, and the key may sign or agree.
    Curve,
}

/// An SLH-DSA parameter set (FIPS 205 names, lowercase).
fn slh_dsa(name: &str) -> Option<&'static str> {
    const SETS: &[&str] = &[
        "slh-dsa-sha2-128f",
        "slh-dsa-sha2-128s",
        "slh-dsa-sha2-192f",
        "slh-dsa-sha2-192s",
        "slh-dsa-sha2-256f",
        "slh-dsa-sha2-256s",
        "slh-dsa-shake-128f",
        "slh-dsa-shake-128s",
        "slh-dsa-shake-192f",
        "slh-dsa-shake-192s",
        "slh-dsa-shake-256f",
        "slh-dsa-shake-256s",
    ];
    SETS.iter().copied().find(|s| *s == name)
}

/// A MODP group (RFC 2409 §6, RFC 3526) as `getDiffieHellman` names it: its size.
pub(crate) fn modp_bits(name: &str) -> Option<u64> {
    Some(match lower(name).as_str() {
        "modp1" => 768,
        "modp2" => 1024,
        "modp5" => 1536,
        "modp14" => 2048,
        "modp15" => 3072,
        "modp16" => 4096,
        "modp17" => 6144,
        "modp18" => 8192,
        _ => return None,
    })
}

/// An Argon2 variant.
pub(crate) fn argon2(name: &str) -> Option<&'static str> {
    Some(match lower(name).as_str() {
        "argon2d" => "argon2d",
        "argon2i" => "argon2i",
        "argon2id" => "argon2id",
        _ => return None,
    })
}

/// A WebCrypto algorithm name (no ASCII case, Web Crypto §18.4): the id or
/// family, and the role it fixes. AES and EC names need their parameters
/// (`length`, `namedCurve`), so they return a family the caller completes.
pub(crate) fn webcrypto(name: &str) -> Option<Web> {
    use Web::*;
    Some(match lower(name).as_str() {
        "rsassa-pkcs1-v1_5" => Rsa(Sig, "pkcs1-v1_5"),
        "rsa-pss" => Rsa(Sig, "pss"),
        "rsa-oaep" => Rsa(Enc, "oaep"),
        "ecdsa" => Ec("ecdsa", Sig),
        "ecdh" => Ec("ecdh", Ke),
        "ed25519" => Id("ed25519", Sig),
        "ed448" => Id("ed448", Sig),
        "x25519" => Id("x25519", Ke),
        "x448" => Id("x448", Ke),
        "aes-ctr" => Aes("ctr"),
        "aes-cbc" => Aes("cbc"),
        "aes-gcm" => Aes("gcm"),
        "aes-kw" => Aes("kw"),
        "aes-ocb" => Aes("ocb"),
        "chacha20-poly1305" => Id("chacha20-poly1305", Sym),
        "hmac" => Hmac,
        "sha-1" => Id("sha-1", Hash),
        "sha-256" => Id("sha-256", Hash),
        "sha-384" => Id("sha-384", Hash),
        "sha-512" => Id("sha-512", Hash),
        "sha3-256" => Id("sha3-256", Hash),
        "sha3-384" => Id("sha3-384", Hash),
        "sha3-512" => Id("sha3-512", Hash),
        // cSHAKE is not SHAKE (SP 800-185): no registry id, listed by name.
        "hkdf" => Id("hkdf", Kdf),
        "pbkdf2" => Id("pbkdf2", Kdf),
        "argon2d" => Id("argon2d", Kdf),
        "argon2i" => Id("argon2i", Kdf),
        "argon2id" => Id("argon2id", Kdf),
        "kmac128" => Id("kmac128", Mac),
        "kmac256" => Id("kmac256", Mac),
        "ml-kem-512" => Id("ml-kem-512", Ke),
        "ml-kem-768" => Id("ml-kem-768", Ke),
        "ml-kem-1024" => Id("ml-kem-1024", Ke),
        "ml-dsa-44" => Id("ml-dsa-44", Sig),
        "ml-dsa-65" => Id("ml-dsa-65", Sig),
        "ml-dsa-87" => Id("ml-dsa-87", Sig),
        other => return slh_dsa(other).map(|id| Id(id, Sig)),
    })
}

/// A WebCrypto name, mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Web {
    /// A registry id and its role.
    Id(&'static str, Role),
    /// RSA, with its role and padding scheme.
    Rsa(Role, &'static str),
    /// ECDSA or ECDH: the curve comes from `namedCurve`, or from the key.
    Ec(&'static str, Role),
    /// AES in a mode: the size comes from `length`, or from the key.
    Aes(&'static str),
    /// HMAC: the digest comes from `hash`.
    Hmac,
}

/// Every name the extractor's file gate must see (`gate`): the module and
/// object names, and each distinctive function.
pub(crate) fn gate_terms() -> Vec<&'static str> {
    let mut t = vec!["crypto", "subtle"];
    t.extend(NODE.iter().filter(|f| f.distinctive).map(|f| f.name));
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_follow_openssl_names_without_case() {
        for (name, id) in [
            ("sha256", "sha-256"),
            ("SHA256", "sha-256"),
            ("RSA-SHA256", "sha-256"),
            ("sha1", "sha-1"),
            ("md5", "md5"),
            ("sha512-256", "sha-512/256"),
            ("sha3-512", "sha3-512"),
            ("ripemd160", "ripemd-160"),
            ("blake2b512", "blake2b"),
        ] {
            assert_eq!(digest(name), Some(id), "{name}");
        }
        assert_eq!(digest("sm3"), None);
        assert_eq!(digest("sha257"), None);
    }

    #[test]
    fn ciphers_name_the_algorithm_size_and_mode() {
        let c = |n| {
            let m = cipher(n);
            (m.id, m.mode)
        };
        assert_eq!(c("aes-256-gcm"), (Some("aes-256"), Some("gcm")));
        assert_eq!(c("AES-128-CBC"), (Some("aes-128"), Some("cbc")));
        assert_eq!(c("aes256"), (Some("aes-256"), Some("cbc")));
        assert_eq!(c("id-aes192-GCM"), (Some("aes-192"), Some("gcm")));
        assert_eq!(c("aes-128-cbc-hmac-sha1"), (Some("aes-128"), Some("cbc-hmac-sha1")));
        assert_eq!(c("aes-256-wrap"), (Some("aes-256"), Some("kw")));
        assert_eq!(c("des-ede3-cbc"), (Some("3des"), Some("cbc")));
        assert_eq!(c("des-ede3"), (Some("3des"), Some("ecb")));
        // Node 24 `crypto.getCipherInfo` (OpenSSL's aliases, the #96 review).
        assert_eq!(c("des3"), (Some("3des"), Some("cbc")));
        assert_eq!(c("des3-wrap"), (Some("3des"), Some("kw")));
        assert_eq!(c("rc2"), (Some("rc2"), Some("cbc")));
        assert_eq!(c("rc2-64"), (Some("rc2"), Some("cbc")));
        assert_eq!(cipher("rc2-64").key_bits, Some(64));
        assert_eq!(c("rc2-ecb"), (Some("rc2"), Some("ecb")));
        assert_eq!(c("des-cbc"), (Some("des"), Some("cbc")));
        assert_eq!(c("bf-cbc"), (Some("blowfish"), Some("cbc")));
        assert_eq!(c("rc4"), (Some("rc4"), None));
        assert_eq!(c("rc2-40-cbc"), (Some("rc2"), Some("cbc")));
        assert_eq!(c("chacha20-poly1305"), (Some("chacha20-poly1305"), Some("aead")));
        assert_eq!(c("camellia-256-cbc"), (None, None));
        assert_eq!(c("aes-512-cbc"), (None, None));
    }

    #[test]
    fn signature_names_state_the_key_type_only_when_written() {
        let s = |n| {
            let m = signature(n);
            (m.id, m.hash)
        };
        assert_eq!(s("RSA-SHA256"), (Some("rsa"), Some("sha-256")));
        assert_eq!(s("sha256"), (None, Some("sha-256")));
        assert_eq!(s("ecdsa-with-SHA384"), (Some("ecdsa"), Some("sha-384")));
        assert_eq!(s("DSA-SHA1"), (Some("dsa"), Some("sha-1")));
        assert_eq!(s("sha256WithRSAEncryption"), (Some("rsa"), Some("sha-256")));
    }

    #[test]
    fn curves_map_to_registry_ids_or_stay_named() {
        assert_eq!(curve("prime256v1").map(|s| curve_id("ecdh", s)), Ok("ecdh-p256"));
        assert_eq!(curve("P-384").map(|s| curve_id("ecdsa", s)), Ok("ecdsa-p384"));
        assert_eq!(curve("secp224r1"), Err("secp224r1".to_owned()));
    }

    #[test]
    fn every_table_id_is_registered() {
        let mut ids: Vec<&str> = Vec::new();
        for f in NODE {
            if let Fixed::Id(id) = f.fixed {
                ids.push(id);
            }
        }
        for n in [
            "rsa",
            "rsa-pss",
            "dsa",
            "ed25519",
            "x448",
            "ml-kem-768",
            "ml-dsa-87",
            "slh-dsa-shake-256s",
        ] {
            match key_type(n) {
                Some(KeyType::Id(id, _) | KeyType::Sized(id, _)) => ids.push(id),
                other => panic!("{n}: {other:?}"),
            }
        }
        for g in [
            "sha-1",
            "ml-kem-1024",
            "argon2id",
            "kmac128",
            "x25519",
            "slh-dsa-sha2-128s",
        ] {
            match webcrypto(g) {
                Some(Web::Id(id, _)) => ids.push(id),
                other => panic!("{g}: {other:?}"),
            }
        }
        for c in [
            "p256",
            "p384",
            "p521",
            "secp256k1",
            "brainpoolp256r1",
            "brainpoolp384r1",
            "brainpoolp512r1",
        ] {
            ids.push(curve_id("ecdsa", c));
            ids.push(curve_id("ecdh", c));
        }
        for id in ids {
            assert!(fx_core::AlgorithmId::new(id).is_ok(), "{id} is not registered");
        }
    }
}
