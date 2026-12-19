//! Python's crypto APIs: what a call to each documented name does.
//!
//! Names are full dotted paths, as imports give them. Sources, read
//! 2026-12-19: CPython 3.13 (`hashlib`, `hmac`, `ssl`), pyca/cryptography at
//! `89718e6` (`src/cryptography/hazmat`), PyCryptodome's API documentation.

use fx_core::{ProtocolVersion, Role};

/// An argument: its place, its keyword, or both.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arg {
    pub(crate) place: Option<usize>,
    pub(crate) keyword: &'static str,
}

const fn arg(place: usize, keyword: &'static str) -> Arg {
    Arg {
        place: Some(place),
        keyword,
    }
}

/// Where an API's hash comes from.
#[derive(Clone, Copy, Debug)]
pub(crate) enum HashOf {
    /// It has none, or it is not told here.
    Nothing,
    /// The argument, and what the library takes without it.
    Given(Arg, Option<&'static str>),
}

/// An API that fixes its algorithm.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Plain {
    /// `None`: not in the registry.
    pub(crate) id: Option<&'static str>,
    /// `None`: the call does not say, as with an RSA key.
    pub(crate) role: Option<Role>,
    pub(crate) mode: Option<&'static str>,
    pub(crate) padding: Option<&'static str>,
    pub(crate) hash: HashOf,
    pub(crate) bits: Option<Arg>,
}

/// What a call does.
#[derive(Clone, Copy, Debug)]
pub(crate) enum What {
    Plain(Plain),
    /// `hashlib.new("sha256")`: a hash by name, or by its constructor.
    HashNamed(Arg),
    /// pyca's `Cipher(algorithm, mode)`.
    Cipher,
    /// PyCryptodome's `AES.new(key, AES.MODE_CBC)`.
    Block(Option<&'static str>),
    /// `AESGCM.generate_key(bit_length=256)`: an AES key of that size.
    AesKey(&'static str),
    /// An elliptic-curve key on the curve given: it may sign or agree.
    EcKey(Arg),
    /// PyCryptodome's `DSS`: DSA or ECDSA, as the key says.
    Dss,
    /// AES-128-CBC with HMAC-SHA256, by its specification.
    Fernet,
    /// A mask generation function: part of the padding around it.
    Mgf(Arg),
    /// `ssl.SSLContext(ssl.PROTOCOL_TLSv1)`: the argument is the version.
    TlsVersion(Arg),
    /// pyca's `hpke.Suite(KEM.…, KDF.…, AEAD.…)` (RFC 9180).
    Hpke,
}

/// Who makes the API.
pub(crate) const STDLIB: &str = "python-stdlib";
const PYCA: &str = "pyca-cryptography";
const PYCRYPTODOME: &str = "pycryptodome";

const fn plain(id: Option<&'static str>, role: Option<Role>) -> Plain {
    Plain {
        id,
        role,
        mode: None,
        padding: None,
        hash: HashOf::Nothing,
        bits: None,
    }
}

const fn hash(id: Option<&'static str>) -> What {
    What::Plain(plain(id, Some(Role::Hash)))
}

const fn cipher(id: Option<&'static str>, mode: Option<&'static str>) -> What {
    What::Plain(Plain {
        mode,
        ..plain(id, Some(Role::SymmetricEncryption))
    })
}

/// A MAC or a key derivation, with the hash it is built on.
const fn keyed(id: Option<&'static str>, role: Role, hash: HashOf) -> What {
    What::Plain(Plain {
        hash,
        ..plain(id, Some(role))
    })
}

const fn rsa(role: Option<Role>, padding: &'static str, hash: HashOf) -> What {
    What::Plain(Plain {
        padding: Some(padding),
        hash,
        ..plain(Some("rsa"), role)
    })
}

const fn sized(id: &'static str, role: Option<Role>, bits: Arg) -> What {
    What::Plain(Plain {
        bits: Some(bits),
        ..plain(Some(id), role)
    })
}

/// A module of ours, or a name in one.
pub(crate) fn ours(path: &str) -> bool {
    let top = path.split('.').next().unwrap_or(path);
    matches!(top, "hashlib" | "hmac" | "ssl" | "cryptography" | "Crypto")
}

/// The maker and the effect of calling `path`.
pub(crate) fn api(path: &str) -> Option<(&'static str, What)> {
    if let Some(rest) = path.strip_prefix("cryptography.") {
        return Some((PYCA, pyca(rest)?));
    }
    if let Some(rest) = path.strip_prefix("Crypto.") {
        return Some((PYCRYPTODOME, pycryptodome(rest)?));
    }
    Some((STDLIB, stdlib(path)?))
}

fn stdlib(path: &str) -> Option<What> {
    if let Some(id) = constructor(path) {
        return Some(hash(Some(id)));
    }
    Some(match path {
        "hashlib.new" => What::HashNamed(arg(0, "name")),
        "hashlib.file_digest" => What::HashNamed(arg(1, "digest")),
        "hashlib.pbkdf2_hmac" => keyed(Some("pbkdf2"), Role::Kdf, HashOf::Given(arg(0, "hash_name"), None)),
        "hashlib.scrypt" => keyed(Some("scrypt"), Role::Kdf, HashOf::Nothing),
        "hmac.new" | "hmac.HMAC" => keyed(Some("hmac"), Role::Mac, HashOf::Given(arg(2, "digestmod"), None)),
        "ssl.SSLContext" => What::TlsVersion(arg(0, "protocol")),
        "ssl.wrap_socket" => What::TlsVersion(arg(5, "ssl_version")),
        "hmac.digest" => keyed(Some("hmac"), Role::Mac, HashOf::Given(arg(2, "digest"), None)),
        _ => return None,
    })
}

/// `hashlib.sha256`: a hash that code also passes around uncalled.
pub(crate) fn constructor(path: &str) -> Option<&'static str> {
    let name = path.strip_prefix("hashlib.")?;
    // The attributes are spelt one way only; `new` takes other spellings.
    CONSTRUCTORS.contains(&name).then(|| digest(name)).flatten()
}

/// The constructors of `hashlib`.
pub(crate) const CONSTRUCTORS: &[&str] = &[
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "shake_128",
    "shake_256",
    "blake2b",
    "blake2s",
];

/// A hash by the names `hashlib.new` and OpenSSL take.
pub(crate) fn digest(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().replace('_', "-").as_str() {
        "md4" => "md4",
        "md5" => "md5",
        "sha1" | "sha-1" => "sha-1",
        "sha224" | "sha-224" | "sha2-224" => "sha-224",
        "sha256" | "sha-256" | "sha2-256" => "sha-256",
        "sha384" | "sha-384" | "sha2-384" => "sha-384",
        "sha512" | "sha-512" | "sha2-512" => "sha-512",
        "sha512-224" | "sha512/224" | "sha-512/224" => "sha-512/224",
        "sha512-256" | "sha512/256" | "sha-512/256" => "sha-512/256",
        "sha3-224" => "sha3-224",
        "sha3-256" => "sha3-256",
        "sha3-384" => "sha3-384",
        "sha3-512" => "sha3-512",
        "shake-128" | "shake128" => "shake128",
        "shake-256" | "shake256" => "shake256",
        "blake2b" | "blake2b512" | "blake2b-512" => "blake2b",
        "blake2s" | "blake2s256" | "blake2s-256" => "blake2s",
        "ripemd160" | "ripemd-160" | "ripemd" | "rmd160" => "ripemd-160",
        _ => return None,
    })
}

fn pyca(rest: &str) -> Option<What> {
    if rest == "fernet.Fernet" {
        return Some(What::Fernet);
    }
    if let Some(name) = rest
        .strip_prefix("hazmat.primitives.ciphers.algorithms.")
        .or_else(|| rest.strip_prefix("hazmat.decrepit.ciphers.algorithms."))
    {
        return Some(cipher(
            match name {
                "AES" => Some("aes"),
                "AES128" => Some("aes-128"),
                "AES256" => Some("aes-256"),
                "ChaCha20" => Some("chacha20"),
                "TripleDES" => Some("3des"),
                "ARC4" => Some("rc4"),
                "Blowfish" => Some("blowfish"),
                "RC2" => Some("rc2"),
                "SM4" | "CAST5" | "SEED" | "IDEA" | "Camellia" => None,
                _ => return None,
            },
            None,
        ));
    }
    let name = rest.strip_prefix("hazmat.primitives.")?;
    if let Some(class) = name.strip_prefix("hashes.") {
        return match class {
            "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512" | "SHA512_224" | "SHA512_256" | "SHA3_224"
            | "SHA3_256" | "SHA3_384" | "SHA3_512" | "SHAKE128" | "SHAKE256" | "MD5" | "BLAKE2b" | "BLAKE2s" => {
                Some(hash(digest(class)))
            }
            "SM3" => Some(hash(None)),
            _ => None,
        };
    }
    if let Some(rest) = name.strip_prefix("ciphers.aead.") {
        let (class, method) = rest.split_once('.').map_or((rest, ""), |(c, m)| (c, m));
        let mode = match class {
            "AESGCM" => Some("gcm"),
            "AESCCM" => Some("ccm"),
            "AESSIV" => Some("siv"),
            "AESOCB3" => Some("ocb"),
            "AESGCMSIV" => Some("gcm-siv"),
            "ChaCha20Poly1305" => None,
            _ => return None,
        };
        return match (mode, method) {
            (None, "" | "generate_key") => Some(cipher(Some("chacha20-poly1305"), None)),
            (Some(m), "") => Some(cipher(Some("aes"), Some(m))),
            (Some(m), "generate_key") => Some(What::AesKey(m)),
            _ => None,
        };
    }
    if let Some(rest) = name.strip_prefix("asymmetric.") {
        return asymmetric(rest);
    }
    let algorithm = HashOf::Given(arg(0, "algorithm"), None);
    Some(match name {
        "ciphers.Cipher" | "ciphers.base.Cipher" => What::Cipher,
        "hmac.HMAC" => keyed(Some("hmac"), Role::Mac, HashOf::Given(arg(1, "algorithm"), None)),
        "hpke.Suite" => What::Hpke,
        "keywrap.aes_key_wrap" | "keywrap.aes_key_unwrap" => cipher(Some("aes"), Some("kw")),
        "keywrap.aes_key_wrap_with_padding" | "keywrap.aes_key_unwrap_with_padding" => cipher(Some("aes"), Some("kwp")),
        "cmac.CMAC" => keyed(Some("cmac"), Role::Mac, HashOf::Nothing),
        "poly1305.Poly1305" => keyed(Some("poly1305"), Role::Mac, HashOf::Nothing),
        "kdf.pbkdf2.PBKDF2HMAC" => keyed(Some("pbkdf2"), Role::Kdf, algorithm),
        "kdf.hkdf.HKDF" | "kdf.hkdf.HKDFExpand" => keyed(Some("hkdf"), Role::Kdf, algorithm),
        "kdf.scrypt.Scrypt" => keyed(Some("scrypt"), Role::Kdf, HashOf::Nothing),
        "kdf.argon2.Argon2id" => keyed(Some("argon2id"), Role::Kdf, HashOf::Nothing),
        "kdf.argon2.Argon2i" => keyed(Some("argon2i"), Role::Kdf, HashOf::Nothing),
        "kdf.argon2.Argon2d" => keyed(Some("argon2d"), Role::Kdf, HashOf::Nothing),
        "kdf.concatkdf.ConcatKDFHash"
        | "kdf.concatkdf.ConcatKDFHMAC"
        | "kdf.x963kdf.X963KDF"
        | "kdf.kbkdf.KBKDFHMAC" => keyed(None, Role::Kdf, algorithm),
        "kdf.kbkdf.KBKDFCMAC" => keyed(None, Role::Kdf, HashOf::Nothing),
        _ => return None,
    })
}

fn asymmetric(rest: &str) -> Option<What> {
    let (sig, ke, enc) = (
        Some(Role::DigitalSignature),
        Some(Role::KeyEstablishment),
        Some(Role::AsymmetricEncryption),
    );
    // Keys of one parameter set: the class says which.
    let mut parts = rest.split('.');
    if let (Some(_), Some(class), Some(method), None) = (parts.next(), parts.next(), parts.next(), parts.next())
        && let Some(set) = class
            .strip_suffix("PrivateKey")
            .or_else(|| class.strip_suffix("PublicKey"))
        && matches!(
            method,
            "generate" | "from_private_bytes" | "from_public_bytes" | "from_seed_bytes"
        )
        && let Some((id, role)) = match set {
            "Ed25519" => Some(("ed25519", sig)),
            "Ed448" => Some(("ed448", sig)),
            "X25519" => Some(("x25519", ke)),
            "X448" => Some(("x448", ke)),
            "MLKEM768" => Some(("ml-kem-768", ke)),
            "MLKEM1024" => Some(("ml-kem-1024", ke)),
            "MLDSA44" => Some(("ml-dsa-44", sig)),
            "MLDSA65" => Some(("ml-dsa-65", sig)),
            "MLDSA87" => Some(("ml-dsa-87", sig)),
            _ => None,
        }
    {
        return Some(What::Plain(plain(Some(id), role)));
    }
    Some(match rest {
        "rsa.generate_private_key" => sized("rsa", None, arg(1, "key_size")),
        "dsa.generate_private_key" | "dsa.generate_parameters" => sized("dsa", sig, arg(0, "key_size")),
        "dh.generate_parameters" => sized("dh", ke, arg(1, "key_size")),
        "ec.generate_private_key" | "ec.EllipticCurvePublicKey.from_encoded_point" => What::EcKey(arg(0, "curve")),
        "ec.derive_private_key" => What::EcKey(arg(1, "curve")),
        "ec.ECDSA" => What::Plain(Plain {
            hash: HashOf::Given(arg(0, "algorithm"), None),
            ..plain(Some("ecdsa"), sig)
        }),
        "ec.ECDH" => What::Plain(plain(Some("ecdh"), ke)),
        "padding.PSS" => rsa(sig, "pss", HashOf::Nothing),
        "padding.OAEP" => rsa(enc, "oaep", HashOf::Given(arg(1, "algorithm"), None)),
        // Signs and encrypts.
        "padding.PKCS1v15" => rsa(None, "pkcs1-v1_5", HashOf::Nothing),
        "padding.MGF1" => What::Mgf(arg(0, "algorithm")),
        _ => return None,
    })
}

fn pycryptodome(rest: &str) -> Option<What> {
    if let Some(module) = rest.strip_prefix("Hash.").and_then(|r| r.strip_suffix(".new")) {
        return Some(match module {
            // MD5 when none is given.
            "HMAC" => keyed(Some("hmac"), Role::Mac, HashOf::Given(arg(2, "digestmod"), Some("md5"))),
            "CMAC" => keyed(Some("cmac"), Role::Mac, HashOf::Nothing),
            "Poly1305" => keyed(Some("poly1305"), Role::Mac, HashOf::Nothing),
            "KMAC128" => keyed(Some("kmac128"), Role::Mac, HashOf::Nothing),
            "KMAC256" => keyed(Some("kmac256"), Role::Mac, HashOf::Nothing),
            _ => hash(hash_module(module)?),
        });
    }
    let (sig, enc) = (Some(Role::DigitalSignature), Some(Role::AsymmetricEncryption));
    Some(match rest {
        "Cipher.AES.new" => What::Block(Some("aes")),
        "Cipher.DES.new" => What::Block(Some("des")),
        "Cipher.DES3.new" => What::Block(Some("3des")),
        "Cipher.ARC2.new" => What::Block(Some("rc2")),
        "Cipher.Blowfish.new" => What::Block(Some("blowfish")),
        "Cipher.CAST.new" => What::Block(None),
        "Cipher.ARC4.new" => cipher(Some("rc4"), None),
        "Cipher.ChaCha20.new" => cipher(Some("chacha20"), None),
        "Cipher.ChaCha20_Poly1305.new" => cipher(Some("chacha20-poly1305"), None),
        "Cipher.Salsa20.new" => cipher(None, None),
        "Cipher.PKCS1_OAEP.new" => rsa(enc, "oaep", HashOf::Given(arg(1, "hashAlgo"), Some("sha-1"))),
        "Cipher.PKCS1_v1_5.new" => rsa(enc, "pkcs1-v1_5", HashOf::Nothing),
        "PublicKey.RSA.generate" => sized("rsa", None, arg(0, "bits")),
        "PublicKey.DSA.generate" => sized("dsa", sig, arg(0, "bits")),
        "PublicKey.ElGamal.generate" => What::Plain(plain(None, None)),
        "PublicKey.ECC.generate" | "PublicKey.ECC.construct" => What::EcKey(Arg {
            place: None,
            keyword: "curve",
        }),
        "Signature.pkcs1_15.new" | "Signature.PKCS1_v1_5.new" => rsa(sig, "pkcs1-v1_5", HashOf::Nothing),
        "Signature.pss.new" | "Signature.PKCS1_PSS.new" => rsa(sig, "pss", HashOf::Nothing),
        "Signature.DSS.new" => What::Dss,
        "Protocol.KDF.PBKDF2" => keyed(
            Some("pbkdf2"),
            Role::Kdf,
            HashOf::Given(arg(5, "hmac_hash_module"), Some("sha-1")),
        ),
        "Protocol.KDF.HKDF" => keyed(Some("hkdf"), Role::Kdf, HashOf::Given(arg(3, "hashmod"), None)),
        "Protocol.KDF.scrypt" => keyed(Some("scrypt"), Role::Kdf, HashOf::Nothing),
        "Protocol.KDF.bcrypt" => keyed(Some("bcrypt"), Role::Kdf, HashOf::Nothing),
        "Protocol.KDF.PBKDF1" | "Protocol.KDF.SP800_108_Counter" => keyed(None, Role::Kdf, HashOf::Nothing),
        _ => return None,
    })
}

/// A module of `Crypto.Hash`; the inner `None`: without a registry id.
#[expect(
    clippy::option_option,
    reason = "not a hash module, and a hash without an id, differ"
)]
fn hash_module(module: &str) -> Option<Option<&'static str>> {
    Some(match module {
        "SHA" => Some("sha-1"),
        "MD4" | "MD5" | "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512" | "SHA3_224" | "SHA3_256" | "SHA3_384"
        | "SHA3_512" | "SHAKE128" | "SHAKE256" | "BLAKE2b" | "BLAKE2s" | "RIPEMD160" | "RIPEMD" => digest(module),
        "MD2" | "keccak" => None,
        _ => return None,
    })
}

/// A hash passed as itself: `hashlib.sha256`, or the module
/// `Crypto.Hash.SHA256`. The inner `None`: without a registry id.
#[expect(clippy::option_option, reason = "not a hash, and a hash without an id, differ")]
pub(crate) fn hash_object(path: &str) -> Option<Option<&'static str>> {
    if let Some(module) = path.strip_prefix("Crypto.Hash.") {
        return hash_module(module);
    }
    constructor(path).map(Some)
}

/// The three arguments of `hpke.Suite`, and the role of each.
pub(crate) const HPKE: [(Arg, Role); 3] = [
    (arg(0, "kem"), Role::KeyEstablishment),
    (arg(1, "kdf"), Role::Kdf),
    (arg(2, "aead"), Role::SymmetricEncryption),
];

/// A part of an HPKE suite: its id, and the parameter its name fixes. A
/// hybrid KEM has no registry id yet; the fact keeps its name.
pub(crate) fn hpke(path: &str) -> Option<Plain> {
    let (kind, name) = path
        .strip_prefix("cryptography.hazmat.primitives.hpke.")?
        .split_once('.')?;
    let kem = |id| plain(id, Some(Role::KeyEstablishment));
    let kdf = |id, hash| Plain {
        hash,
        ..plain(id, Some(Role::Kdf))
    };
    let hkdf = |hash| kdf(Some("hkdf"), HashOf::Given(arg(0, ""), Some(hash)));
    let aead = |id, mode| Plain {
        mode,
        ..plain(Some(id), Some(Role::SymmetricEncryption))
    };
    Some(match (kind, name) {
        ("KEM", "X25519") => kem(Some("x25519")),
        ("KEM", "P256") => kem(Some("ecdh-p256")),
        ("KEM", "P384") => kem(Some("ecdh-p384")),
        ("KEM", "P521") => kem(Some("ecdh-p521")),
        ("KEM", "MLKEM768") => kem(Some("ml-kem-768")),
        ("KEM", "MLKEM1024") => kem(Some("ml-kem-1024")),
        ("KEM", "MLKEM768_X25519" | "MLKEM1024_P384") => kem(None),
        ("KDF", "HKDF_SHA256") => hkdf("sha-256"),
        ("KDF", "HKDF_SHA384") => hkdf("sha-384"),
        ("KDF", "HKDF_SHA512") => hkdf("sha-512"),
        ("KDF", "SHAKE128" | "SHAKE256") => kdf(None, HashOf::Nothing),
        ("AEAD", "AES_128_GCM") => aead("aes-128", Some("gcm")),
        ("AEAD", "AES_256_GCM") => aead("aes-256", Some("gcm")),
        ("AEAD", "CHACHA20_POLY1305") => aead("chacha20-poly1305", None),
        _ => return None,
    })
}

/// A block cipher mode: pyca's class, or PyCryptodome's constant.
pub(crate) fn mode(path: &str) -> Option<&'static str> {
    if let Some(name) = path
        .strip_prefix("cryptography.hazmat.primitives.ciphers.modes.")
        .or_else(|| path.strip_prefix("cryptography.hazmat.decrepit.ciphers.modes."))
    {
        return Some(match name {
            "CBC" => "cbc",
            "XTS" => "xts",
            "ECB" => "ecb",
            "CTR" => "ctr",
            "GCM" => "gcm",
            "OFB" => "ofb",
            "CFB" => "cfb",
            "CFB8" => "cfb8",
            _ => return None,
        });
    }
    let constant = path.strip_prefix("Crypto.Cipher.")?.split_once(".MODE_")?.1;
    Some(match constant {
        "ECB" => "ecb",
        "CBC" => "cbc",
        "CFB" => "cfb",
        "OFB" => "ofb",
        "CTR" => "ctr",
        "OPENPGP" => "openpgp",
        "CCM" => "ccm",
        "EAX" => "eax",
        "SIV" => "siv",
        "GCM" => "gcm",
        "OCB" => "ocb",
        "KW" => "kw",
        "KWP" => "kwp",
        _ => return None,
    })
}

/// A curve class of `asymmetric.ec`, by the name the other readers use.
pub(crate) fn curve(path: &str) -> Option<String> {
    let class = path.strip_prefix("cryptography.hazmat.primitives.asymmetric.ec.")?;
    (class.starts_with("SECP") || class.starts_with("SECT") || class.starts_with("Brainpool"))
        .then(|| class.to_ascii_lowercase())
}

/// PyCryptodome names Edwards and Montgomery curves like the others.
pub(crate) fn modern_curve(name: &str) -> Option<(&'static str, Role)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "ed25519" => ("ed25519", Role::DigitalSignature),
        "ed448" => ("ed448", Role::DigitalSignature),
        "curve25519" | "x25519" => ("x25519", Role::KeyEstablishment),
        "curve448" | "x448" => ("x448", Role::KeyEstablishment),
        _ => return None,
    })
}

/// `ssl.PROTOCOL_TLSv1`: exactly this version.
pub(crate) fn protocol(path: &str) -> Option<ProtocolVersion> {
    Some(match path.strip_prefix("ssl.PROTOCOL_")? {
        "SSLv2" => ProtocolVersion::Ssl2,
        "SSLv3" => ProtocolVersion::Ssl3,
        "TLSv1" => ProtocolVersion::Tls10,
        "TLSv1_1" => ProtocolVersion::Tls11,
        "TLSv1_2" => ProtocolVersion::Tls12,
        _ => return None,
    })
}

/// `ssl.TLSVersion.TLSv1_2`.
pub(crate) fn tls_version(path: &str) -> Option<ProtocolVersion> {
    Some(match path.strip_prefix("ssl.TLSVersion.")? {
        "SSLv3" => ProtocolVersion::Ssl3,
        "TLSv1" => ProtocolVersion::Tls10,
        "TLSv1_1" => ProtocolVersion::Tls11,
        "TLSv1_2" => ProtocolVersion::Tls12,
        "TLSv1_3" => ProtocolVersion::Tls13,
        _ => return None,
    })
}

/// The part of a path that names the algorithm: `SHA256` of
/// `Crypto.Hash.SHA256.new`, `rsa` of `rsa.generate_private_key`.
pub(crate) fn spelled(path: &str) -> &str {
    path.rsplit('.')
        .find(|p| {
            !matches!(
                *p,
                "new"
                    | "construct"
                    | "generate"
                    | "generate_key"
                    | "generate_parameters"
                    | "generate_private_key"
                    | "derive_private_key"
                    | "from_encoded_point"
                    | "from_private_bytes"
                    | "from_public_bytes"
                    | "from_seed_bytes"
            )
        })
        .unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(path: &str) -> Option<&'static str> {
        match api(path).unwrap_or_else(|| panic!("{path}: not read")).1 {
            What::Plain(p) => p.id,
            What::Block(id) => id,
            What::AesKey(_) => Some("aes"),
            What::HashNamed(_)
            | What::Cipher
            | What::EcKey(_)
            | What::Dss
            | What::Fernet
            | What::Mgf(_)
            | What::TlsVersion(_)
            | What::Hpke => panic!("{path}: not fixed by its name"),
        }
    }

    fn registered(id: &str) -> bool {
        fx_core::ALGORITHMS.iter().any(|a| a.id == id)
    }

    /// Names, and the id each must give; `-`: read, without a registry id.
    fn check(prefix: &str, table: &str) {
        for pair in table.split_whitespace() {
            let (name, want) = pair.split_once('=').expect("name=id");
            let got = id(&format!("{prefix}{name}"));
            assert_eq!(got.unwrap_or("-"), want, "{prefix}{name}");
            assert!(got.is_none_or(registered), "{name}: {want} is not registered");
        }
    }

    /// Every constructor of CPython 3.13's `hashlib`.
    #[test]
    fn hashlib_names() {
        check(
            "hashlib.",
            "md5=md5 sha1=sha-1 sha224=sha-224 sha256=sha-256 sha384=sha-384 sha512=sha-512 sha3_224=sha3-224 \
             sha3_256=sha3-256 sha3_384=sha3-384 sha3_512=sha3-512 shake_128=shake128 shake_256=shake256 \
             blake2b=blake2b blake2s=blake2s pbkdf2_hmac=pbkdf2 scrypt=scrypt",
        );
        assert_eq!(CONSTRUCTORS.len(), 14);
        for path in [
            "hashlib.sha-256",
            "hashlib.SHA256",
            "hashlib.ripemd160",
            "hashlib.algorithms_available",
        ] {
            assert!(api(path).is_none(), "{path}");
        }
    }

    /// The names OpenSSL 3 takes, in the spellings `hashlib.new` sees.
    #[test]
    fn digests_by_name() {
        for (name, want) in [
            ("SHA256", "sha-256"),
            ("sha-1", "sha-1"),
            ("SHA2-512", "sha-512"),
            ("sha512_224", "sha-512/224"),
            ("SHA512-256", "sha-512/256"),
            ("SHA3_384", "sha3-384"),
            ("blake2b512", "blake2b"),
            ("RIPEMD160", "ripemd-160"),
            ("md4", "md4"),
        ] {
            assert_eq!(digest(name), Some(want), "{name}");
            assert!(registered(want), "{want}");
        }
        for name in ["sm3", "md5-sha1", "whirlpool", "", "sha"] {
            assert_eq!(digest(name), None, "{name}");
        }
    }

    /// The public classes of pyca/cryptography at `89718e6`.
    #[test]
    fn pyca_names() {
        check(
            "cryptography.hazmat.primitives.ciphers.algorithms.",
            "AES=aes AES128=aes-128 AES256=aes-256 ChaCha20=chacha20 TripleDES=3des ARC4=rc4 Camellia=- SM4=-",
        );
        check(
            "cryptography.hazmat.decrepit.ciphers.algorithms.",
            "TripleDES=3des ARC4=rc4 Blowfish=blowfish RC2=rc2 CAST5=- SEED=- IDEA=- Camellia=-",
        );
        check(
            "cryptography.hazmat.primitives.hashes.",
            "SHA1=sha-1 SHA224=sha-224 SHA256=sha-256 SHA384=sha-384 SHA512=sha-512 SHA512_224=sha-512/224 \
             SHA512_256=sha-512/256 SHA3_224=sha3-224 SHA3_256=sha3-256 SHA3_384=sha3-384 SHA3_512=sha3-512 \
             SHAKE128=shake128 SHAKE256=shake256 MD5=md5 BLAKE2b=blake2b BLAKE2s=blake2s SM3=-",
        );
        check(
            "cryptography.hazmat.primitives.ciphers.aead.",
            "AESGCM=aes AESCCM=aes AESSIV=aes AESOCB3=aes AESGCMSIV=aes AESCCM.generate_key=aes \
             ChaCha20Poly1305=chacha20-poly1305 ChaCha20Poly1305.generate_key=chacha20-poly1305",
        );
        check(
            "cryptography.hazmat.primitives.",
            "hmac.HMAC=hmac cmac.CMAC=cmac poly1305.Poly1305=poly1305 keywrap.aes_key_wrap=aes \
             keywrap.aes_key_unwrap=aes keywrap.aes_key_wrap_with_padding=aes \
             keywrap.aes_key_unwrap_with_padding=aes",
        );
        check(
            "cryptography.hazmat.primitives.kdf.",
            "pbkdf2.PBKDF2HMAC=pbkdf2 hkdf.HKDF=hkdf hkdf.HKDFExpand=hkdf scrypt.Scrypt=scrypt \
             argon2.Argon2id=argon2id argon2.Argon2i=argon2i argon2.Argon2d=argon2d concatkdf.ConcatKDFHash=- \
             concatkdf.ConcatKDFHMAC=- x963kdf.X963KDF=- kbkdf.KBKDFHMAC=- kbkdf.KBKDFCMAC=-",
        );
        check(
            "cryptography.hazmat.primitives.asymmetric.",
            "rsa.generate_private_key=rsa dsa.generate_private_key=dsa dsa.generate_parameters=dsa \
             dh.generate_parameters=dh ec.ECDSA=ecdsa ec.ECDH=ecdh padding.PSS=rsa padding.OAEP=rsa \
             padding.PKCS1v15=rsa ed25519.Ed25519PrivateKey.generate=ed25519 \
             ed448.Ed448PublicKey.from_public_bytes=ed448 x25519.X25519PrivateKey.from_private_bytes=x25519 \
             x448.X448PrivateKey.generate=x448 mlkem.MLKEM768PrivateKey.generate=ml-kem-768 \
             mlkem.MLKEM1024PublicKey.from_public_bytes=ml-kem-1024 mldsa.MLDSA44PrivateKey.generate=ml-dsa-44 \
             mldsa.MLDSA65PrivateKey.from_seed_bytes=ml-dsa-65 mldsa.MLDSA87PrivateKey.generate=ml-dsa-87",
        );
        for path in [
            "cryptography.hazmat.primitives.hashes.Hash",
            "cryptography.hazmat.primitives.ciphers.aead.AESGCM.encrypt",
            "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.sign",
            "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey",
            "cryptography.x509.Name",
        ] {
            assert!(api(path).is_none(), "{path}");
        }
    }

    #[test]
    fn hpke_parts() {
        for (name, want) in [
            ("KEM.X25519", Some("x25519")),
            ("KEM.P256", Some("ecdh-p256")),
            ("KEM.P384", Some("ecdh-p384")),
            ("KEM.P521", Some("ecdh-p521")),
            ("KEM.MLKEM768", Some("ml-kem-768")),
            ("KEM.MLKEM1024", Some("ml-kem-1024")),
            ("KEM.MLKEM768_X25519", None),
            ("KEM.MLKEM1024_P384", None),
            ("KDF.HKDF_SHA384", Some("hkdf")),
            ("KDF.HKDF_SHA512", Some("hkdf")),
            ("KDF.SHAKE256", None),
            ("AEAD.AES_128_GCM", Some("aes-128")),
            ("AEAD.AES_256_GCM", Some("aes-256")),
            ("AEAD.CHACHA20_POLY1305", Some("chacha20-poly1305")),
        ] {
            let part = hpke(&format!("cryptography.hazmat.primitives.hpke.{name}")).expect("read");
            assert_eq!(part.id, want, "{name}");
            assert!(want.is_none_or(registered), "{name}");
        }
        assert!(hpke("cryptography.hazmat.primitives.hpke.AEAD.X25519").is_none());
    }

    /// PyCryptodome's modules, and PyCrypto's older names.
    #[test]
    fn pycryptodome_names() {
        check(
            "Crypto.Hash.",
            "MD2.new=- MD4.new=md4 MD5.new=md5 SHA.new=sha-1 SHA1.new=sha-1 SHA224.new=sha-224 SHA256.new=sha-256 \
             SHA384.new=sha-384 SHA512.new=sha-512 SHA3_256.new=sha3-256 SHAKE128.new=shake128 BLAKE2b.new=blake2b \
             BLAKE2s.new=blake2s RIPEMD160.new=ripemd-160 RIPEMD.new=ripemd-160 keccak.new=- HMAC.new=hmac \
             CMAC.new=cmac Poly1305.new=poly1305 KMAC128.new=kmac128 KMAC256.new=kmac256",
        );
        check(
            "Crypto.Cipher.",
            "AES.new=aes DES.new=des DES3.new=3des ARC2.new=rc2 ARC4.new=rc4 Blowfish.new=blowfish CAST.new=- \
             ChaCha20.new=chacha20 ChaCha20_Poly1305.new=chacha20-poly1305 Salsa20.new=- PKCS1_OAEP.new=rsa \
             PKCS1_v1_5.new=rsa",
        );
        check(
            "Crypto.",
            "PublicKey.RSA.generate=rsa PublicKey.DSA.generate=dsa PublicKey.ElGamal.generate=- \
             Signature.pkcs1_15.new=rsa Signature.PKCS1_v1_5.new=rsa Signature.pss.new=rsa \
             Signature.PKCS1_PSS.new=rsa Protocol.KDF.PBKDF2=pbkdf2 Protocol.KDF.HKDF=hkdf \
             Protocol.KDF.scrypt=scrypt Protocol.KDF.bcrypt=bcrypt Protocol.KDF.PBKDF1=-",
        );
        assert!(api("Crypto.Random.new").is_none());
    }

    #[test]
    fn modes_curves_and_versions() {
        for (name, want) in [
            ("CBC", "cbc"),
            ("XTS", "xts"),
            ("CFB8", "cfb8"),
            ("GCM", "gcm"),
            ("CTR", "ctr"),
        ] {
            assert_eq!(
                mode(&format!("cryptography.hazmat.primitives.ciphers.modes.{name}")),
                Some(want)
            );
        }
        assert_eq!(mode("cryptography.hazmat.decrepit.ciphers.modes.OFB"), Some("ofb"));
        for (name, want) in [
            ("EAX", "eax"),
            ("SIV", "siv"),
            ("OCB", "ocb"),
            ("CCM", "ccm"),
            ("OPENPGP", "openpgp"),
        ] {
            assert_eq!(mode(&format!("Crypto.Cipher.AES.MODE_{name}")), Some(want));
        }
        assert_eq!(mode("Crypto.Cipher.AES.block_size"), None);
        let ec = |c: &str| curve(&format!("cryptography.hazmat.primitives.asymmetric.ec.{c}"));
        assert_eq!(ec("BrainpoolP256R1").as_deref(), Some("brainpoolp256r1"));
        assert_eq!(ec("EllipticCurve"), None);
        assert_eq!(protocol("ssl.PROTOCOL_SSLv2"), Some(ProtocolVersion::Ssl2));
        assert_eq!(protocol("ssl.PROTOCOL_TLSv1_2"), Some(ProtocolVersion::Tls12));
        assert_eq!(protocol("ssl.PROTOCOL_TLS"), None);
        assert_eq!(tls_version("ssl.TLSVersion.SSLv3"), Some(ProtocolVersion::Ssl3));
        assert_eq!(tls_version("ssl.TLSVersion.TLSv1_1"), Some(ProtocolVersion::Tls11));
    }
}
