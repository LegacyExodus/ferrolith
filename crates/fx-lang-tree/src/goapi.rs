//! Go's crypto APIs: what each documented name does.
//!
//! Names are the import path, a dot and the Go name: `crypto/sha256.New`.
//! Sources, read 2026-12-19: the documentation of Go 1.27.5's `crypto/...`
//! and of `golang.org/x/crypto` (pkg.go.dev), and CIRCL's source
//! (`github.com/cloudflare/circl`).

use fx_core::{ALGORITHMS, ProtocolVersion, Role};

/// Where an API's hash comes from.
#[derive(Clone, Copy, Debug)]
pub(crate) enum HashOf {
    /// It has none, or it is not told here.
    Nothing,
    /// The API fixes it.
    Fixed(&'static str),
    /// The argument in this place.
    Given(usize),
    /// The `Hash` field of the call's options.
    Options,
    /// Fixed by the name, and not in the registry.
    Other,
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
    /// The argument that is the key size in bits.
    pub(crate) bits: Option<usize>,
    /// The argument that holds options of this call, not a use of their own.
    pub(crate) options: Option<usize>,
}

/// What a call does. A number is the place of an argument.
#[derive(Clone, Copy, Debug)]
pub(crate) enum What {
    Plain(Plain),
    /// `aes.NewCipher(key)`: a block cipher, whose mode a later call sets.
    Block(Option<&'static str>),
    /// `cipher.NewGCM(block)`: a mode around the block cipher it is given.
    Mode(&'static str),
    /// `xts.NewCipher(aes.NewCipher, key)`: around a constructor.
    Xts,
    /// BLAKE2: a hash, or a MAC when the key in this place is not empty.
    Blake(&'static str, usize),
    /// `ecdsa.GenerateKey(curve, rand)`.
    Ecdsa(usize),
    /// `elliptic.GenerateKey(curve, rand)`: a key that may sign or agree.
    EcKey(usize),
    /// `elliptic.P256()`: a curve, for either.
    Curve(&'static str),
    /// A family whose parameter set is this argument.
    Set(&'static str, usize),
    /// `hpke.DHKEM(ecdh.X25519())`.
    DhKem,
    /// CIRCL's `hpke.NewSuite(KEM, KDF, AEAD)`.
    Hpke,
    /// CIRCL's `schemes.ByName("ML-KEM-768")`.
    Named(Role),
    /// NaCl's box: X25519, then XSalsa20-Poly1305.
    NaclBox,
}

const STD: &str = "go-crypto";
const X: &str = "go-x-crypto";
const CIRCL: &str = "cloudflare-circl";

const SIGN: Option<Role> = Some(Role::DigitalSignature);
const AGREE: Option<Role> = Some(Role::KeyEstablishment);
const ENCRYPT: Option<Role> = Some(Role::AsymmetricEncryption);
const CIPHER: Option<Role> = Some(Role::SymmetricEncryption);

const fn plain(id: Option<&'static str>, role: Option<Role>) -> Plain {
    Plain {
        id,
        role,
        mode: None,
        padding: None,
        hash: HashOf::Nothing,
        bits: None,
        options: None,
    }
}

const fn is(id: &'static str, role: Option<Role>) -> What {
    What::Plain(plain(Some(id), role))
}

/// Read, but outside the registry.
const fn unregistered(role: Option<Role>) -> What {
    What::Plain(plain(None, role))
}

const fn with_hash(id: &'static str, role: Role, hash: HashOf) -> What {
    What::Plain(Plain {
        hash,
        ..plain(Some(id), Some(role))
    })
}

const fn rsa(role: Option<Role>, padding: &'static str, hash: HashOf, options: Option<usize>) -> What {
    What::Plain(Plain {
        padding: Some(padding),
        hash,
        options,
        ..plain(Some("rsa"), role)
    })
}

const fn rsa_key(bits: usize) -> What {
    What::Plain(Plain {
        bits: Some(bits),
        ..plain(Some("rsa"), None)
    })
}

const fn aead(id: &'static str, mode: &'static str) -> What {
    What::Plain(Plain {
        mode: Some(mode),
        ..plain(Some(id), CIPHER)
    })
}

/// The import path and the name of `path`.
fn split(path: &str) -> (&str, &str) {
    let last = path.rfind('/').map_or(0, |i| i + 1);
    match path.get(last..).and_then(|p| p.find('.')) {
        Some(dot) => path.split_at(last + dot),
        None => (path, ""),
    }
}

/// Whether a package is one this reader knows.
pub(crate) fn ours(package: &str) -> bool {
    package == "crypto" || ["crypto/", X_PATH, CIRCL_PATH].iter().any(|p| package.starts_with(p))
}

const X_PATH: &str = "golang.org/x/crypto/";
const CIRCL_PATH: &str = "github.com/cloudflare/circl/";

/// `sha256.New` of `crypto/sha256.New`.
pub(crate) fn spelled(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Who makes the API at `path`.
pub(crate) fn provider(path: &str) -> &'static str {
    if path.starts_with(CIRCL_PATH) {
        CIRCL
    } else if path.starts_with(X_PATH) {
        X
    } else {
        STD
    }
}

/// The effect of calling `path`.
pub(crate) fn api(path: &str) -> Option<What> {
    let (package, name) = split(path);
    let name = name.strip_prefix('.')?;
    if let Some(p) = package.strip_prefix(CIRCL_PATH) {
        return circl(p, name);
    }
    if let Some(p) = package.strip_prefix(X_PATH) {
        return extended(p, name);
    }
    if package == "crypto" {
        // `crypto.SHA256.New()`
        let id = crypto_hash(name.strip_suffix(".New")?)?;
        return Some(What::Plain(plain(id, Some(Role::Hash))));
    }
    standard(package.strip_prefix("crypto/")?, name)
}

/// Hash packages both modules share in shape: `New*` and `Sum*`.
fn digest(package: &str, name: &str) -> Option<Option<&'static str>> {
    Some(Some(match (package, name) {
        ("md4", "New") => "md4",
        ("md5", "New" | "Sum") => "md5",
        ("sha1", "New" | "Sum") => "sha-1",
        ("sha256", "New" | "Sum256") => "sha-256",
        ("sha256", "New224" | "Sum224") => "sha-224",
        ("sha512", "New" | "Sum512") => "sha-512",
        ("sha512", "New384" | "Sum384") => "sha-384",
        ("sha512", "New512_224" | "Sum512_224") => "sha-512/224",
        ("sha512", "New512_256" | "Sum512_256") => "sha-512/256",
        ("sha3", "New224" | "Sum224") => "sha3-224",
        ("sha3", "New256" | "Sum256") => "sha3-256",
        ("sha3", "New384" | "Sum384") => "sha3-384",
        ("sha3", "New512" | "Sum512") => "sha3-512",
        ("sha3", "NewSHAKE128" | "SumSHAKE128" | "NewShake128" | "ShakeSum128") => "shake128",
        ("sha3", "NewSHAKE256" | "SumSHAKE256" | "NewShake256" | "ShakeSum256") => "shake256",
        // Keccak before its padding changed, and SHAKE with a name.
        (
            "sha3",
            "NewLegacyKeccak256" | "NewLegacyKeccak512" | "NewCSHAKE128" | "NewCSHAKE256" | "NewCShake128"
            | "NewCShake256",
        ) => return Some(None),
        ("ripemd160", "New") => "ripemd-160",
        _ => return None,
    }))
}

fn standard(package: &str, name: &str) -> Option<What> {
    if package != "md4"
        && package != "ripemd160"
        && let Some(id) = digest(package, name)
    {
        return Some(What::Plain(plain(id, Some(Role::Hash))));
    }
    Some(match (package, name) {
        ("hmac", "New") => with_hash("hmac", Role::Mac, HashOf::Given(0)),
        ("hkdf", "Key" | "Extract" | "Expand") => with_hash("hkdf", Role::Kdf, HashOf::Given(0)),
        ("pbkdf2", "Key") => with_hash("pbkdf2", Role::Kdf, HashOf::Given(0)),
        ("aes", "NewCipher") => What::Block(Some("aes")),
        ("des", "NewCipher") => What::Block(Some("des")),
        ("des", "NewTripleDESCipher") => What::Block(Some("3des")),
        ("rc4", "NewCipher") => is("rc4", CIPHER),
        ("cipher", "NewGCM" | "NewGCMWithNonceSize" | "NewGCMWithTagSize" | "NewGCMWithRandomNonce") => {
            What::Mode("gcm")
        }
        ("cipher", "NewCBCEncrypter" | "NewCBCDecrypter") => What::Mode("cbc"),
        ("cipher", "NewCFBEncrypter" | "NewCFBDecrypter") => What::Mode("cfb"),
        ("cipher", "NewCTR") => What::Mode("ctr"),
        ("cipher", "NewOFB") => What::Mode("ofb"),
        ("rsa", "GenerateKey") => rsa_key(1),
        ("rsa", "GenerateMultiPrimeKey") => rsa_key(2),
        ("rsa", "SignPKCS1v15") => rsa(SIGN, "pkcs1-v1_5", HashOf::Given(2), None),
        ("rsa", "VerifyPKCS1v15") => rsa(SIGN, "pkcs1-v1_5", HashOf::Given(1), None),
        ("rsa", "SignPSS") => rsa(SIGN, "pss", HashOf::Given(2), Some(4)),
        ("rsa", "VerifyPSS") => rsa(SIGN, "pss", HashOf::Given(1), Some(4)),
        ("rsa", "EncryptOAEP" | "DecryptOAEP") => rsa(ENCRYPT, "oaep", HashOf::Given(0), None),
        ("rsa", "EncryptOAEPWithOptions") => rsa(ENCRYPT, "oaep", HashOf::Options, Some(3)),
        ("rsa", "EncryptPKCS1v15" | "DecryptPKCS1v15" | "DecryptPKCS1v15SessionKey") => {
            rsa(ENCRYPT, "pkcs1-v1_5", HashOf::Nothing, None)
        }
        ("dsa", "GenerateKey" | "GenerateParameters" | "Sign" | "Verify") => is("dsa", SIGN),
        ("ecdsa", "GenerateKey" | "ParseRawPrivateKey" | "ParseUncompressedPublicKey") => What::Ecdsa(0),
        ("ecdsa", "Sign" | "SignASN1" | "Verify" | "VerifyASN1") => is("ecdsa", SIGN),
        ("elliptic", "GenerateKey") => What::EcKey(0),
        ("elliptic", "P224" | "P256" | "P384" | "P521") => What::Curve(curve_name(name)?),
        ("ecdh", "X25519") => is("x25519", AGREE),
        ("ecdh", "P256") => is("ecdh-p256", AGREE),
        ("ecdh", "P384") => is("ecdh-p384", AGREE),
        ("ecdh", "P521") => is("ecdh-p521", AGREE),
        ("ed25519", _) => return ed25519(name),
        ("mlkem", "GenerateKey768" | "NewDecapsulationKey768" | "NewEncapsulationKey768") => is("ml-kem-768", AGREE),
        ("mlkem", "GenerateKey1024" | "NewDecapsulationKey1024" | "NewEncapsulationKey1024") => {
            is("ml-kem-1024", AGREE)
        }
        ("mldsa", "GenerateKey" | "NewPrivateKey" | "NewPublicKey") => What::Set("ml-dsa", 0),
        ("mldsa", "Verify") => is("ml-dsa", SIGN),
        ("mldsa", _) => is(set(&format!("crypto/mldsa.{name}"))?, SIGN),
        ("hpke", "DHKEM") => What::DhKem,
        ("hpke", "MLKEM768") => is("ml-kem-768", AGREE),
        ("hpke", "MLKEM1024") => is("ml-kem-1024", AGREE),
        // Not the TLS hybrids: another way to combine the two secrets.
        ("hpke", "MLKEM768X25519" | "MLKEM768P256" | "MLKEM1024P384") => unregistered(AGREE),
        ("hpke", "HKDFSHA256") => with_hash("hkdf", Role::Kdf, HashOf::Fixed("sha-256")),
        ("hpke", "HKDFSHA384") => with_hash("hkdf", Role::Kdf, HashOf::Fixed("sha-384")),
        ("hpke", "HKDFSHA512") => with_hash("hkdf", Role::Kdf, HashOf::Fixed("sha-512")),
        ("hpke", "SHAKE128" | "SHAKE256") => unregistered(Some(Role::Kdf)),
        ("hpke", "AES128GCM") => aead("aes-128", "gcm"),
        ("hpke", "AES256GCM") => aead("aes-256", "gcm"),
        ("hpke", "ChaCha20Poly1305") => is("chacha20-poly1305", CIPHER),
        _ => return None,
    })
}

/// The same names in the standard library, in x/crypto and in CIRCL.
fn ed25519(name: &str) -> Option<What> {
    matches!(
        name,
        "GenerateKey" | "NewKeyFromSeed" | "Sign" | "Verify" | "VerifyWithOptions" | "PrivateKey" | "PublicKey"
    )
    .then_some(is("ed25519", SIGN))
}

/// `golang.org/x/crypto`.
fn extended(package: &str, name: &str) -> Option<What> {
    if matches!(package, "md4" | "ripemd160" | "sha3")
        && let Some(id) = digest(package, name)
    {
        return Some(What::Plain(plain(id, Some(Role::Hash))));
    }
    Some(match (package, name) {
        ("hkdf", "New" | "Extract" | "Expand") => with_hash("hkdf", Role::Kdf, HashOf::Given(0)),
        ("pbkdf2", "Key") => with_hash("pbkdf2", Role::Kdf, HashOf::Given(4)),
        ("scrypt", "Key") => is("scrypt", Some(Role::Kdf)),
        ("bcrypt", "GenerateFromPassword" | "CompareHashAndPassword") => is("bcrypt", Some(Role::Kdf)),
        ("argon2", "Key") => is("argon2i", Some(Role::Kdf)),
        ("argon2", "IDKey") => is("argon2id", Some(Role::Kdf)),
        ("blake2b", "New256" | "New384" | "New512") => What::Blake("blake2b", 0),
        ("blake2b", "New" | "NewXOF") => What::Blake("blake2b", 1),
        ("blake2b", "Sum256" | "Sum384" | "Sum512") => is("blake2b", Some(Role::Hash)),
        ("blake2s", "New256") => What::Blake("blake2s", 0),
        // It refuses to go without a key.
        ("blake2s", "New128") => is("blake2s", Some(Role::Mac)),
        ("blake2s", "NewXOF") => What::Blake("blake2s", 1),
        ("blake2s", "Sum256") => is("blake2s", Some(Role::Hash)),
        ("chacha20", "NewUnauthenticatedCipher") => is("chacha20", CIPHER),
        ("chacha20poly1305", "New") => is("chacha20-poly1305", CIPHER),
        // XChaCha20-Poly1305, XSalsa20-Poly1305 and Salsa20 have no id.
        ("chacha20poly1305", "NewX") | ("salsa20", "XORKeyStream") | ("nacl/secretbox", "Seal" | "Open") => {
            unregistered(CIPHER)
        }
        ("poly1305", "New" | "Sum" | "Verify") => is("poly1305", Some(Role::Mac)),
        ("curve25519", "X25519" | "ScalarMult" | "ScalarBaseMult") => is("x25519", AGREE),
        ("nacl/box", "GenerateKey" | "Precompute") => is("x25519", AGREE),
        ("nacl/box", "Seal" | "Open" | "SealAnonymous" | "OpenAnonymous") => What::NaclBox,
        ("nacl/box", "SealAfterPrecomputation" | "OpenAfterPrecomputation") => unregistered(CIPHER),
        ("nacl/sign", "GenerateKey" | "Sign" | "Open") => is("ed25519", SIGN),
        // HMAC-SHA-512, cut to 32 bytes.
        ("nacl/auth", "Sum" | "Verify") => with_hash("hmac", Role::Mac, HashOf::Fixed("sha-512")),
        ("ed25519", _) => return ed25519(name),
        ("blowfish", "NewCipher" | "NewSaltedCipher") => What::Block(Some("blowfish")),
        ("cast5" | "twofish" | "tea" | "xtea", "NewCipher") | ("tea", "NewCipherWithRounds") => What::Block(None),
        ("xts", "NewCipher") => What::Xts,
        _ => return None,
    })
}

/// Cloudflare's CIRCL, where a package is one parameter set.
fn circl(package: &str, name: &str) -> Option<What> {
    // Go lets only CIRCL itself import these: the call is inside its own API.
    if package.ends_with("/internal") {
        return None;
    }
    let kem = matches!(
        name,
        "GenerateKeyPair" | "NewKeyFromSeed" | "Scheme" | "DeriveKeyPair" | "Encapsulate" | "Decapsulate"
    );
    let sign = matches!(
        name,
        "GenerateKey"
            | "NewKeyFromSeed"
            | "Scheme"
            | "Sign"
            | "SignTo"
            | "SignPh"
            | "SignWithCtx"
            | "Verify"
            | "VerifyAny"
            | "VerifyPh"
            | "VerifyWithCtx"
    );
    Some(match (package, name) {
        ("kem/mlkem/mlkem512", _) if kem => is("ml-kem-512", AGREE),
        ("kem/mlkem/mlkem768", _) if kem => is("ml-kem-768", AGREE),
        ("kem/mlkem/mlkem1024", _) if kem => is("ml-kem-1024", AGREE),
        ("kem/hybrid", "X25519MLKEM768") => is("x25519mlkem768", AGREE),
        ("kem/hybrid", "Kyber768X25519") => is("x25519kyber768draft00", AGREE),
        ("kem/hybrid", "Kyber512X25519" | "Kyber768X448" | "Kyber1024X448" | "P256Kyber768Draft00") => {
            unregistered(AGREE)
        }
        // Kyber before ML-KEM, and what did not become a standard.
        (p, _)
            if kem
                && (p == "kem/xwing"
                    || ["kem/kyber/", "kem/frodo/", "kem/sike/"]
                        .iter()
                        .any(|x| p.starts_with(x))) =>
        {
            unregistered(AGREE)
        }
        ("sign/mldsa/mldsa44", _) if sign => is("ml-dsa-44", SIGN),
        ("sign/mldsa/mldsa65", _) if sign => is("ml-dsa-65", SIGN),
        ("sign/mldsa/mldsa87", _) if sign => is("ml-dsa-87", SIGN),
        (p, _) if sign && (p.starts_with("sign/dilithium/") || p.starts_with("sign/eddilithium")) => unregistered(SIGN),
        ("sign/slhdsa", "GenerateKey") => What::Set("slh-dsa", 1),
        ("sign/slhdsa", "SignDeterministic" | "SignRandomized" | "Verify") => is("slh-dsa", SIGN),
        ("sign/ed25519", _) if sign => is("ed25519", SIGN),
        ("sign/ed448", _) if sign => is("ed448", SIGN),
        ("dh/x25519", "KeyGen" | "Shared") => is("x25519", AGREE),
        ("dh/x448", "KeyGen" | "Shared") => is("x448", AGREE),
        ("hpke", "NewSuite") => What::Hpke,
        ("kem/schemes", "ByName") => What::Named(Role::KeyEstablishment),
        ("sign/schemes", "ByName") => What::Named(Role::DigitalSignature),
        _ => return None,
    })
}

/// A hash passed as a value: its constructor, or a constant of `crypto`.
pub(crate) fn hash_object(path: &str) -> Option<Option<&'static str>> {
    let (package, name) = split(path);
    let name = name.strip_prefix('.')?;
    if package == "crypto" {
        return crypto_hash(name.strip_suffix(".New").unwrap_or(name));
    }
    let last = package
        .strip_prefix("crypto/")
        .or_else(|| package.strip_prefix(X_PATH))?;
    name.starts_with("New").then(|| digest(last, name))?
}

/// A value that names an algorithm wherever it is passed: a hash, or a
/// certificate's signature.
pub(crate) fn passed(path: &str) -> Option<Plain> {
    match hash_object(path) {
        Some(id) => Some(plain(id, Some(Role::Hash))),
        None => certificate_signature(path),
    }
}

/// A name of ours, as a dot import may bring it.
pub(crate) fn is_known(path: &str) -> bool {
    api(path).is_some()
        || passed(path).is_some()
        || options(path).is_some()
        || set(path).is_some()
        || hpke(path).is_some()
        || tls_group(path).is_some()
        || tls_version(path).is_some()
        || path.starts_with("crypto/tls.TLS_")
        || matches!(path, "crypto/tls.Config" | "crypto/tls.CurveID")
}

/// A constant of `crypto.Hash`, or a signature that names no hash.
pub(crate) fn is_constant(name: &str) -> bool {
    crypto_hash(name).is_some() || name == "PureEd25519" || name.starts_with("MLDSA")
}

/// The constants of `crypto.Hash`.
fn crypto_hash(name: &str) -> Option<Option<&'static str>> {
    Some(Some(match name {
        "MD4" => "md4",
        "MD5" => "md5",
        "SHA1" => "sha-1",
        "SHA224" => "sha-224",
        "SHA256" => "sha-256",
        "SHA384" => "sha-384",
        "SHA512" => "sha-512",
        "RIPEMD160" => "ripemd-160",
        "SHA3_224" => "sha3-224",
        "SHA3_256" => "sha3-256",
        "SHA3_384" => "sha3-384",
        "SHA3_512" => "sha3-512",
        "SHA512_224" => "sha-512/224",
        "SHA512_256" => "sha-512/256",
        "BLAKE2s_256" => "blake2s",
        "BLAKE2b_256" | "BLAKE2b_384" | "BLAKE2b_512" => "blake2b",
        // Both digests, one after the other: TLS 1.1 signs it.
        "MD5SHA1" => return Some(None),
        _ => return None,
    }))
}

/// An `x509.SignatureAlgorithm`: the signature, its padding and its hash.
fn certificate_signature(path: &str) -> Option<Plain> {
    let name = path.strip_prefix("crypto/x509.")?;
    if let Some(id) = match name {
        "PureEd25519" => Some("ed25519"),
        "MLDSA44" => Some("ml-dsa-44"),
        "MLDSA65" => Some("ml-dsa-65"),
        "MLDSA87" => Some("ml-dsa-87"),
        _ => None,
    } {
        return Some(plain(Some(id), SIGN));
    }
    let (family, hash, padding) = match name.split_once("With")? {
        (hash, "RSA") => ("rsa", hash, Some("pkcs1-v1_5")),
        (hash, "RSAPSS") => ("rsa", hash, Some("pss")),
        ("ECDSA", hash) => ("ecdsa", hash, None),
        ("DSA", hash) => ("dsa", hash, None),
        _ => return None,
    };
    Some(Plain {
        padding,
        // MD2 has no id.
        hash: crypto_hash(hash).flatten().map_or(HashOf::Other, HashOf::Fixed),
        ..plain(Some(family), SIGN)
    })
}

/// Options that say how a key is used: `&rsa.PSSOptions{…}`, for the
/// `crypto.Signer` and `crypto.Decrypter` that take them.
pub(crate) fn options(path: &str) -> Option<Plain> {
    let (role, padding) = match path {
        "crypto/rsa.PSSOptions" => (SIGN, "pss"),
        "crypto/rsa.OAEPOptions" => (ENCRYPT, "oaep"),
        "crypto/rsa.PKCS1v15DecryptOptions" => (ENCRYPT, "pkcs1-v1_5"),
        _ => return None,
    };
    Some(Plain {
        padding: Some(padding),
        ..plain(Some("rsa"), role)
    })
}

/// A parameter set, by the name of its value.
pub(crate) fn set(path: &str) -> Option<&'static str> {
    if let Some(n) = path.strip_prefix("crypto/mldsa.MLDSA") {
        return registered(&format!("ml-dsa-{n}"));
    }
    let name = path.strip_prefix("github.com/cloudflare/circl/sign/slhdsa.")?;
    registered(&format!("slh-dsa-{}", name.to_ascii_lowercase().replace('_', "-")))
}

/// The id of this name, if it is one.
pub(crate) fn registered(name: &str) -> Option<&'static str> {
    ALGORITHMS.iter().map(|a| a.id).find(|id| *id == name)
}

/// The curves of `elliptic`, as [`crate::jca::curve`] reads them.
fn curve_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "P224" => "p-224",
        "P256" => "p-256",
        "P384" => "p-384",
        "P521" => "p-521",
        _ => return None,
    })
}

/// The parts of CIRCL's HPKE suite, in the order `NewSuite` takes them.
pub(crate) const HPKE: [Role; 3] = [Role::KeyEstablishment, Role::Kdf, Role::SymmetricEncryption];

pub(crate) fn hpke(path: &str) -> Option<Plain> {
    let name = path.strip_prefix("github.com/cloudflare/circl/hpke.")?;
    let part = |id, role| plain(id, Some(role));
    Some(match name {
        "KEM_P256_HKDF_SHA256" => part(Some("ecdh-p256"), Role::KeyEstablishment),
        "KEM_P384_HKDF_SHA384" => part(Some("ecdh-p384"), Role::KeyEstablishment),
        "KEM_P521_HKDF_SHA512" => part(Some("ecdh-p521"), Role::KeyEstablishment),
        "KEM_X25519_HKDF_SHA256" => part(Some("x25519"), Role::KeyEstablishment),
        "KEM_X448_HKDF_SHA512" => part(Some("x448"), Role::KeyEstablishment),
        "KEM_X25519_KYBER768_DRAFT00" => part(Some("x25519kyber768draft00"), Role::KeyEstablishment),
        "KEM_XWING" => part(None, Role::KeyEstablishment),
        "KDF_HKDF_SHA256" | "KDF_HKDF_SHA384" | "KDF_HKDF_SHA512" => Plain {
            hash: match name {
                "KDF_HKDF_SHA256" => HashOf::Fixed("sha-256"),
                "KDF_HKDF_SHA384" => HashOf::Fixed("sha-384"),
                _ => HashOf::Fixed("sha-512"),
            },
            ..part(Some("hkdf"), Role::Kdf)
        },
        "AEAD_AES128GCM" | "AEAD_AES256GCM" => Plain {
            mode: Some("gcm"),
            ..part(
                Some(if name == "AEAD_AES128GCM" { "aes-128" } else { "aes-256" }),
                Role::SymmetricEncryption,
            )
        },
        "AEAD_ChaCha20Poly1305" => part(Some("chacha20-poly1305"), Role::SymmetricEncryption),
        _ => return None,
    })
}

/// A `tls.CurveID`.
pub(crate) fn tls_group(path: &str) -> Option<&'static str> {
    Some(match path.strip_prefix("crypto/tls.")? {
        "X25519" => "x25519",
        "CurveP256" => "ecdh-p256",
        "CurveP384" => "ecdh-p384",
        "CurveP521" => "ecdh-p521",
        "X25519MLKEM768" => "x25519mlkem768",
        "SecP256r1MLKEM768" => "secp256r1mlkem768",
        "SecP384r1MLKEM1024" => "secp384r1mlkem1024",
        "MLKEM1024" => "ml-kem-1024",
        _ => return None,
    })
}

pub(crate) fn tls_version(path: &str) -> Option<ProtocolVersion> {
    Some(match path.strip_prefix("crypto/tls.Version")? {
        "SSL30" => ProtocolVersion::Ssl3,
        "TLS10" => ProtocolVersion::Tls10,
        "TLS11" => ProtocolVersion::Tls11,
        "TLS12" => ProtocolVersion::Tls12,
        "TLS13" => ProtocolVersion::Tls13,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One word for what a name does: id, role, then what else is set.
    fn say(p: &Plain) -> String {
        let role = match p.role {
            None => "any",
            Some(Role::Hash) => "hash",
            Some(Role::Mac) => "mac",
            Some(Role::Kdf) => "kdf",
            Some(Role::DigitalSignature) => "sign",
            Some(Role::KeyEstablishment) => "agree",
            Some(Role::AsymmetricEncryption) => "encrypt",
            Some(Role::SymmetricEncryption) => "cipher",
            Some(_) => "?",
        };
        let mut out = format!("{}:{role}", p.id.unwrap_or("-"));
        for x in [p.mode, p.padding].into_iter().flatten() {
            out += &format!(":{x}");
        }
        match p.hash {
            HashOf::Nothing => {}
            HashOf::Other => out += ":?",
            HashOf::Fixed(id) => out += &format!(":{id}"),
            HashOf::Given(n) => out += &format!(":hash@{n}"),
            HashOf::Options => out += ":hash@options",
        }
        if let Some(n) = p.bits {
            out += &format!(":bits@{n}");
        }
        if let Some(n) = p.options {
            out += &format!(":options@{n}");
        }
        for id in [p.id, if let HashOf::Fixed(h) = p.hash { Some(h) } else { None }] {
            assert!(
                id.is_none_or(|id| registered(id).is_some()),
                "{id:?} is not in the registry"
            );
        }
        out
    }

    fn effect(path: &str) -> String {
        match api(path) {
            None => "none".to_owned(),
            Some(What::Plain(p)) => say(&p),
            Some(What::Block(id)) => {
                assert!(id.is_none_or(|id| registered(id).is_some()), "{path}");
                format!("block:{}", id.unwrap_or("-"))
            }
            Some(What::Mode(m)) => format!("mode:{m}"),
            Some(What::Xts) => "xts".to_owned(),
            Some(What::Blake(id, n)) => format!("{id}:key@{n}"),
            Some(What::Ecdsa(n)) => format!("ecdsa:curve@{n}"),
            Some(What::EcKey(n)) => format!("ec:curve@{n}"),
            Some(What::Curve(c)) => format!("curve:{c}"),
            Some(What::Set(id, n)) => format!("{id}:set@{n}"),
            Some(What::DhKem) => "dhkem".to_owned(),
            Some(What::Hpke) => "hpke".to_owned(),
            Some(What::Named(_)) => "by-name".to_owned(),
            Some(What::NaclBox) => "box".to_owned(),
        }
    }

    /// `package name,name=effect …`, one package a line.
    fn check(prefix: &str, table: &str, effect: fn(&str) -> String) {
        for line in table.trim().lines() {
            let mut words = line.split_whitespace();
            let package = words.next().expect("a package");
            for pair in words {
                let (names, want) = pair.split_once('=').expect("names=effect");
                for name in names.split(',') {
                    let path = format!("{prefix}{package}.{name}");
                    assert_eq!(effect(&path), want, "{path}");
                }
            }
        }
    }

    /// The documentation of Go 1.27.5.
    #[test]
    fn the_standard_library() {
        check(
            "crypto/",
            "
            md5 New,Sum=md5:hash Size,new=none
            sha1 New,Sum=sha-1:hash
            sha256 New,Sum256=sha-256:hash New224,Sum224=sha-224:hash
            sha512 New,Sum512=sha-512:hash New384,Sum384=sha-384:hash New512_224,Sum512_224=sha-512/224:hash
            sha512 New512_256,Sum512_256=sha-512/256:hash
            sha3 New224,Sum224=sha3-224:hash New256,Sum256=sha3-256:hash New384,Sum384=sha3-384:hash
            sha3 New512,Sum512=sha3-512:hash NewSHAKE128,SumSHAKE128=shake128:hash
            sha3 NewSHAKE256,SumSHAKE256=shake256:hash NewCSHAKE128,NewCSHAKE256=-:hash
            md4 New=none
            ripemd160 New=none
            hmac New=hmac:mac:hash@0 Equal=none
            hkdf Key,Extract,Expand=hkdf:kdf:hash@0
            pbkdf2 Key=pbkdf2:kdf:hash@0
            rc4 NewCipher=rc4:cipher
            aes NewCipher=block:aes
            des NewCipher=block:des NewTripleDESCipher=block:3des
            cipher NewGCM,NewGCMWithNonceSize,NewGCMWithTagSize,NewGCMWithRandomNonce=mode:gcm
            cipher NewCBCEncrypter,NewCBCDecrypter=mode:cbc NewCFBEncrypter,NewCFBDecrypter=mode:cfb
            cipher NewCTR=mode:ctr NewOFB=mode:ofb
            rsa GenerateKey=rsa:any:bits@1 GenerateMultiPrimeKey=rsa:any:bits@2
            rsa SignPKCS1v15=rsa:sign:pkcs1-v1_5:hash@2 VerifyPKCS1v15=rsa:sign:pkcs1-v1_5:hash@1
            rsa SignPSS=rsa:sign:pss:hash@2:options@4 VerifyPSS=rsa:sign:pss:hash@1:options@4
            rsa EncryptOAEP,DecryptOAEP=rsa:encrypt:oaep:hash@0
            rsa EncryptOAEPWithOptions=rsa:encrypt:oaep:hash@options:options@3
            rsa EncryptPKCS1v15,DecryptPKCS1v15,DecryptPKCS1v15SessionKey=rsa:encrypt:pkcs1-v1_5
            dsa GenerateKey,GenerateParameters,Sign,Verify=dsa:sign
            ecdsa GenerateKey,ParseRawPrivateKey,ParseUncompressedPublicKey=ecdsa:curve@0
            ecdsa Sign,SignASN1,Verify,VerifyASN1=ecdsa:sign
            elliptic GenerateKey=ec:curve@0 P224=curve:p-224 P256=curve:p-256 P384=curve:p-384 P521=curve:p-521
            ecdh X25519=x25519:agree P256=ecdh-p256:agree P384=ecdh-p384:agree P521=ecdh-p521:agree
            ed25519 GenerateKey,NewKeyFromSeed,Sign,Verify,VerifyWithOptions,PrivateKey,PublicKey=ed25519:sign
            mlkem GenerateKey768,NewDecapsulationKey768,NewEncapsulationKey768=ml-kem-768:agree
            mlkem GenerateKey1024,NewDecapsulationKey1024,NewEncapsulationKey1024=ml-kem-1024:agree
            mldsa GenerateKey,NewPrivateKey,NewPublicKey=ml-dsa:set@0 Verify=ml-dsa:sign
            mldsa MLDSA44=ml-dsa-44:sign MLDSA65=ml-dsa-65:sign MLDSA87=ml-dsa-87:sign MLDSA99=none
            hpke DHKEM=dhkem MLKEM768=ml-kem-768:agree MLKEM1024=ml-kem-1024:agree
            hpke MLKEM768X25519,MLKEM768P256,MLKEM1024P384=-:agree SHAKE128,SHAKE256=-:kdf
            hpke HKDFSHA256=hkdf:kdf:sha-256 HKDFSHA384=hkdf:kdf:sha-384 HKDFSHA512=hkdf:kdf:sha-512
            hpke AES128GCM=aes-128:cipher:gcm AES256GCM=aes-256:cipher:gcm
            hpke ChaCha20Poly1305=chacha20-poly1305:cipher ExportOnly=none
            rand Read=none
            ",
            effect,
        );
    }

    #[test]
    fn x_crypto() {
        check(
            X_PATH,
            "
            argon2 Key=argon2i:kdf IDKey=argon2id:kdf
            bcrypt GenerateFromPassword,CompareHashAndPassword=bcrypt:kdf Cost=none
            blake2b New256,New384,New512=blake2b:key@0 New,NewXOF=blake2b:key@1 Sum256,Sum384,Sum512=blake2b:hash
            blake2s New128=blake2s:mac New256=blake2s:key@0 NewXOF=blake2s:key@1 Sum256=blake2s:hash
            blowfish NewCipher,NewSaltedCipher=block:blowfish
            cast5 NewCipher=block:-
            twofish NewCipher=block:-
            tea NewCipher,NewCipherWithRounds=block:-
            xtea NewCipher=block:-
            chacha20 NewUnauthenticatedCipher=chacha20:cipher
            chacha20poly1305 New=chacha20-poly1305:cipher NewX=-:cipher
            curve25519 X25519,ScalarMult,ScalarBaseMult=x25519:agree
            ed25519 GenerateKey,Sign=ed25519:sign
            hkdf New,Extract,Expand=hkdf:kdf:hash@0
            md4 New=md4:hash
            ripemd160 New=ripemd-160:hash
            pbkdf2 Key=pbkdf2:kdf:hash@4
            poly1305 New,Sum,Verify=poly1305:mac
            nacl/box GenerateKey,Precompute=x25519:agree Seal,Open,SealAnonymous,OpenAnonymous=box
            nacl/box SealAfterPrecomputation,OpenAfterPrecomputation=-:cipher
            nacl/secretbox Seal,Open=-:cipher
            nacl/sign GenerateKey,Sign,Open=ed25519:sign
            nacl/auth Sum,Verify=hmac:mac:sha-512
            salsa20 XORKeyStream=-:cipher
            scrypt Key=scrypt:kdf
            sha3 New256,Sum256=sha3-256:hash NewShake128,ShakeSum128=shake128:hash
            sha3 NewShake256,ShakeSum256=shake256:hash
            sha3 NewLegacyKeccak256,NewLegacyKeccak512,NewCShake128,NewCShake256=-:hash
            xts NewCipher=xts
            md5 New=none
            ",
            effect,
        );
    }

    /// CIRCL's source in the corpus.
    #[test]
    fn cloudflare_circl() {
        check(
            CIRCL_PATH,
            "
            kem/mlkem/mlkem512 GenerateKeyPair,NewKeyFromSeed,Scheme=ml-kem-512:agree Sign=none
            kem/mlkem/mlkem768 GenerateKeyPair,Scheme=ml-kem-768:agree
            kem/mlkem/mlkem1024 GenerateKeyPair,Scheme=ml-kem-1024:agree
            kem/kyber/kyber768 GenerateKeyPair,Scheme=-:agree
            kem/frodo/frodo640shake Scheme=-:agree
            kem/sike/sikep434 Scheme=-:agree
            kem/xwing Encapsulate,Decapsulate,DeriveKeyPair=-:agree
            kem/hybrid X25519MLKEM768=x25519mlkem768:agree Kyber768X25519=x25519kyber768draft00:agree
            kem/hybrid Kyber512X25519,Kyber768X448,Kyber1024X448,P256Kyber768Draft00=-:agree
            sign/mldsa/mldsa44 GenerateKey,SignTo,Verify,Scheme=ml-dsa-44:sign
            sign/mldsa/mldsa65 GenerateKey,SignTo,Verify,Scheme=ml-dsa-65:sign
            sign/mldsa/mldsa87 GenerateKey,SignTo,Verify,Scheme=ml-dsa-87:sign
            sign/mldsa/mldsa44/internal SignTo=none
            sign/dilithium/mode3 GenerateKey,NewKeyFromSeed=-:sign
            sign/dilithium/mode3/internal GenerateKey=none
            sign/eddilithium2 SignTo,Scheme=-:sign
            sign/slhdsa GenerateKey=slh-dsa:set@1 SignDeterministic,SignRandomized,Verify=slh-dsa:sign
            sign/ed25519 SignPh,SignWithCtx,VerifyAny,VerifyPh,VerifyWithCtx=ed25519:sign
            sign/ed448 Sign,Verify=ed448:sign
            dh/x25519 KeyGen,Shared=x25519:agree
            dh/x448 KeyGen,Shared=x448:agree
            hpke NewSuite=hpke
            kem/schemes ByName=by-name All=none
            sign/schemes ByName=by-name
            ",
            effect,
        );
        check(
            CIRCL_PATH,
            "
            hpke KEM_P256_HKDF_SHA256=ecdh-p256:agree KEM_P384_HKDF_SHA384=ecdh-p384:agree
            hpke KEM_P521_HKDF_SHA512=ecdh-p521:agree KEM_X25519_HKDF_SHA256=x25519:agree
            hpke KEM_X448_HKDF_SHA512=x448:agree KEM_X25519_KYBER768_DRAFT00=x25519kyber768draft00:agree KEM_XWING=-:agree
            hpke KDF_HKDF_SHA256=hkdf:kdf:sha-256 KDF_HKDF_SHA384=hkdf:kdf:sha-384 KDF_HKDF_SHA512=hkdf:kdf:sha-512
            hpke AEAD_AES128GCM=aes-128:cipher:gcm AEAD_AES256GCM=aes-256:cipher:gcm
            hpke AEAD_ChaCha20Poly1305=chacha20-poly1305:cipher
            ",
            |path| hpke(path).as_ref().map_or_else(|| "none".to_owned(), say),
        );
    }

    /// What names an algorithm where it is passed.
    #[test]
    fn values() {
        let say_passed = |path: &str| passed(path).as_ref().map_or_else(|| "none".to_owned(), say);
        for pair in "MD4=md4 MD5=md5 SHA1=sha-1 SHA224=sha-224 SHA256=sha-256 SHA384=sha-384 SHA512=sha-512 \
                     SHA512_224=sha-512/224 SHA512_256=sha-512/256 RIPEMD160=ripemd-160 SHA3_224=sha3-224 \
                     SHA3_256=sha3-256 SHA3_384=sha3-384 SHA3_512=sha3-512 BLAKE2s_256=blake2s BLAKE2b_256=blake2b \
                     BLAKE2b_384=blake2b BLAKE2b_512=blake2b MD5SHA1=-"
            .split_whitespace()
        {
            let (name, want) = pair.split_once('=').expect("name=id");
            assert_eq!(say_passed(&format!("crypto.{name}")), format!("{want}:hash"), "{name}");
            assert_eq!(effect(&format!("crypto.{name}.New")), format!("{want}:hash"), "{name}");
            assert!(is_constant(name), "{name}");
        }
        assert_eq!(say_passed("crypto.Hash"), "none");
        check(
            "crypto/",
            "
            x509 SHA1WithRSA=rsa:sign:pkcs1-v1_5:sha-1 SHA256WithRSAPSS=rsa:sign:pss:sha-256
            x509 MD2WithRSA=rsa:sign:pkcs1-v1_5:? MD5WithRSA=rsa:sign:pkcs1-v1_5:md5 DSAWithSHA1=dsa:sign:sha-1
            x509 DSAWithSHA256=dsa:sign:sha-256 ECDSAWithSHA512=ecdsa:sign:sha-512 PureEd25519=ed25519:sign
            x509 MLDSA44=ml-dsa-44:sign MLDSA65=ml-dsa-65:sign MLDSA87=ml-dsa-87:sign
            x509 UnknownSignatureAlgorithm,RSA,NewCertPool=none
            sha256 New=sha-256:hash Sum256=none
            ",
            say_passed,
        );
        check(
            "crypto/",
            "
            rsa PSSOptions=rsa:sign:pss OAEPOptions=rsa:encrypt:oaep PKCS1v15DecryptOptions=rsa:encrypt:pkcs1-v1_5
            rsa PublicKey=none
            ",
            |path| options(path).as_ref().map_or_else(|| "none".to_owned(), say),
        );
    }

    #[test]
    fn tls() {
        let group = |path: &str| tls_group(path).unwrap_or("none").to_owned();
        check(
            "crypto/",
            "
            tls X25519=x25519 CurveP256=ecdh-p256 CurveP384=ecdh-p384 CurveP521=ecdh-p521 MLKEM1024=ml-kem-1024
            tls X25519MLKEM768=x25519mlkem768 SecP256r1MLKEM768=secp256r1mlkem768
            tls SecP384r1MLKEM1024=secp384r1mlkem1024 CurveID=none
            ",
            group,
        );
        let version = |path: &str| tls_version(path).map_or("none", |v| v.as_str()).to_owned();
        check(
            "crypto/",
            "
            tls VersionSSL30=ssl3 VersionTLS10=tls1.0 VersionTLS11=tls1.1 VersionTLS12=tls1.2 VersionTLS13=tls1.3
            tls VersionName,X25519=none
            ",
            version,
        );
    }

    #[test]
    fn packages_and_providers() {
        assert_eq!(split("crypto/sha256.New"), ("crypto/sha256", ".New"));
        assert_eq!(
            split("golang.org/x/crypto/md4.New"),
            ("golang.org/x/crypto/md4", ".New")
        );
        assert_eq!(split("crypto"), ("crypto", ""));
        for (path, want) in [
            ("crypto/md5.New", STD),
            ("golang.org/x/crypto/md4.New", X),
            ("github.com/cloudflare/circl/hpke.NewSuite", CIRCL),
        ] {
            assert_eq!(provider(path), want);
            assert!(ours(split(path).0));
        }
        assert!(ours("crypto"));
        for other in ["example.com/crypto/md5", "cryptography", "golang.org/x/cryptobyte"] {
            assert!(!ours(other), "{other}");
        }
    }
}
