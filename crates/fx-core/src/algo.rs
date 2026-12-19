//! The algorithm registry (ADR-0008): every [`AlgorithmId`] the engine may
//! emit or a pack may name. An id outside it cannot be built or read, so a
//! misspelt id fails loudly instead of silently matching nothing.
//!
//! An id names an algorithm at the grain where standards differ: a curve, a
//! parameter set or a hybrid. Sizes that vary freely (RSA, DH and DSA moduli,
//! AES modes) stay in the fact's `params`. Generic ids (`ecdsa`, `ml-kem`)
//! are for facts whose curve or parameter set is not resolved.

use crate::{AlgorithmId, Role};

/// One registered algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm {
    /// The canonical id.
    pub id: &'static str,
    /// The family, for grouping: `ecdsa` for `ecdsa-p384`.
    pub family: &'static str,
    /// The roles it can play. A fact with another role is a contract error.
    pub roles: &'static [Role],
    /// Broken by Shor's algorithm on a large quantum computer: classical
    /// public-key cryptography. Hybrids are not, while their PQ half holds.
    pub shor_vulnerable: bool,
}

use Role::{
    AsymmetricEncryption as Enc, DigitalSignature as Sig, Hash, Kdf, KeyEstablishment as Ke, Mac,
    SymmetricEncryption as Sym,
};

const fn alg(id: &'static str, family: &'static str, roles: &'static [Role], shor_vulnerable: bool) -> Algorithm {
    Algorithm {
        id,
        family,
        roles,
        shor_vulnerable,
    }
}

/// Every registered algorithm, sorted by id bytes (a test checks).
pub const ALGORITHMS: &[Algorithm] = &[
    alg("3des", "des", &[Sym], false),
    alg("aes", "aes", &[Sym], false),
    alg("aes-128", "aes", &[Sym], false),
    alg("aes-192", "aes", &[Sym], false),
    alg("aes-256", "aes", &[Sym], false),
    alg("argon2d", "argon2", &[Kdf], false),
    alg("argon2i", "argon2", &[Kdf], false),
    alg("argon2id", "argon2", &[Kdf], false),
    alg("bcrypt", "bcrypt", &[Kdf], false),
    alg("blake2b", "blake2", &[Hash, Mac], false),
    alg("blake2s", "blake2", &[Hash, Mac], false),
    alg("blake3", "blake3", &[Hash, Mac, Kdf], false),
    alg("blowfish", "blowfish", &[Sym], false),
    alg("bls12-381", "pairing", &[Sig], true),
    alg("bn254", "pairing", &[Sig], true),
    alg("chacha20", "chacha20", &[Sym], false),
    alg("chacha20-poly1305", "chacha20", &[Sym], false),
    alg("cmac", "cmac", &[Mac], false),
    alg("des", "des", &[Sym], false),
    alg("dh", "dh", &[Ke], true),
    alg("dsa", "dsa", &[Sig], true),
    alg("ecdh", "ecdh", &[Ke], true),
    alg("ecdh-brainpoolp256r1", "ecdh", &[Ke], true),
    alg("ecdh-brainpoolp384r1", "ecdh", &[Ke], true),
    alg("ecdh-brainpoolp512r1", "ecdh", &[Ke], true),
    alg("ecdh-p256", "ecdh", &[Ke], true),
    alg("ecdh-p384", "ecdh", &[Ke], true),
    alg("ecdh-p521", "ecdh", &[Ke], true),
    alg("ecdh-secp256k1", "ecdh", &[Ke], true),
    alg("ecdsa", "ecdsa", &[Sig], true),
    alg("ecdsa-brainpoolp256r1", "ecdsa", &[Sig], true),
    alg("ecdsa-brainpoolp384r1", "ecdsa", &[Sig], true),
    alg("ecdsa-brainpoolp512r1", "ecdsa", &[Sig], true),
    alg("ecdsa-p256", "ecdsa", &[Sig], true),
    alg("ecdsa-p384", "ecdsa", &[Sig], true),
    alg("ecdsa-p521", "ecdsa", &[Sig], true),
    alg("ecdsa-secp256k1", "ecdsa", &[Sig], true),
    alg("ed25519", "eddsa", &[Sig], true),
    alg("ed448", "eddsa", &[Sig], true),
    alg("hkdf", "hkdf", &[Kdf], false),
    alg("hmac", "hmac", &[Mac], false),
    alg("hss", "lms", &[Sig], false),
    alg("kmac128", "kmac", &[Mac], false),
    alg("kmac256", "kmac", &[Mac], false),
    alg("lms", "lms", &[Sig], false),
    alg("md4", "md4", &[Hash], false),
    alg("md5", "md5", &[Hash], false),
    alg("ml-dsa", "ml-dsa", &[Sig], false),
    alg("ml-dsa-44", "ml-dsa", &[Sig], false),
    alg("ml-dsa-65", "ml-dsa", &[Sig], false),
    alg("ml-dsa-87", "ml-dsa", &[Sig], false),
    alg("ml-kem", "ml-kem", &[Ke], false),
    alg("ml-kem-1024", "ml-kem", &[Ke], false),
    alg("ml-kem-512", "ml-kem", &[Ke], false),
    alg("ml-kem-768", "ml-kem", &[Ke], false),
    // RFC 10042 §2.3 (Informational, August 2026): PQ/T hybrid key exchange for SSH (B-02f).
    alg("mlkem1024nistp384-sha384", "hybrid-kem", &[Ke], false),
    alg("mlkem768nistp256-sha256", "hybrid-kem", &[Ke], false),
    alg("mlkem768x25519-sha256", "hybrid-kem", &[Ke], false),
    // No encryption: the NULL "cipher" of a suite that only authenticates
    // (TLS 1.3 integrity-only suites, RFC 9150; schema 1.2, for QUEUE A-61).
    alg("null-cipher", "null-cipher", &[Sym], false),
    alg("pbkdf2", "pbkdf2", &[Kdf], false),
    alg("poly1305", "poly1305", &[Mac], false),
    alg("rc2", "rc2", &[Sym], false),
    alg("rc4", "rc4", &[Sym], false),
    alg("ripemd-160", "ripemd", &[Hash], false),
    alg("rsa", "rsa", &[Ke, Sig, Enc], true),
    alg("scrypt", "scrypt", &[Kdf], false),
    alg("secp256r1mlkem768", "hybrid-kem", &[Ke], false),
    alg("secp384r1mlkem1024", "hybrid-kem", &[Ke], false),
    alg("sha-1", "sha1", &[Hash], false),
    alg("sha-224", "sha2", &[Hash], false),
    alg("sha-256", "sha2", &[Hash], false),
    alg("sha-384", "sha2", &[Hash], false),
    alg("sha-512", "sha2", &[Hash], false),
    alg("sha-512/224", "sha2", &[Hash], false),
    alg("sha-512/256", "sha2", &[Hash], false),
    alg("sha3-224", "sha3", &[Hash], false),
    alg("sha3-256", "sha3", &[Hash], false),
    alg("sha3-384", "sha3", &[Hash], false),
    alg("sha3-512", "sha3", &[Hash], false),
    alg("shake128", "sha3", &[Hash], false),
    alg("shake256", "sha3", &[Hash], false),
    alg("slh-dsa", "slh-dsa", &[Sig], false),
    alg("slh-dsa-sha2-128f", "slh-dsa", &[Sig], false),
    alg("slh-dsa-sha2-128s", "slh-dsa", &[Sig], false),
    alg("slh-dsa-sha2-192f", "slh-dsa", &[Sig], false),
    alg("slh-dsa-sha2-192s", "slh-dsa", &[Sig], false),
    alg("slh-dsa-sha2-256f", "slh-dsa", &[Sig], false),
    alg("slh-dsa-sha2-256s", "slh-dsa", &[Sig], false),
    alg("slh-dsa-shake-128f", "slh-dsa", &[Sig], false),
    alg("slh-dsa-shake-128s", "slh-dsa", &[Sig], false),
    alg("slh-dsa-shake-192f", "slh-dsa", &[Sig], false),
    alg("slh-dsa-shake-192s", "slh-dsa", &[Sig], false),
    alg("slh-dsa-shake-256f", "slh-dsa", &[Sig], false),
    alg("slh-dsa-shake-256s", "slh-dsa", &[Sig], false),
    alg("x25519", "xdh", &[Ke], true),
    alg("x25519kyber768draft00", "hybrid-kem", &[Ke], false),
    alg("x25519mlkem768", "hybrid-kem", &[Ke], false),
    alg("x448", "xdh", &[Ke], true),
    alg("xmss", "xmss", &[Sig], false),
    alg("xmss-mt", "xmss", &[Sig], false),
];

fn lookup(id: &str) -> Option<&'static Algorithm> {
    ALGORITHMS
        .binary_search_by(|a| a.id.cmp(id))
        .ok()
        .map(|i| &ALGORITHMS[i])
}

/// The `check` of [`AlgorithmId`]: registered ids only.
pub(crate) fn registered(id: &str) -> Result<(), String> {
    match lookup(id) {
        Some(_) => Ok(()),
        None => Err(format!("{id:?} is not in the algorithm registry (ADR-0008)")),
    }
}

impl AlgorithmId {
    /// Its registry entry.
    pub fn info(&self) -> &'static Algorithm {
        lookup(self.as_str()).expect("an AlgorithmId is registered when it is built")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_is_sorted_unique_and_well_formed() {
        assert!(
            ALGORITHMS.windows(2).all(|w| w[0].id < w[1].id),
            "sorted by bytes, unique"
        );
        for a in ALGORITHMS {
            assert!(crate::name::lower(a.id).is_ok() && a.id.len() <= 64, "{}", a.id);
            assert!(crate::name::lower(a.family).is_ok(), "{}", a.family);
            assert!(!a.roles.is_empty(), "{} has a role", a.id);
            assert!(a.roles.windows(2).all(|w| w[0] < w[1]), "{} roles sorted, unique", a.id);
            assert_eq!(AlgorithmId::new(a.id).expect("registered").info(), a);
        }
    }

    #[test]
    fn unregistered_ids_are_refused() {
        for bad in ["ecdsa-p-256", "RSA", "kyber768", "aes256", ""] {
            assert!(AlgorithmId::new(bad).is_err(), "{bad:?}");
        }
        assert!(
            serde_json::from_str::<AlgorithmId>("\"ecdsa-p-256\"").is_err(),
            "reading refuses it too"
        );
        assert!(serde_json::from_str::<AlgorithmId>("\"ecdsa-p256\"").is_ok());
    }

    #[test]
    fn shor_marks_classical_public_key_cryptography_only() {
        for id in [
            "rsa",
            "dsa",
            "dh",
            "ecdh-p384",
            "ecdsa-p384",
            "ed25519",
            "x25519",
            "bls12-381",
        ] {
            assert!(AlgorithmId::new(id).expect("registered").info().shor_vulnerable, "{id}");
        }
        for id in [
            "ml-kem-1024",
            "ml-dsa-87",
            "slh-dsa-sha2-128s",
            "lms",
            "x25519mlkem768",
            "mlkem768x25519-sha256",
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
            "aes-256",
            "sha-384",
            "hmac",
        ] {
            assert!(
                !AlgorithmId::new(id).expect("registered").info().shor_vulnerable,
                "{id}"
            );
        }
    }
}
