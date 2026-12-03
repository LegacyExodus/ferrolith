//! Hashes and content ids (ADR-0007).
//!
//! An id is the first 128 bits of SHA-256 over a domain-separated preimage.
//! The preimage is a list of tagged, length-prefixed fields, written by hand
//! rather than by a serializer, so no crate feature or field order can change
//! an id without a test noticing.

use sha2::{Digest, Sha256};
use std::fmt;

/// SHA-256 (FIPS 180-4) of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

macro_rules! hex_type {
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Wraps raw bytes.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Lowercase hex. Byte order and string order agree.
            pub fn to_hex(&self) -> String {
                to_hex(&self.0)
            }

            /// Parses lowercase hex of exactly the right length.
            pub fn from_hex(s: &str) -> Result<Self, crate::ContractError> {
                from_hex::<$len>(s).map(Self).ok_or_else(|| {
                    crate::ContractError::new(
                        stringify!($name),
                        format!("expected {} lowercase hex characters, got {s:?}", $len * 2),
                    )
                })
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_hex())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <String as ::serde::Deserialize>::deserialize(d)?;
                Self::from_hex(&s).map_err(<D::Error as ::serde::de::Error>::custom)
            }
        }
    };
}

hex_type! {
    /// A SHA-256 digest, such as the digest of the bytes a span covers.
    Digest256, 32
}
hex_type! {
    /// A fact's id: 128 bits, stable across runs, threads, OSes and line endings.
    FactId, 16
}
hex_type! {
    /// A finding's id: 128 bits over the rule and its sorted fact ids.
    FindingId, 16
}

impl Digest256 {
    /// The SHA-256 digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(sha256(bytes))
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

fn from_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (i, [hi, lo]) in pairs.iter().enumerate() {
        out[i] = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

/// A preimage under construction: tagged, length-prefixed fields.
///
/// Field layout: tag (u16, big-endian), length (u64, big-endian), bytes.
/// Optional values are omitted when absent, so adding a new optional field
/// later leaves every existing id unchanged (ADR-0007).
#[derive(Default)]
pub(crate) struct Preimage(Vec<u8>);

impl Preimage {
    pub(crate) fn field(&mut self, tag: u16, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&tag.to_be_bytes());
        self.0.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        self.0.extend_from_slice(bytes);
        self
    }

    pub(crate) fn opt(&mut self, tag: u16, bytes: Option<&[u8]>) -> &mut Self {
        if let Some(b) = bytes {
            self.field(tag, b);
        }
        self
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The first 16 bytes of SHA-256(domain || 0x00 || fields).
    pub(crate) fn id(&self, domain: &str) -> [u8; 16] {
        let mut h = Sha256::new();
        h.update(domain.as_bytes());
        h.update([0u8]);
        h.update(&self.0);
        let digest: [u8; 32] = h.finalize().into();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_fips_180_4_examples() {
        // FIPS 180-4 / NIST CSRC example values for "abc" and the empty string.
        assert_eq!(
            Digest256::of(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Digest256::of(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hex_round_trips_and_is_strict() {
        let id = FactId::from_bytes([0xab; 16]);
        assert_eq!(FactId::from_hex(&id.to_hex()), Ok(id));
        assert!(
            FactId::from_hex("AB".repeat(16).as_str()).is_err(),
            "uppercase is not canonical"
        );
        assert!(FactId::from_hex("ab").is_err());
        assert!(FactId::from_hex(&"zz".repeat(16)).is_err());
    }

    #[test]
    fn hex_order_is_byte_order() {
        let a = FactId::from_bytes([0x0f; 16]);
        let b = FactId::from_bytes([0xf0; 16]);
        assert!(a < b);
        assert!(a.to_hex() < b.to_hex());
    }

    #[test]
    fn preimage_fields_cannot_run_together() {
        let mut a = Preimage::default();
        a.field(1, b"ab").field(2, b"c");
        let mut b = Preimage::default();
        b.field(1, b"a").field(2, b"bc");
        assert_ne!(a.id("d"), b.id("d"));
        assert_ne!(a.id("d1"), a.id("d2"), "domains separate id kinds");
    }
}
