//! OpenSSH keys (QUEUE B-01b): public keys as one line of text
//! (`<type> <base64> [comment]`, as in `.pub`, `authorized_keys` and
//! `known_hosts`), and the private key format `openssh-key-v1` inside an
//! `OPENSSH PRIVATE KEY` PEM block (OpenSSH `PROTOCOL.key`).
//!
//! A key blob is RFC 4251 §5 data: `string` type, then the type's fields
//! (RFC 4253 §6.6 `ssh-rsa`, `ssh-dss`; RFC 5656 §3.1 `ecdsa-sha2-*`;
//! RFC 8709 §4 `ssh-ed25519`, `ssh-ed448`; OpenSSH `PROTOCOL.u2f` for the
//! `sk-` security-key types; `PROTOCOL.certkeys` for `-cert-v01` keys, whose
//! key fields follow a nonce). The blob's own type must equal the one the
//! line or file names.

use crate::der;

/// What a key blob says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SshKey {
    /// The registry id, or the type when the registry has none.
    pub(crate) id: Result<&'static str, String>,
    /// An RSA modulus's or a DSA prime's size.
    pub(crate) bits: Option<u64>,
}

/// The fields of a key type, after its type string (and a certificate's nonce).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fields {
    /// `mpint e, mpint n`.
    Rsa,
    /// `mpint p, q, g, y`.
    Dss,
    /// `string curve, string Q`, the curve as the type names it.
    Ecdsa(&'static str),
    /// `string key`, of this many bytes.
    Edwards(usize),
    /// A security key: the ECDSA or Ed25519 fields, then `string application`.
    SkEcdsa,
    SkEd25519,
}

/// Every key type read, its registry id and its fields.
const TYPES: [(&str, &str, Fields); 9] = [
    ("ssh-rsa", "rsa", Fields::Rsa),
    ("ssh-dss", "dsa", Fields::Dss),
    ("ecdsa-sha2-nistp256", "ecdsa-p256", Fields::Ecdsa("nistp256")),
    ("ecdsa-sha2-nistp384", "ecdsa-p384", Fields::Ecdsa("nistp384")),
    ("ecdsa-sha2-nistp521", "ecdsa-p521", Fields::Ecdsa("nistp521")),
    ("ssh-ed25519", "ed25519", Fields::Edwards(32)),
    ("ssh-ed448", "ed448", Fields::Edwards(57)),
    ("sk-ecdsa-sha2-nistp256@openssh.com", "ecdsa-p256", Fields::SkEcdsa),
    ("sk-ssh-ed25519@openssh.com", "ed25519", Fields::SkEd25519),
];

const CERT: &str = "-cert-v01@openssh.com";

/// The type `name` is, with whether it is a certificate.
fn kind(name: &[u8]) -> Option<(&'static str, Fields, bool)> {
    let name = std::str::from_utf8(name).ok()?;
    let (base, cert) = match name.strip_suffix(CERT) {
        Some(b) => (b, true),
        None => (name, false),
    };
    // `sk-…@openssh.com` certificates drop the base's `@openssh.com`.
    TYPES.iter().find_map(|&(t, id, f)| {
        let plain = t.strip_suffix("@openssh.com").unwrap_or(t);
        (t == base || (cert && plain == base)).then_some((id, f, cert))
    })
}

/// Whether `name` is a key type this module reads (for the line scan).
pub(crate) fn is_type(name: &[u8]) -> bool {
    kind(name).is_some()
}

/// RFC 4251 §5 `string`: a big-endian u32 length, then that many bytes.
fn string<'a>(b: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = b.get(*pos..*pos + 4)?;
    let n = usize::try_from(u32::from_be_bytes([len[0], len[1], len[2], len[3]])).ok()?;
    let start = *pos + 4;
    let s = b.get(start..start.checked_add(n)?)?;
    *pos = start + n;
    Some(s)
}

/// An `mpint`'s size: two's complement, so a positive one has its top bit clear.
fn mpint_bits(m: &[u8]) -> Option<u64> {
    crate::positive_bits(m)
}

/// Reads a key blob whose type must be `named`. `None` when it is not one:
/// another type, fields missing, or bytes left over (for a plain key).
pub(crate) fn key(blob: &[u8], named: &[u8]) -> Option<SshKey> {
    let mut pos = 0;
    let t = string(blob, &mut pos)?;
    if t != named {
        return None;
    }
    let (id, fields, cert) = kind(t)?;
    if cert {
        string(blob, &mut pos)?; // nonce
    }
    let mut bits = None;
    match fields {
        Fields::Rsa => {
            string(blob, &mut pos)?; // e
            bits = mpint_bits(string(blob, &mut pos)?);
        }
        Fields::Dss => {
            bits = mpint_bits(string(blob, &mut pos)?);
            for _ in 0..3 {
                string(blob, &mut pos)?; // q, g, y
            }
        }
        Fields::Ecdsa(curve) => {
            if string(blob, &mut pos)? != curve.as_bytes() {
                return None;
            }
            string(blob, &mut pos)?; // Q
        }
        Fields::Edwards(n) => {
            if string(blob, &mut pos)?.len() != n {
                return None;
            }
        }
        Fields::SkEcdsa => {
            if string(blob, &mut pos)? != b"nistp256" {
                return None;
            }
            string(blob, &mut pos)?; // Q
            string(blob, &mut pos)?; // application
        }
        Fields::SkEd25519 => {
            if string(blob, &mut pos)?.len() != 32 {
                return None;
            }
            string(blob, &mut pos)?; // application
        }
    }
    // A certificate goes on (serial, principals, signature…); a key ends here.
    if !cert && pos != blob.len() {
        return None;
    }
    Some(SshKey { id: Ok(id), bits })
}

/// One public key line's key: its type and blob, and where they are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) at: std::ops::Range<usize>,
    pub(crate) blob: Vec<u8>,
    pub(crate) named: Vec<u8>,
}

/// A byte that ends a type token on its left: whitespace, a quote, or what
/// separates it in configuration and code (`=`, `:`, `,`, `(`, `[`).
fn stops(b: u8) -> bool {
    b.is_ascii_whitespace() || b"\"'`=:,([".contains(&b)
}

fn base64ish(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// Every `<type> AAAA…` in `text`: a type this module reads, blanks, and a
/// base64 run that starts as every key blob starts (a length under 2^24,
/// `AAAA`). `found` gets the type's start, the run's end and the type; false stops.
fn scan(text: &[u8], mut found: impl FnMut(usize, usize, &[u8]) -> bool) {
    let mut from = 0;
    while let Some(i) = text.get(from..).and_then(|t| crate::pem::find(t, b"AAAA")) {
        let at = from + i;
        from = at + 4;
        // Blanks, then the type token, before the run.
        let mut j = at;
        while j > 0 && matches!(text.get(j - 1), Some(b' ' | b'\t')) {
            j -= 1;
        }
        if j == at {
            continue;
        }
        let mut k = j;
        while k > 0 && text.get(k - 1).is_some_and(|&b| !stops(b)) {
            k -= 1;
        }
        let Some(named) = text.get(k..j).filter(|t| is_type(t)) else {
            continue;
        };
        if at > 0 && text.get(at - 1).is_some_and(|&b| base64ish(b)) {
            continue;
        }
        let end = at
            + text
                .get(at..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&b| base64ish(b))
                .count();
        from = end;
        if !found(k, end, named) {
            return;
        }
    }
}

/// Whether `text` has a public key line (one pass, no decoding).
pub(crate) fn has_public(text: &[u8]) -> bool {
    let mut any = false;
    scan(text, |_, _, _| {
        any = true;
        false
    });
    any
}

/// Every public key line in `text` whose run decodes to a blob of its type
/// with something after the type. The rest are not keys: documentation's
/// `ssh-rsa AAAAB3NzaC1yc2E...` holds the type and nothing else.
pub(crate) fn public_lines(text: &[u8], max: usize, budget: &mut u64) -> Option<Vec<Line>> {
    let mut out = Vec::new();
    let mut spent = false;
    scan(text, |k, end, named| {
        // Every candidate costs budget before it is decoded (#97 review).
        let Some(left) = budget.checked_sub(1) else {
            spent = true;
            return false;
        };
        *budget = left;
        let run = text.get(k + named.len()..end).unwrap_or_default();
        let run = run.trim_ascii_start();
        if let Some(blob) = crate::pem::base64(run, max) {
            let mut pos = 0;
            if string(&blob, &mut pos) == Some(named) && pos < blob.len() {
                out.push(Line {
                    at: k..end,
                    blob,
                    named: named.to_vec(),
                });
            }
        }
        true
    });
    (!spent).then_some(out)
}

/// What an `openssh-key-v1` private key file says in the clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Private {
    pub(crate) cipher: String,
    pub(crate) kdf: String,
    /// Each public key, read; `Err` holds a type this module does not read.
    pub(crate) keys: Vec<Result<SshKey, String>>,
}

const MAGIC: &[u8] = b"openssh-key-v1\0";

/// Reads `openssh-key-v1`: the cipher, the KDF and each public key. Every
/// field must be there and nothing may follow the private section. Each key
/// costs one unit of `budget`.
pub(crate) fn private(b: &[u8], budget: &mut u64) -> Result<Private, der::Error> {
    let bad = |at: usize| der::Error::Bad(der::Bad(at));
    if !b.starts_with(MAGIC) {
        return Err(bad(0));
    }
    let mut pos = MAGIC.len();
    let text = |s: &[u8], at: usize| String::from_utf8(s.to_vec()).map_err(|_| bad(at));
    let cipher = text(string(b, &mut pos).ok_or(bad(pos))?, pos)?;
    let kdf = text(string(b, &mut pos).ok_or(bad(pos))?, pos)?;
    string(b, &mut pos).ok_or(bad(pos))?; // kdfoptions
    let n = b.get(pos..pos + 4).ok_or(bad(pos))?;
    let n = u32::from_be_bytes([n[0], n[1], n[2], n[3]]);
    pos += 4;
    let mut keys = Vec::new();
    for _ in 0..n {
        *budget = budget.checked_sub(1).ok_or(der::Error::Spent(der::Spent))?;
        let at = pos;
        let blob = string(b, &mut pos).ok_or(bad(at))?;
        let mut p = 0;
        let named = string(blob, &mut p).ok_or(bad(at))?;
        keys.push(if is_type(named) {
            Ok(key(blob, named).ok_or(bad(at))?)
        } else {
            Err(String::from_utf8_lossy(named).into_owned())
        });
    }
    string(b, &mut pos).ok_or(bad(pos))?; // the private section, maybe encrypted
    // An AEAD cipher's tag follows the section (sshkey.c, `authlen`).
    let tag = match cipher.as_str() {
        "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com" | "chacha20-poly1305@openssh.com" => 16,
        _ => 0,
    };
    if pos + tag != b.len() || keys.is_empty() {
        return Err(bad(pos));
    }
    Ok(Private { cipher, kdf, keys })
}

/// An OpenSSH cipher name (`ssh -Q cipher`) as a registry id and mode;
/// `None` for one the registry does not name.
pub(crate) fn cipher(name: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match name {
        "aes128-ctr" => ("aes-128", Some("ctr")),
        "aes192-ctr" => ("aes-192", Some("ctr")),
        "aes256-ctr" => ("aes-256", Some("ctr")),
        "aes128-cbc" => ("aes-128", Some("cbc")),
        "aes192-cbc" => ("aes-192", Some("cbc")),
        "aes256-cbc" => ("aes-256", Some("cbc")),
        "aes128-gcm@openssh.com" => ("aes-128", Some("gcm")),
        "aes256-gcm@openssh.com" => ("aes-256", Some("gcm")),
        "chacha20-poly1305@openssh.com" => ("chacha20-poly1305", None),
        "3des-cbc" => ("3des", Some("cbc")),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(v.len()).expect("small").to_be_bytes().to_vec();
        out.extend_from_slice(v);
        out
    }

    fn blob(parts: &[&[u8]]) -> Vec<u8> {
        parts.iter().flat_map(|p| s(p)).collect()
    }

    #[test]
    fn blobs_are_read_by_their_own_type() {
        let mut n = vec![0u8];
        n.extend([0xc5; 256]);
        let rsa = blob(&[b"ssh-rsa", &[1, 0, 1], &n]);
        assert_eq!(
            key(&rsa, b"ssh-rsa"),
            Some(SshKey {
                id: Ok("rsa"),
                bits: Some(2048)
            })
        );
        assert_eq!(key(&rsa, b"ssh-dss"), None, "the line names another type");
        let mut longer = rsa.clone();
        longer.push(0);
        assert_eq!(key(&longer, b"ssh-rsa"), None, "bytes left over");
        assert_eq!(key(&rsa[..rsa.len() - 1], b"ssh-rsa"), None, "cut short");
        let negative = blob(&[b"ssh-rsa", &[1, 0, 1], &[0x80, 1]]);
        assert_eq!(key(&negative, b"ssh-rsa").map(|k| k.bits), Some(None));
        let ed = blob(&[b"ssh-ed25519", &[7; 32]]);
        assert_eq!(key(&ed, b"ssh-ed25519").map(|k| k.id), Some(Ok("ed25519")));
        assert_eq!(key(&blob(&[b"ssh-ed25519", &[7; 31]]), b"ssh-ed25519"), None);
        let ec = blob(&[b"ecdsa-sha2-nistp384", b"nistp384", &[4; 97]]);
        assert_eq!(key(&ec, b"ecdsa-sha2-nistp384").map(|k| k.id), Some(Ok("ecdsa-p384")));
        let wrong_curve = blob(&[b"ecdsa-sha2-nistp384", b"nistp256", &[4; 65]]);
        assert_eq!(key(&wrong_curve, b"ecdsa-sha2-nistp384"), None);
        let sk = blob(&[b"sk-ssh-ed25519@openssh.com", &[7; 32], b"ssh:"]);
        assert_eq!(
            key(&sk, b"sk-ssh-ed25519@openssh.com").map(|k| k.id),
            Some(Ok("ed25519"))
        );
        let cert = blob(&[b"ssh-ed25519-cert-v01@openssh.com", &[9; 32], &[7; 32], &[0; 8]]);
        assert_eq!(
            key(&cert, b"ssh-ed25519-cert-v01@openssh.com").map(|k| k.id),
            Some(Ok("ed25519")),
            "a certificate's key follows its nonce; the rest is not read"
        );
        // An RSA certificate: the size is n's, not the nonce's or e's.
        let rsa_cert = blob(&[b"ssh-rsa-cert-v01@openssh.com", &[9; 32], &[1, 0, 1], &n, &[0; 8]]);
        assert_eq!(
            key(&rsa_cert, b"ssh-rsa-cert-v01@openssh.com").and_then(|k| k.bits),
            Some(2048)
        );
        let sk_cert = blob(&[b"sk-ssh-ed25519-cert-v01@openssh.com", &[9; 32], &[7; 32], b"ssh:"]);
        assert!(key(&sk_cert, b"sk-ssh-ed25519-cert-v01@openssh.com").is_some());
    }

    fn line(t: &str, b: &[u8]) -> String {
        let mut enc = String::new();
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for c in b.chunks(3) {
            let n = c.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)) << (8 * (3 - c.len()));
            for i in 0..=c.len() {
                enc.push(char::from(
                    A[usize::try_from((n >> (18 - 6 * i)) & 63).expect("6 bits")],
                ));
            }
            enc.push_str(&"=".repeat(3 - c.len()));
        }
        format!("{t} {enc}")
    }

    #[test]
    fn lines_are_found_where_keys_are_written() {
        let ed = blob(&[b"ssh-ed25519", &[7; 32]]);
        let l = line("ssh-ed25519", &ed);
        for text in [
            format!("{l} user@host\n"),
            format!("no-pty,from=\"10.0.0.0/8\" {l}\n"),
            format!("host.example,10.0.0.1 {l}\n"),
            format!("key: \"{l}\"\n"),
            format!("authorized = [\"{l}\"]\n"),
        ] {
            let found = public_lines(text.as_bytes(), 1 << 20, &mut 100).expect("budget");
            assert_eq!(found.len(), 1, "{text}");
            assert_eq!(text.get(found[0].at.clone()), Some(l.as_str()), "{text}");
            assert!(has_public(text.as_bytes()));
        }
        // Not keys: no type before the run, an unknown type, a run that is
        // not a blob of the type, and a type glued to a longer word.
        for text in [
            format!("x AAAA{}\n", "B".repeat(20)),
            "ssh-foo AAAAB3NzaC1yc2E\n".to_owned(),
            "ssh-rsa AAAAB3NzaC1...\n".to_owned(),
            "ssh-rsa AAAAB3NzaC1yc2E...\n".to_owned(),
            line("ssh-rsa", &ed),
            format!("myssh-ed25519 {}", &l["ssh-ed25519 ".len()..]),
        ] {
            assert_eq!(public_lines(text.as_bytes(), 1 << 20, &mut 100), Some(vec![]), "{text}");
        }
    }

    #[test]
    fn private_files_name_their_cipher_kdf_and_keys() {
        let ed = blob(&[b"ssh-ed25519", &[7; 32]]);
        let file = |n: u32, keys: &[&[u8]], tail: &[u8]| {
            let mut f = MAGIC.to_vec();
            f.extend(s(b"aes256-ctr"));
            f.extend(s(b"bcrypt"));
            f.extend(s(&[0; 4]));
            f.extend(n.to_be_bytes());
            for k in keys {
                f.extend(s(k));
            }
            f.extend(s(&[1; 16]));
            f.extend_from_slice(tail);
            f
        };
        let mut budget = 10;
        let p = private(&file(1, &[&ed], &[]), &mut budget).expect("reads");
        assert_eq!((p.cipher.as_str(), p.kdf.as_str()), ("aes256-ctr", "bcrypt"));
        assert_eq!(
            p.keys,
            vec![Ok(SshKey {
                id: Ok("ed25519"),
                bits: None
            })]
        );
        assert_eq!(budget, 9);
        let other = blob(&[b"ssh-xmss@openssh.com", &[1; 8]]);
        let p = private(&file(1, &[&other], &[]), &mut 10).expect("reads");
        assert_eq!(p.keys, vec![Err("ssh-xmss@openssh.com".to_owned())]);
        assert!(private(&file(1, &[&ed], &[0]), &mut 10).is_err(), "bytes after");
        assert!(private(&file(2, &[&ed], &[]), &mut 10).is_err(), "a key missing");
        assert!(private(&file(0, &[], &[]), &mut 10).is_err(), "no key");
        assert!(private(b"openssh-key-v2\0", &mut 10).is_err());
        assert_eq!(
            private(&file(1, &[&ed], &[]), &mut 0),
            Err(der::Error::Spent(der::Spent))
        );
    }

    #[test]
    fn every_mapped_id_is_registered() {
        for (_, id, _) in TYPES {
            assert!(fx_core::AlgorithmId::new(id).is_ok(), "{id}");
        }
        for name in [
            "aes128-ctr",
            "aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com",
            "3des-cbc",
        ] {
            let (id, _) = cipher(name).expect("mapped");
            assert!(fx_core::AlgorithmId::new(id).is_ok(), "{id}");
        }
        assert_eq!(cipher("none"), None);
    }
}
