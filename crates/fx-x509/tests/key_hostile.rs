//! Hostile input for `x509-key` (R12): every case ends as `malformed` or
//! `limit-exceeded`, never a hang, a stack overflow or a fact made up.

use fx_core::{ExtractError, Extractor, FactSink, FileInput, LimitKind, Limits, PathClass, RelPath};
use fx_x509::X509Key;

const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 10_000,
};

fn run(name: &str, raw: &[u8], binary: bool) -> (usize, Option<ExtractError>) {
    let path = RelPath::new(name).expect("a valid path");
    let file = if binary {
        FileInput::binary(&path, PathClass::Prod, raw)
    } else {
        FileInput::text(&path, PathClass::Prod, raw)
    };
    assert!(X509Key.accepts(&file), "{name}: accepted");
    let mut sink = FactSink::new(&file);
    let stopped = X509Key.extract(&mut sink, &LIMITS).err();
    (sink.finish().expect("valid facts").len(), stopped)
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)) << (8 * (3 - c.len()));
        for i in 0..=c.len() {
            out.push(char::from(
                A[usize::try_from((n >> (18 - 6 * i)) & 63).expect("6 bits")],
            ));
        }
        out.push_str(&"=".repeat(3 - c.len()));
    }
    out
}

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", b64(der)).into_bytes()
}

fn s(v: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(v.len()).expect("small").to_be_bytes().to_vec();
    out.extend_from_slice(v);
    out
}

/// 100,000 nested SEQUENCEs in an SPKI's algorithm parameters: the reader
/// does not recurse.
#[test]
fn deep_nesting_is_malformed() {
    let depth: usize = 100_000;
    let long = |tag: u8, len: usize| {
        let mut h = vec![tag, 0x83];
        h.extend(&u32::try_from(len).expect("fits").to_be_bytes()[1..]);
        h
    };
    let rsa = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let alg_len = rsa.len() + depth * 5;
    let mut der = long(0x30, alg_len + 5);
    der.extend(long(0x30, alg_len));
    der.extend(rsa);
    for i in 0..depth {
        der.extend(long(0x30, (depth - i - 1) * 5));
    }
    let (facts, stopped) = run("deep.key", &der, true);
    assert_eq!(facts, 0);
    assert!(matches!(stopped, Some(ExtractError::Malformed { .. })), "{stopped:?}");
}

/// More blocks than the node budget: the scan stops, it does not slow down.
#[test]
fn many_blocks_spend_the_budget() {
    // SPKI with an Ed25519 key: 5 elements each.
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend([7; 32]);
    let one = pem("PUBLIC KEY", &spki);
    let text: Vec<u8> = one.iter().copied().cycle().take(one.len() * 3_000).collect();
    let (_, stopped) = run("keys.pem", &text, false);
    assert_eq!(stopped, Some(ExtractError::LimitExceeded(LimitKind::Nodes)));
    let (facts, stopped) = run("key.pem", &one, false);
    assert_eq!((facts, stopped), (1, None), "one block reads");
}

/// An OpenSSH file that claims 2^32 - 1 keys: each costs budget.
#[test]
fn openssh_key_counts_are_bounded() {
    let mut f = b"openssh-key-v1\0".to_vec();
    f.extend(s(b"none"));
    f.extend(s(b"none"));
    f.extend(s(b""));
    f.extend(u32::MAX.to_be_bytes());
    let mut ed = s(b"ssh-ed25519");
    ed.extend(s(&[7; 32]));
    for _ in 0..20_000 {
        f.extend(s(&ed));
    }
    let (_, stopped) = run("id", &pem("OPENSSH PRIVATE KEY", &f), false);
    assert_eq!(stopped, Some(ExtractError::LimitExceeded(LimitKind::Nodes)));
}

/// Public key lines cost budget too.
#[test]
fn many_public_lines_spend_the_budget() {
    let mut ed = s(b"ssh-ed25519");
    ed.extend(s(&[7; 32]));
    let line = format!("ssh-ed25519 {}\n", b64(&ed));
    let (facts, stopped) = run("authorized_keys", line.as_bytes(), false);
    assert_eq!((facts, stopped), (1, None));
    let many = line.repeat(20_000);
    let (_, stopped) = run("authorized_keys", many.as_bytes(), false);
    assert_eq!(stopped, Some(ExtractError::LimitExceeded(LimitKind::Nodes)));
}

/// Lengths past the end, in DER and in OpenSSH strings, are malformed.
#[test]
fn lengths_past_the_end_are_malformed() {
    let der = [0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x02, 0x01, 0x00];
    let (facts, stopped) = run("big.der", &der, true);
    assert_eq!((facts, stopped), (0, Some(ExtractError::Malformed { at: 0 })));
    let mut f = b"openssh-key-v1\0".to_vec();
    f.extend(0xffff_fff0u32.to_be_bytes());
    let (facts, stopped) = run("id", &pem("OPENSSH PRIVATE KEY", &f), false);
    assert_eq!((facts, stopped), (0, Some(ExtractError::Malformed { at: 0 })));
}

/// A PKCS #8 RSA key whose inner key is broken keeps its use, without a
/// size, and the file is listed.
#[test]
fn a_broken_inner_key_keeps_its_use() {
    let rsa_oid = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let mut alg = vec![0x30, 0x0d];
    alg.extend(rsa_oid);
    alg.extend([0x05, 0x00]);
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(&alg);
    body.extend([0x04, 0x02, 0x05, 0x00]); // privateKey: NULL, not RSAPrivateKey
    let mut der = vec![0x30, u8::try_from(body.len()).expect("short")];
    der.extend(body);
    let (facts, stopped) = run("key.pem", &pem("PRIVATE KEY", &der), false);
    assert_eq!((facts, stopped), (1, Some(ExtractError::Malformed { at: 0 })));
}

/// The #97 review: every PEM block costs budget, read or not, so broken or
/// encrypted blocks cannot run past `max_nodes`; and every public key line
/// costs budget before it is decoded.
#[test]
fn every_block_and_candidate_line_spends_the_budget() {
    let iv = "0011223344556677".repeat(2);
    let encrypted = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{iv}\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
    );
    let (facts, stopped) = run("one.pem", encrypted.as_bytes(), false);
    assert_eq!((facts, stopped), (3, None));
    let (_, stopped) = run("many.pem", encrypted.repeat(20_000).as_bytes(), false);
    assert_eq!(stopped, Some(ExtractError::LimitExceeded(LimitKind::Nodes)));
    let broken = "-----BEGIN PRIVATE KEY-----\n!\n-----END PRIVATE KEY-----\n".repeat(20_000);
    let (_, stopped) = run("broken.pem", broken.as_bytes(), false);
    assert_eq!(stopped, Some(ExtractError::LimitExceeded(LimitKind::Nodes)));
    let stubs = "ssh-rsa AAAAB3NzaC1yc2E=\n".repeat(20_000);
    let (_, stopped) = run("stubs.md", stubs.as_bytes(), false);
    assert_eq!(stopped, Some(ExtractError::LimitExceeded(LimitKind::Nodes)));
}
