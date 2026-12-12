//! Recall first (R2): every crypto-bearing snippet below must pass the
//! prefilter. Precision second: ordinary code must not, or the prefilter
//! saves nothing. When `xtask probes` lands, every probe's positive file is
//! checked the same way (QUEUE A-02: no probe's file is ever filtered out).

use fx_core::ALGORITHMS;
use fx_vocab::{Boundary, Kind, Prefilter, TERMS};

/// One line or block per idiom, across the ecosystems v0.1 reads.
const CRYPTO: &[(&str, &str)] = &[
    // JavaScript and TypeScript.
    ("node crypto", "const { createSign } = require('node:crypto');"),
    ("node keypair", "generateKeyPairSync('rsa', { modulusLength: 2048 })"),
    ("node ecdh", "const alice = createECDH('prime256v1');"),
    (
        "node hash only",
        "const h = createHash('sha256').update(x).digest('hex');",
    ),
    (
        "webcrypto",
        "await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign'])",
    ),
    ("webcrypto oaep", "{ name: \"RSA-OAEP\", hash: \"SHA-256\" }"),
    ("jose alg", "jwt.sign(payload, key, { algorithm: 'RS256' })"),
    ("jose es256k", "const alg = 'ES256K';"),
    ("jose enc", "{ \"alg\": \"dir\", \"enc\": \"A256GCM\" }"),
    ("jwk set", "const jwks = await fetchJwks(url);"),
    ("noble", "import { secp256k1 } from '@noble/curves/secp256k1';"),
    ("tweetnacl", "import nacl from 'tweetnacl';"),
    ("forge", "const forge = require('node-forge');"),
    ("bcrypt", "await bcrypt.hash(password, 12)"),
    (
        "tls options",
        "https.createServer({ minVersion: 'TLSv1.3', ciphers: list })",
    ),
    // Java.
    (
        "jca keypair",
        "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"EC\");",
    ),
    ("jca cipher", "Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");"),
    ("jca desede", "SecretKeyFactory.getInstance(\"DESede\")"),
    ("jca signature", "Signature.getInstance(\"SHA384withECDSA\")"),
    ("jca keystore", "KeyStore ks = KeyStore.getInstance(\"PKCS12\");"),
    ("bouncy castle", "Security.addProvider(new BouncyCastleProvider());"),
    // Python.
    ("pyca", "from cryptography.hazmat.primitives.asymmetric import ec"),
    ("pycryptodome", "from Crypto.Cipher import AES"),
    ("hashlib", "digest = hashlib.md5(data).hexdigest()"),
    ("python ssl", "ctx = ssl.create_default_context()"),
    ("pyjwt", "token = jwt.encode(claims, secret, algorithm='HS256')"),
    // Go and Rust.
    ("go import", "import \"crypto/ecdsa\""),
    ("go tls", "cfg := &tls.Config{MinVersion: tls.VersionTLS12}"),
    ("go x crypto", "\"golang.org/x/crypto/ssh\""),
    ("rust ring", "use ring::signature::{self, KeyPair};"),
    ("rust rustls", "let config = rustls::ClientConfig::builder();"),
    ("rust p256", "use p256::ecdsa::SigningKey;"),
    ("rust ed25519", "use ed25519_dalek::SigningKey;"),
    // Configuration.
    ("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
    ("nginx curves", "ssl_ecdh_curve X25519MLKEM768:X25519;"),
    ("apache", "SSLCipherSuite HIGH:!aNULL"),
    ("openssl conf", "Groups = x25519:secp256r1:ffdhe3072"),
    ("sshd", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"),
    ("ssh host key", "HostKeyAlgorithms ssh-ed25519"),
    ("postgres", "sslmode=verify-full"),
    ("haproxy", "bind :443 crt /etc/ssl/site.pem"),
    // Key material and identifiers.
    ("pem", "-----BEGIN CERTIFICATE-----\nMIIB..."),
    ("pem key", "-----BEGIN EC PRIVATE KEY-----"),
    ("ssh public key", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ user@host"),
    ("putty", "PuTTY-User-Key-File-3: ssh-ed25519"),
    ("oid rsa", "const RSA_ENCRYPTION = '1.2.840.113549.1.1.1';"),
    ("oid ml-kem", "oid: \"2.16.840.1.101.3.4.4.2\""),
    ("oid ed25519", "1.3.101.112"),
    (
        "der hex",
        "const prefix = Buffer.from('300d06092a864886f70d0101010500', 'hex');",
    ),
    // Post-quantum names in their many spellings.
    ("pq kyber", "use pqcrypto_kyber::kyber768;"),
    ("pq mlkem", "kem = MLKEM768()"),
    ("pq dilithium", "Dilithium3 signer"),
    ("pq sphincs", "SPHINCS+-SHA2-128s"),
    ("pq liboqs", "#include <oqs/oqs.h>"),
    // Built-ins and modules whose names say nothing about crypto (AB-03):
    // whole files, since each passed nothing before.
    (
        "solidity keccak",
        "pragma solidity ^0.8.0;\ncontract C { function id(address a) public pure returns (bytes32) { return keccak256(abi.encodePacked(a)); } }\n",
    ),
    (
        "solidity ecrecover",
        "contract C { function who(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) { return ecrecover(h, v, r, s); } }\n",
    ),
    (
        "php password_hash",
        "<?php\n$h = password_hash($pw, PASSWORD_DEFAULT);\n",
    ),
    (
        "php password_verify",
        "<?php\nif (password_verify($pw, $row['hash'])) { login(); }\n",
    ),
    ("php random_bytes", "<?php\n$nonce = bin2hex(random_bytes(16));\n"),
    ("python secrets", "import secrets\ntoken = secrets.token_hex(32)\n"),
    (
        "python secrets bytes",
        "from secrets import token_bytes, token_urlsafe\nk = token_bytes(32)\n",
    ),
    ("python urandom", "import os\nkey = os.urandom(32)\n"),
    (
        "rust osrng",
        "use rand::RngCore;\nfn n(b: &mut [u8]) { rand::rngs::OsRng.fill_bytes(b) }\n",
    ),
    ("rust thread_rng", "let n: u64 = rand::thread_rng().gen();\n"),
    ("rust getrandom", "getrandom::getrandom(&mut buf)?;\n"),
    ("c libsodium random", "randombytes_buf(nonce, sizeof nonce);\n"),
    (
        "swift seckey",
        "import Security\nlet k = SecKeyCreateRandomKey(attrs as CFDictionary, &err)\n",
    ),
    (
        "ruby securerandom",
        "require 'securerandom'\nid = SecureRandom.hex(16)\n",
    ),
    // A-60 (audit GA-34): acronym/digit boundaries and missing terms.
    ("acronym boundary tls", "struct HTTPTlsConfig { port: u16 }"),
    ("acronym boundary rsa", "fn load(k: EVPRsaKey) {}"),
    ("digit boundary tls", "const cfg = http2Tls(opts);"),
    ("rsa2048", "const mode = RSA2048;"),
    ("getrsakey", "let k = getRSAKey(slot);"),
    ("ecdhe", "let suite = ECDHE_MODE;"),
    ("ml_kem underscore", "const alg = \"ML_KEM_768\";"),
    ("hpke", "let ctx = hpke_setup_sender(pk);"),
    ("ikev1", "proposal = ikev1_default"),
    ("saml", "let assertion = parseSAMLResponse(xml);"),
    ("libssh", "#include <libssh/libssh.h>"),
    ("ssh2", "const conn = new ssh2.Client();"),
    ("evp_pkey", "EVP_PKEY_sign(ctx, sig, &siglen, tbs, tbslen);"),
    ("rand_bytes", "RAND_bytes(buf, sizeof(buf));"),
    ("der hex x448", "const oid = \"06032b656f\";"),
    ("der hex ed448", "const oid = \"06032b6571\";"),
    ("oid mtc ca", "const MTC_CA = \"1.3.6.1.5.5.7.1.38\";"),
];

/// Ordinary code: none of these may pass.
const PLAIN: &[(&str, &str)] = &[
    ("universal", "const universal = true; // and vice versa"),
    ("traversal", "function traversal(node) { return parsable(node); }"),
    ("description", "description: 'Design the desktop modes and nodes'"),
    ("width", "style.width = '100px'; addHandler(el);"),
    ("shadow", "box-shadow: 0 0 1px #000; tree-shaking"),
    ("rust string", "let s = String::from(\"x\");"),
    ("certain", "It is certain that we ascertain the concerts."),
    ("hassle", "No hassle with the tassel."),
    ("aesthetic", "an aesthetic choice"),
    ("films", "const films = realms.map((r) => r.helms);"),
    ("csrf", "app.use(csrf()); // csrf token"),
    ("dhcp", "dhcp lease renewed"),
    ("hex literal", "if (c === 0x5c || c === 0x2f) return;"),
    ("adhere", "we adhere to the plan"),
    ("loop", "for (let i = 0; i < items.length; i++) { total += items[i]; }"),
    (
        "react",
        "export default function App() { return <div className=\"app\" />; }",
    ),
    // Near misses of the AB-03 terms: each needs its exact spelling.
    ("recover", "deck.recover(err); // a kecak dance"),
    (
        "password fields",
        "password_reset_at, password_hint, password_verified_at",
    ),
    ("token fields", "token_header, token_byte_count, token_url"),
    ("sec key", "sec_key_count; deckey; os_ring"),
    ("secure random walk", "a secure random walk over the thread_range"),
    ("random fields", "get_random_color(); random_byte_order; ur_random"),
];

fn prefilter() -> Prefilter {
    Prefilter::new()
}

#[test]
fn every_crypto_snippet_passes() {
    let p = prefilter();
    let missed: Vec<&str> = CRYPTO
        .iter()
        .filter(|(_, s)| !p.passes(s.as_bytes()))
        .map(|(n, _)| *n)
        .collect();
    assert!(missed.is_empty(), "filtered out: {missed:?}");
}

#[test]
fn ordinary_code_does_not_pass() {
    let p = prefilter();
    for (name, text) in PLAIN {
        assert_eq!(p.first_hit(text.as_bytes()), None, "{name}");
    }
}

#[test]
fn every_registry_id_passes_in_common_spellings() {
    let p = prefilter();
    for a in ALGORITHMS {
        let upper = a.id.to_ascii_uppercase();
        for text in [
            format!("alg = \"{}\"", a.id),
            format!("ALG={upper};"),
            format!("use_{}_here", a.id),
        ] {
            assert!(p.passes(text.as_bytes()), "{} in {text:?}", a.id);
        }
        if a.id.starts_with(|c: char| c.is_ascii_alphabetic()) {
            let camel = format!("get{}{}", &upper[..1], &a.id[1..]);
            assert!(p.passes(camel.as_bytes()), "{} in {camel:?}", a.id);
        }
    }
}

#[test]
fn every_term_passes_as_a_word_in_any_case() {
    let p = prefilter();
    for t in p.terms() {
        for text in [format!(" {} ", t.text), format!("({})", t.text.to_ascii_uppercase())] {
            assert!(p.passes(text.as_bytes()), "{:?} in {text:?}", t.text);
        }
    }
}

#[test]
fn the_term_table_is_well_formed() {
    let mut seen = std::collections::BTreeSet::new();
    for t in TERMS {
        assert!(seen.insert(t.text), "{} listed twice", t.text);
        assert!(
            t.text
                .bytes()
                .all(|b| !b.is_ascii_uppercase() && b.is_ascii() && !b.is_ascii_whitespace()),
            "{} is lowercase ASCII without spaces",
            t.text
        );
        match t.boundary {
            Boundary::Anywhere => assert!(t.text.len() >= 4, "{} is too short to match anywhere", t.text),
            Boundary::Prefix | Boundary::Word => assert!(
                t.text.starts_with(|c: char| c.is_ascii_alphanumeric()),
                "{} needs a letter or digit first for its boundary",
                t.text
            ),
        }
    }
    for kind in [
        Kind::Api,
        Kind::Library,
        Kind::Algorithm,
        Kind::Curve,
        Kind::Oid,
        Kind::Pem,
        Kind::Protocol,
    ] {
        assert!(TERMS.iter().any(|t| t.kind == kind), "{kind:?} has terms");
    }
}

#[test]
fn the_first_hit_explains_a_pass() {
    let p = prefilter();
    let hit = p
        .first_hit(b"const x = 1;\nimport { createSign } from 'node:crypto';")
        .expect("passes");
    assert_eq!(hit.term.text, "createsign");
    assert_eq!(hit.at, 22);
}

/// Measures the pass rate over a real tree, and audits what it skips.
///
/// Set `FX_VOCAB_CORPUS` to a directory and run
/// `cargo test -p fx-vocab --release -- --ignored --nocapture`.
///
/// **Recall audit:** every skipped text file is searched with [`AUDIT`],
/// broad patterns that are deliberately not prefilter terms. Each hit is
/// printed with its context, for a person to judge: a real crypto use there
/// is a vocabulary miss and needs a new term and a recall test.
#[test]
#[ignore = "measurement; needs FX_VOCAB_CORPUS"]
#[expect(
    clippy::disallowed_methods,
    reason = "a manual measurement reads its corpus path and times the prefilter; it never feeds an output (D4)"
)]
fn measure_pass_rate() {
    let root = std::env::var_os("FX_VOCAB_CORPUS").expect("set FX_VOCAB_CORPUS");
    let plan = fx_intake::plan(std::path::Path::new(&root), &fx_intake::Config::default()).expect("plan");
    let p = prefilter();
    let audit: Vec<(&str, regex::bytes::Regex)> = AUDIT
        .iter()
        .map(|(name, re)| (*name, regex::bytes::Regex::new(re).expect("valid audit pattern")))
        .collect();
    let (mut text, mut passed, mut bytes) = (0_u32, 0_u32, 0_usize);
    let mut spent = std::time::Duration::ZERO;
    let mut by_term = std::collections::BTreeMap::<&str, u32>::new();
    let mut audit_hits = std::collections::BTreeMap::<&str, u32>::new();
    for job in plan.jobs().flatten() {
        if !job.is_text() {
            continue;
        }
        text += 1;
        let input = job.input();
        bytes += input.bytes().len();
        let clock = std::time::Instant::now();
        let hit = p.first_hit(input.bytes());
        spent += clock.elapsed();
        if let Some(hit) = hit {
            passed += 1;
            *by_term.entry(hit.term.text).or_default() += 1;
            continue;
        }
        for (name, re) in &audit {
            if let Some(m) = re.find(input.bytes()) {
                *audit_hits.entry(name).or_default() += 1;
                let from = m.start().saturating_sub(50);
                let to = (m.end() + 50).min(input.bytes().len());
                let context = String::from_utf8_lossy(&input.bytes()[from..to]).replace(char::is_whitespace, " ");
                println!("audit\t{name}\t{}\t{context}", job.path());
            }
        }
    }
    println!("{passed} of {text} text files pass the prefilter");
    println!("prefilter alone: {bytes} bytes in {spent:?}");
    let mut top: Vec<(&str, u32)> = by_term.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    println!("first-hit terms: {:?}", &top[..top.len().min(25)]);
    println!("audit hits in skipped files, to judge by hand: {audit_hits:?}");
}

/// Broad crypto-indicative patterns for the recall audit. They are not
/// prefilter terms on purpose: they are too noisy to pass files on, but a
/// person reading their hits in skipped files finds vocabulary misses.
const AUDIT: &[(&str, &str)] = &[
    ("sign or verify call", r"\.(sign|verify)\s*\("),
    ("digest call", r"(?i)\bdigest\s*\("),
    ("secure random", r"randomBytes|getRandomValues|SecureRandom"),
    ("nonce or salt", r"(?i)\b(nonce|salt)\b"),
    ("ciphertext or plaintext", r"(?i)\b(ciphertext|plaintext)\b"),
    ("signer or verifier", r"(?i)\b(signer|verifier|signingkey)\b"),
    ("PEM or DER", r"\b(PEM|DER)\b"),
    ("KDF, KEM or MAC", r"\b(KDF|KEM|MAC)\b"),
    (
        "lowercase run-on (A-8)",
        r"(?i)[a-z](rsa|dsa|ecdsa|aes|hmac)(key|pub|priv|sign|sig|enc|dec|oaep|pss|gcm|cbc)",
    ),
    ("hash call", r"(?i)\bhash\s*\("),
    ("entropy", r"(?i)\bentropy\b"),
];
