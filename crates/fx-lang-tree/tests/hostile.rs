//! Hostile Java, Python and Go (R12): every shape that nests or repeats, near the
//! size limit, on a 1 MiB stack. A walk or a lookup that recursed on the depth of
//! the source would overflow it; the thread is named after the shape, so the
//! abort names it. Each must end within [`MOST`], whatever the machine.

use fx_core::{ExtractError, Extractor, FactSink, FileInput, LimitKind, Limits, PathClass, RelPath};
use fx_lang_tree::{GoSource, JavaSource, PythonSource};
use std::time::{Duration, Instant};

const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 10_000_000,
};
/// Generous, for a loaded machine and a debug build: a quadratic shape at
/// this size takes many minutes.
const MOST: Duration = Duration::from_secs(60);
/// Bytes of each shape; a debug build is some twenty times slower.
const SIZE: usize = if cfg!(debug_assertions) { 100_000 } else { 900_000 };

/// `(name, source for n repetitions)`, after the import.
type Shape = (&'static str, fn(usize) -> String);

const CALL: &str = "MessageDigest.getInstance(\"MD5\")";

fn method(body: &str) -> String {
    format!("class A {{ void f() throws Exception {{ {body} }} }}")
}

const SHAPES: &[Shape] = &[
    ("parens", |n| {
        method(&format!("int x = {}1{};", "(".repeat(n), ")".repeat(n)))
    }),
    ("parens-open", |n| method(&"(".repeat(n))),
    ("blocks", |n| method(&("{".repeat(n) + CALL + ";" + &"}".repeat(n)))),
    ("blocks-open", |n| "{".repeat(n)),
    ("classes", |n| {
        (0..n).map(|i| format!("class A{i} {{")).collect::<String>() + &"}".repeat(n)
    }),
    ("plus", |n| {
        method(&format!("MessageDigest.getInstance({}\"b\");", "\"a\"+".repeat(n)))
    }),
    ("arguments", |n| {
        method(&format!(
            "{}\"MD5\"{};",
            "MessageDigest.getInstance(".repeat(n),
            ")".repeat(n)
        ))
    }),
    ("chain", |n| method(&format!("{CALL}{};", ".init(1)".repeat(n)))),
    ("fields", |n| {
        method(&format!("MessageDigest.getInstance(a{});", ".a".repeat(n)))
    }),
    ("casts", |n| {
        method(&format!("MessageDigest.getInstance({}\"MD5\");", "(String)".repeat(n)))
    }),
    ("lambdas", |n| method(&format!("F f = {}1;", "a->".repeat(n)))),
    ("ternary", |n| method(&format!("int x = {}1;", "a?b:".repeat(n)))),
    ("generics-open", |n| format!("class A {{ A{} x; }}", "<A".repeat(n))),
    ("imports", |n| {
        (0..n).map(|i| format!("import a.B{i};\n")).collect::<String>() + &method(&format!("{CALL};"))
    }),
    ("calls", |n| method(&format!("{CALL};\n").repeat(n))),
    ("self-constant", |n| {
        format!(
            "class A {{ static final String X = X + X; {} }}",
            "Object o() { return MessageDigest.getInstance(X); }\n".repeat(n)
        )
    }),
    // Long spans that many facts share.
    ("long-import", |n| {
        format!("import /*{}*/ java.security.Signature;\n", "x".repeat(n * 20))
            + &method(&"Signature.getInstance(\"Ed25519\");".repeat(n))
    }),
    ("long-constant", |n| {
        format!(
            "class A {{ static final String X = \"{}\"; {} }}",
            "x".repeat(n * 20),
            "Object o() { return MessageDigest.getInstance(X); }\n".repeat(n)
        )
    }),
    // One variable, sized by every other line: each generator looks at all.
    ("sizings", |n| {
        method(&format!(
            "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); {}",
            "g.initialize(2048);\n".repeat(n)
        ))
    }),
    ("generators", |n| {
        method(
            &(0..n)
                .map(|i| {
                    format!(
                        "KeyPairGenerator g{i} = KeyPairGenerator.getInstance(\"RSA\"); g{i}.initialize({});\n",
                        1024 + i
                    )
                })
                .collect::<String>(),
        )
    }),
    // A name looked up through every block around it.
    ("deep-lookups", |n| {
        method(&format!(
            "String a = \"MD5\"; {}{}{}",
            "{".repeat(n),
            "MessageDigest.getInstance(a);".repeat(n),
            "}".repeat(n)
        ))
    }),
    ("strings-open", |n| method(&"\"".repeat(n))),
    ("text-blocks-open", |n| method(&"\"\"\"".repeat(n))),
    ("comments-open", |n| method(&"/*".repeat(n))),
    ("castle-nested", |n| {
        format!(
            "import org.bouncycastle.crypto.modes.*;\n{}",
            method(&format!("{}x{};", "new CBCBlockCipher(".repeat(n), ")".repeat(n)))
        )
    }),
    // Each object is built twice around the one before.
    ("castle-doubling", |n| {
        let chain: String = (0..n)
            .map(|i| format!("Object a{} = new DSADigestSigner(a{i}, a{i});\n", i + 1))
            .collect();
        format!(
            "import org.bouncycastle.crypto.signers.*;\n{}",
            method(&format!("Object a0 = new ECDSASigner();\n{chain}"))
        )
    }),
    ("castle-many-imports", |n| {
        let many: String = (0..n).map(|i| format!("import a{i}.*;\n")).collect();
        format!(
            "{many}import org.bouncycastle.crypto.engines.*;\n{}",
            method(&"new B();".repeat(n))
        )
    }),
    ("jwt-fields", |n| {
        format!(
            "import io.jsonwebtoken.Jwts;\n{}",
            method(&format!("x = Jwts{};", ".SIG".repeat(n)))
        )
    }),
    ("jwt-long-name", |n| {
        format!(
            "import io.jsonwebtoken.Jwts;\n{}",
            method(&format!("x = Jwts.SIG.{};", "A".repeat(n)))
        )
    }),
    ("jwt-calls", |n| {
        format!(
            "import com.auth0.jwt.algorithms.Algorithm;\n{}",
            method(&format!("Algorithm{};", ".RSA256(1)".repeat(n)))
        )
    }),
    ("tls-long-list", |n| {
        format!(
            "import javax.net.ssl.*;\n{}",
            method(&format!(
                "SSLEngine e; e.setProtocols(new String[] {{{}}});",
                "\"TLSv1\",".repeat(n)
            ))
        )
    }),
    // One list that every line uses.
    ("tls-shared-list", |n| {
        format!(
            "import javax.net.ssl.*;\nclass A {{ final String[] X = {{{}}}; void f(SSLEngine e) {{ {} }} }}",
            "x,".repeat(n),
            "e.setProtocols(X);\n".repeat(n)
        )
    }),
    ("tls-shared-property", |n| {
        format!(
            "class A {{ static final String X = \"{}\"; void f() {{ {} }} }}",
            (0..500).map(|i| format!("{i},")).collect::<String>(),
            "System.setProperty(\"https.protocols\", X);\n".repeat(n)
        )
    }),
];

const PY: &str = "hashlib.md5(b'')";

const PYTHON: &[Shape] = &[
    ("py-parens", |n| {
        format!("hashlib.new({}'md5'{})", "(".repeat(n), ")".repeat(n))
    }),
    ("py-parens-open", |n| "(".repeat(n)),
    ("py-calls", |n| format!("{PY}\n").repeat(n)),
    ("py-nested-calls", |n| {
        format!("{}b''{}", "hashlib.md5(".repeat(n), ")".repeat(n))
    }),
    ("py-nested-macs", |n| {
        format!("{}hashlib.md5{}", "hmac.new(k, m, ".repeat(n), ")".repeat(n))
    }),
    ("py-attributes", |n| format!("hashlib{}()", ".md5".repeat(n))),
    ("py-method-chain", |n| format!("{PY}{}", ".copy()".repeat(n))),
    ("py-plus", |n| format!("hashlib.new({}'b')", "'a'+".repeat(n))),
    ("py-joined", |n| format!("hashlib.new({})", "'a' ".repeat(n))),
    ("py-formatted", |n| {
        format!("hashlib.new({}{})", "f'{".repeat(n), "}'".repeat(n))
    }),
    ("py-lambdas", |n| format!("f = {}{PY}", "lambda a: ".repeat(n))),
    ("py-ternary", |n| format!("x = {}hashlib.md5", "a if b else ".repeat(n))),
    ("py-comprehensions", |n| {
        format!("{}hashlib.md5(x){}", "[".repeat(n), " for x in y]".repeat(n))
    }),
    // Indentation makes nesting cost its square in bytes.
    ("py-functions", |n| {
        let deep = n.isqrt();
        let body: String = (0..deep).map(|i| format!("{}def f(a):\n", " ".repeat(i))).collect();
        format!("{body}{}{}\n", " ".repeat(deep), format!("{PY};").repeat(n / 8 + 1))
    }),
    ("py-classes", |n| {
        "class A:\n def f(self): return hashlib.md5()\n".repeat(n)
    }),
    ("py-aliases", |n| {
        let chain: String = (0..n).map(|i| format!("a{} = a{i}\n", i + 1)).collect();
        format!("a0 = 'md5'\n{chain}hashlib.new(a{n})\nhashlib.new(a9)\n")
    }),
    ("py-self-alias", |n| {
        format!("a = b\nb = a\n{}", "hashlib.new(a)\n".repeat(n))
    }),
    ("py-one-name", |n| "a = 'md5'; hashlib.new(a)\n".repeat(n)),
    ("py-globals", |n| {
        (0..n)
            .map(|i| format!("def f{i}():\n global g\n g = hashlib.md5\n"))
            .collect()
    }),
    ("py-parameters", |n| {
        let many: String = (0..n).map(|i| format!("a{i}=hashlib.md5, ")).collect();
        format!("def f({many}): pass\n")
    }),
    ("py-arguments", |n| {
        format!("hmac.new({}digestmod='md5')", "a, ".repeat(n))
    }),
    ("py-splats", |n| format!("hashlib.new({}'md5')", "*a, ".repeat(n))),
    ("py-targets", |n| format!("{}hashlib = x\n{PY}", "a, ".repeat(n))),
    ("py-chained", |n| format!("{}'md5'\nhashlib.new(a)", "a = ".repeat(n))),
    ("py-imports", |n| {
        let many: String = (0..n).map(|i| format!("import m{i}.x as y{i}\n")).collect();
        format!("{many}{PY}\n")
    }),
    ("py-stars", |n| {
        format!("{}{}", "from a import *\n".repeat(n), "md5()\n".repeat(n))
    }),
    ("py-long-import", |n| {
        format!("from hashlib import (md5, {})\n{}", "x,".repeat(n), "md5()\n".repeat(n))
    }),
    ("py-long-constant", |n| {
        format!("X = '{}'\n{}", "x".repeat(n * 8), "hashlib.new(X)\n".repeat(n))
    }),
    ("py-protocols", |n| "ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n".repeat(n)),
    ("py-limits", |n| "c.minimum_version = ssl.TLSVersion.TLSv1\n".repeat(n)),
    ("py-patterns", |n| {
        format!("match x:\n case {}a{}:\n  {PY}\n", "[".repeat(n), "]".repeat(n))
    }),
    ("py-decorators", |n| {
        format!("{}def f(): pass\n", "@g(hashlib.md5)\n".repeat(n))
    }),
    ("py-strings-open", |n| "'".repeat(n)),
    ("py-blocks-open", |n| "'''".repeat(n)),
    ("py-errors", |n| ") ".repeat(n)),
];

fn func(body: &str) -> String {
    format!("func f() {{\n{body}\n}}\n")
}

const GO: &[Shape] = &[
    ("go-parens", |n| {
        func(&format!("x := {}md5.New(){}", "(".repeat(n), ")".repeat(n)))
    }),
    ("go-parens-open", |n| func(&"(".repeat(n))),
    ("go-blocks", |n| {
        func(&format!("{}md5.New(){}", "{".repeat(n), "}".repeat(n)))
    }),
    ("go-blocks-open", |n| func(&"{".repeat(n))),
    ("go-calls", |n| func(&"md5.New()\n".repeat(n))),
    ("go-nested-calls", |n| {
        func(&format!("{}nil{}", "md5.Sum(".repeat(n), ")".repeat(n)))
    }),
    ("go-nested-macs", |n| {
        func(&format!("{}md5.New{}", "hmac.New(".repeat(n), ", k)".repeat(n)))
    }),
    ("go-nested-modes", |n| {
        func(&format!("{}b{}", "cipher.NewGCM(".repeat(n), ")".repeat(n)))
    }),
    ("go-chain", |n| func(&format!("md5.New(){}", ".Reset()".repeat(n)))),
    ("go-selectors", |n| func(&format!("md5{}()", ".New".repeat(n)))),
    ("go-unary", |n| func(&format!("x := {}md5.New()", "!".repeat(n)))),
    ("go-pointers", |n| func(&format!("x := {}md5.New()", "&".repeat(n)))),
    ("go-plus", |n| {
        func(&format!("rsa.GenerateKey(nil, {}1)", "1+".repeat(n)))
    }),
    ("go-functions", |n| {
        func(&format!("{}md5.New(){}", "func() {".repeat(n), "}()".repeat(n)))
    }),
    ("go-ifs", |n| {
        func(&format!("{}md5.New(){}", "if a := b; a {".repeat(n), "}".repeat(n)))
    }),
    ("go-else-ifs", |n| {
        func(&format!("if a {{}}{}", " else if b := c; b { md5.New() }".repeat(n)))
    }),
    ("go-switches", |n| {
        func(&format!(
            "{}md5.New(){}",
            "switch a := b.(type) { case int: ".repeat(n),
            "}".repeat(n)
        ))
    }),
    ("go-literals", |n| {
        func(&format!("x := {}md5.New{}", "[]any{".repeat(n), "}".repeat(n)))
    }),
    ("go-types", |n| func(&format!("var x {}int", "[]".repeat(n)))),
    ("go-indices", |n| {
        func(&format!("{}md5.New(){}", "a[".repeat(n), "]".repeat(n)))
    }),
    ("go-aliases", |n| {
        let chain: String = (0..n).map(|i| format!("a{} := a{i}\n", i + 1)).collect();
        func(&format!(
            "a0 := 1024\n{chain}rsa.GenerateKey(nil, a{n})\nrsa.GenerateKey(nil, a9)"
        ))
    }),
    ("go-self-alias", |n| {
        format!("var a = b\nvar b = a\n{}", func(&"rsa.GenerateKey(nil, a)\n".repeat(n)))
    }),
    ("go-one-name", |n| {
        func(&"b, _ := aes.NewCipher(k); cipher.NewGCM(b)\n".repeat(n))
    }),
    ("go-writes", |n| {
        func(&format!("a := 1024\n{}", "a = 1; rsa.GenerateKey(nil, a)\n".repeat(n)))
    }),
    ("go-deep-lookups", |n| {
        func(&format!(
            "a := 1024\n{}{}{}",
            "{".repeat(n),
            "rsa.GenerateKey(nil, a)\n".repeat(n),
            "}".repeat(n)
        ))
    }),
    ("go-many-names", |n| {
        let names: String = (0..n).map(|i| format!("a{i}, ")).collect();
        func(&format!("{names}md5 := 1\nmd5.New()"))
    }),
    ("go-many-values", |n| {
        func(&format!("{}x = {}md5.New", "a, ".repeat(n), "sha1.New, ".repeat(n)))
    }),
    ("go-arguments", |n| {
        func(&format!("hmac.New({}k)", "md5.New, ".repeat(n)))
    }),
    ("go-parameters", |n| {
        let many: String = (0..n).map(|i| format!("a{i}, ")).collect();
        format!("func f({many}md5 int) {{ md5.New() }}\n")
    }),
    ("go-groups", |n| {
        func(&format!(
            "c := tls.Config{{CurvePreferences: []tls.CurveID{{{}}}}}",
            "tls.X25519, ".repeat(n)
        ))
    }),
    ("go-suites", |n| {
        func(&format!(
            "x := []uint16{{{}}}",
            "tls.TLS_RSA_WITH_RC4_128_SHA, ".repeat(n)
        ))
    }),
    ("go-configs", |n| {
        func(&"_ = tls.Config{MinVersion: tls.VersionTLS10}\n".repeat(n))
    }),
    ("go-nested-configs", |n| {
        func(&format!(
            "_ = {}1{}",
            "tls.Config{MinVersion: ".repeat(n),
            "}".repeat(n)
        ))
    }),
    ("go-new-brackets", |n| func(&"_ = new([".repeat(n))),
    ("go-new-types", |n| func(&format!("_ = new({}int)", "[]*".repeat(n)))),
    ("go-new", |n| func(&"_ = new(1)\n".repeat(n))),
    ("go-nested-new", |n| {
        func(&format!("_ = {}1{}", "new(".repeat(n), ")".repeat(n)))
    }),
    ("go-const-groups", |n| {
        format!("const (\n a = 1\n{})\n", " b\n".repeat(n))
    }),
    ("go-long-constant", |n| {
        func(&format!(
            "a := 1{}\n{}",
            "0".repeat(n * 8),
            "rsa.GenerateKey(nil, a)\n".repeat(n)
        ))
    }),
    ("go-generics-open", |n| format!("func f{}(){{}}", "[a ".repeat(n))),
    ("go-labels", |n| func(&format!("{}md5.New()", "a: ".repeat(n)))),
    ("go-strings-open", |n| func(&"\"".repeat(n))),
    ("go-raw-open", |n| func(&"` ".repeat(n))),
    ("go-comments-open", |n| func(&"/*".repeat(n))),
    ("go-errors", |n| func(&") ".repeat(n))),
];

#[test]
fn no_shape_overflows_or_hangs() {
    let java = "import java.security.MessageDigest; import java.security.KeyPairGenerator; // getInstance\n";
    run(&JavaSource, "A.java", java, SHAPES);
}

/// Objects that are each built twice around the one before cost their number,
/// not a power of their depth: this budget holds the first, not the second.
#[test]
fn bouncy_castle_objects_have_a_bounded_number_of_parts() {
    let chain: String = (0..2_000)
        .map(|i| format!("Object a{} = new DSADigestSigner(a{i}, a{i});\n", i + 1))
        .collect();
    let src = format!(
        "import org.bouncycastle.crypto.signers.*;\n{}",
        method(&format!("Object a0 = new ECDSASigner();\n{chain}"))
    );
    let path = RelPath::new("A.java").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, src.as_bytes());
    let limits = Limits {
        max_nodes: 600_000,
        ..LIMITS
    };
    assert_eq!(JavaSource.extract(&mut FactSink::new(&file), &limits), Ok(()));
}

/// One long list that many calls use gives facts up to a bound, then says that
/// it stopped.
#[test]
fn shared_java_lists_give_bounded_facts() {
    let groups: String = (0..500).map(|i| format!("\"g{i}\",")).collect();
    let uses = "e.setNamedGroups(X);\n".repeat(400);
    let src = format!(
        "import javax.net.ssl.*;\nclass A {{ final String[] X = {{{groups}}}; void f(SSLParameters e) {{ {uses} }} }}"
    );
    let path = RelPath::new("A.java").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, src.as_bytes());
    let mut sink = FactSink::new(&file);
    assert_eq!(JavaSource.extract(&mut sink, &LIMITS), Ok(()));
    let facts = sink.finish().expect("valid facts");
    // 131 uses of 500 names, and 269 that say the limit was reached.
    assert_eq!(facts.len(), 131 * 500 + 269);
}

#[test]
fn no_python_shape_overflows_or_hangs() {
    run(&PythonSource, "a.py", "import hashlib, hmac, ssl\n", PYTHON);
}

#[test]
fn no_go_shape_overflows_or_hangs() {
    let head = "package p\nimport (\n\"crypto/aes\"\n\"crypto/cipher\"\n\"crypto/hmac\"\n\"crypto/md5\"\n\
                \"crypto/rsa\"\n\"crypto/sha1\"\n\"crypto/tls\"\n)\n";
    run(&GoSource, "a.go", head, GO);
}

#[expect(clippy::print_stdout, reason = "the times, under --nocapture")]
fn run(reader: &'static dyn Extractor, name_of_file: &'static str, head: &str, shapes: &[Shape]) {
    for (name, shape) in shapes {
        let once = shape(1).len();
        let per = (shape(101).len() - once).div_ceil(100).max(1);
        // Numbers in a shape grow with it: shrink until it is under the cap.
        let mut n = SIZE / per;
        while shape(n).len() > SIZE {
            n = n * 9 / 10;
        }
        let src = format!("{head}{}", shape(n));
        #[expect(clippy::disallowed_methods, reason = "a test of speed; no result depends on it")]
        let start = Instant::now();
        let outcome = std::thread::Builder::new()
            .name((*name).to_owned())
            .stack_size(1 << 20)
            .spawn(move || {
                let path = RelPath::new(name_of_file).expect("a valid path");
                let file = FileInput::text(&path, PathClass::Prod, src.as_bytes());
                assert!(reader.accepts(&file));
                let mut sink = FactSink::new(&file);
                let stopped = reader.extract(&mut sink, &LIMITS).err();
                let facts = sink.finish().expect("valid facts");
                // A span is hashed once per fact: long ones cost quadratic time.
                for f in &facts {
                    let steps = f.derivation.iter().filter_map(|s| s.span.as_ref());
                    for span in steps.chain([&f.span]) {
                        assert!(span.end - span.start <= 4096, "a span of {}", span.end - span.start);
                    }
                }
                (facts.len(), stopped)
            })
            .expect("a thread")
            .join()
            .unwrap_or_else(|_| panic!("{name}: panicked"));
        let took = start.elapsed();
        println!("{name:18} {took:9.2?} {:6} facts {:?}", outcome.0, outcome.1);
        assert!(took < MOST, "{name}: {took:?}");
        assert!(
            !matches!(
                outcome.1,
                Some(ExtractError::Contract(_) | ExtractError::LimitExceeded(LimitKind::Bytes))
            ),
            "{name}: {:?}",
            outcome.1
        );
    }
}
