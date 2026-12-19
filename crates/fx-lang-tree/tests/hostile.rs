//! Hostile Java (R12): every shape that nests or repeats, near the size
//! limit, on a 1 MiB stack. A walk or a lookup that recursed on the depth of
//! the source would overflow it; the thread is named after the shape, so the
//! abort names it. Each must end within [`MOST`], whatever the machine.

use fx_core::{ExtractError, Extractor, FactSink, FileInput, Limits, PathClass, RelPath};
use fx_lang_tree::JavaSource;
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
];

#[test]
fn no_shape_overflows_or_hangs() {
    for (name, shape) in SHAPES {
        let once = shape(1).len();
        let per = (shape(101).len() - once).div_ceil(100).max(1);
        let src = format!(
            "import java.security.MessageDigest; import java.security.KeyPairGenerator; // getInstance\n{}",
            shape(SIZE / per)
        );
        #[expect(clippy::disallowed_methods, reason = "a test of speed; no result depends on it")]
        let start = Instant::now();
        let outcome = std::thread::Builder::new()
            .name((*name).to_owned())
            .stack_size(1 << 20)
            .spawn(move || {
                let path = RelPath::new("A.java").expect("a valid path");
                let file = FileInput::text(&path, PathClass::Prod, src.as_bytes());
                assert!(JavaSource.accepts(&file));
                let mut sink = FactSink::new(&file);
                let stopped = JavaSource.extract(&mut sink, &LIMITS).err();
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
            !matches!(outcome.1, Some(ExtractError::Contract(_))),
            "{name}: {:?}",
            outcome.1
        );
    }
}
