//! The hostile suite (ADR-0012, QUEUE B-07): every shape that makes a
//! recursive-descent parser recurse, at the largest size the guard lets oxc
//! read, on **half** the stack the extractor asks for. A shape whose cost
//! reached half of `STACK_PER_BYTE` per byte plus `STACK_PER_OPENER` per
//! opening bracket would overflow here: the thread is named after the
//! shape, so the abort names it.
//!
//! Shapes: the parser spike's 41 for JavaScript and TypeScript, 15
//! recursive constructs without brackets they missed, and the #96 review's
//! two bypasses (closers in a comment).

use fx_core::{ExtractError, Extractor, FactSink, FileInput, Limits, PathClass, RelPath};
use fx_lang_js::JsSource;

const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 10_000_000,
};

/// `(name, file extension, source for n repetitions)`.
type Shape = (&'static str, &'static str, fn(usize) -> String);

fn rep(s: &str, n: usize) -> String {
    s.repeat(n)
}

const SHAPES: &[Shape] = &[
    // The spike's shapes (ADR-0012 §stack).
    ("brackets", "js", |n| format!("x={}{}", rep("[", n), rep("]", n))),
    ("parens", "js", |n| format!("x={}1{}", rep("(", n), rep(")", n))),
    ("objects", "js", |n| format!("x={}1{}", rep("{a:", n), rep("}", n))),
    ("functions", "js", |n| rep("function f(){", n) + &rep("}", n)),
    ("binary", "js", |n| format!("x={}1", rep("1+", n))),
    ("unary", "js", |n| format!("x={}y", rep("!", n))),
    ("arrows", "js", |n| format!("x={}1", rep("a=>", n))),
    ("ternary", "js", |n| format!("x={}c", rep("a?b:", n))),
    ("assign", "js", |n| rep("a=", n) + "1"),
    ("news", "js", |n| format!("x={}X", rep("new ", n))),
    ("members", "js", |n| format!("x=a{}", rep(".b", n))),
    ("calls", "js", |n| format!("x=f{}", rep("()", n))),
    ("comma", "js", |n| format!("x=({}a)", rep("a,", n))),
    ("typeof", "js", |n| format!("x={}y", rep("typeof ", n))),
    ("labels", "js", |n| rep("a:", n) + ";"),
    ("ifchain", "js", |n| rep("if(1)", n) + ";"),
    ("forchain", "js", |n| rep("for(;;)", n) + ";"),
    ("withchain", "js", |n| rep("with(a)", n) + ";"),
    ("whilechain", "js", |n| rep("while(1)", n) + ";"),
    ("elseifchain", "js", |n| format!("if(1);{}", rep("else if(1);", n))),
    ("awaitchain", "js", |n| {
        format!("async function f(){{{}x}}", rep("await ", n))
    }),
    ("brackets-open", "js", |n| rep("[", n)),
    ("parens-open", "js", |n| rep("(", n)),
    ("blocks-open", "js", |n| rep("{", n)),
    ("jsxfrag", "tsx", |n| rep("<>", n) + &rep("</>", n)),
    ("jsxfrag-open", "tsx", |n| rep("<>", n)),
    ("jsxel", "tsx", |n| rep("<a>", n) + &rep("</a>", n)),
    ("generics", "ts", |n| format!("type T={}B{}", rep("A<", n), rep(">", n))),
    ("ts-gen-open", "ts", |n| format!("type T={}", rep("A<", n))),
    ("ts-assert", "ts", |n| rep("<A>", n) + "x"),
    ("ts-cond", "ts", |n| format!("type T={}D", rep("A extends B?C:", n))),
    ("ts-keyof", "ts", |n| format!("type T={}A", rep("keyof ", n))),
    ("ts-array", "ts", |n| format!("type T=A{}", rep("[]", n))),
    ("ts-union", "ts", |n| format!("type T={}A", rep("A|", n))),
    ("ts-tuple-open", "ts", |n| format!("type T={}", rep("[", n))),
    ("ts-paren-open", "ts", |n| format!("type T={}", rep("(", n))),
    ("ts-type-fn", "ts", |n| format!("type T={}A", rep("()=>", n))),
    ("ts-expr-gen", "ts", |n| {
        format!("a<{}{}", rep("A<", n), rep(">", n + 1))
    }),
    ("decorators", "ts", |n| rep("@a\n", n) + "class C{}"),
    ("combo-fn-label", "js", |n| {
        rep("function f(){", 999) + &rep("a:", n) + ";" + &rep("}", 999)
    }),
    ("combo-fn-arrow", "js", |n| {
        rep("function f(){", 999) + &rep("a=>", n) + "1" + &rep("}", 999)
    }),
    // Constructs the spike missed: recursion with no bracket.
    ("dochain", "js", |n| rep("do ", n) + ";" + &rep("while(1);", n)),
    ("yieldchain", "js", |n| format!("function*g(){{{}x}}", rep("yield ", n))),
    ("async-arrows", "js", |n| format!("x={}1", rep("async a=>", n))),
    ("exponent", "js", |n| format!("x={}a", rep("a**", n))),
    ("class-extends", "js", |n| {
        format!("x={}B{}", rep("class extends ", n), rep("{}", n))
    }),
    ("tagged-templates", "js", |n| format!("x=a{}", rep("``", n))),
    ("jsx-attr", "tsx", |n| format!("x={}/>", rep("<a b=", n))),
    ("ts-ctor-fn", "ts", |n| format!("type T={}A", rep("new()=>", n))),
    ("ts-intersection", "ts", |n| format!("type T={}A", rep("A&", n))),
    ("ts-readonly", "ts", |n| format!("type T={}A[]", rep("readonly ", n))),
    ("ts-as", "ts", |n| format!("x=y{}", rep(" as A", n))),
    ("ts-satisfies", "ts", |n| format!("x=y{}", rep(" satisfies A", n))),
    ("ts-nonnull", "ts", |n| format!("x=y{}", rep("!", n))),
    ("ts-infer", "ts", |n| {
        format!("type T={}D", rep("A extends infer U extends B?C:", n))
    }),
    ("ts-namespace", "ts", |n| format!("namespace A{}", rep(".B", n)) + "{}"),
    // The #96 review's bypasses: closers in a comment beside real nesting.
    ("bypass-parens", "js", |n| {
        format!("/*{}*/x={}1{}", rep(")", n), rep("(", n), rep(")", n))
    }),
    ("bypass-tuple", "ts", |n| {
        format!("/*{}*/type T={}", rep("]", n), rep("[", n))
    }),
];

/// The file for `shape` at `n`.
fn input(shape: &Shape, n: usize) -> (RelPath, Vec<u8>) {
    let path = RelPath::new(&format!("h.{}", shape.1)).expect("a valid path");
    (path, (shape.2)(n).into_bytes())
}

fn stack_for(path: &RelPath, bytes: &[u8]) -> u64 {
    JsSource.stack_bytes(&FileInput::text(path, PathClass::Prod, bytes))
}

/// The largest `n` the guard admits (oxc reads it), by doubling then bisecting.
fn largest(shape: &Shape) -> usize {
    let admits = |n: usize| {
        let (p, b) = input(shape, n);
        stack_for(&p, &b) > 0
    };
    assert!(admits(1), "{}: the guard rejects the smallest file", shape.0);
    let mut hi = 1;
    while admits(hi * 2) {
        hi *= 2;
        assert!(hi < 1 << 20, "{}: the guard never rejects it", shape.0);
    }
    let (mut lo, mut hi) = (hi, hi * 2);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if admits(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Runs `shape` at its largest admitted size on a `stack`-byte thread.
fn run(shape: &'static Shape, stack: usize) {
    let n = largest(shape);
    let (path, bytes) = input(shape, n);
    let name = shape.0;
    let stopped = std::thread::Builder::new()
        .name(format!("hostile-{name}"))
        .stack_size(stack)
        .spawn(move || {
            let file = FileInput::text(&path, PathClass::Prod, &bytes);
            let mut sink = FactSink::new(&file);
            let stopped = JsSource.extract(&mut sink, &LIMITS).err();
            sink.finish().expect("valid facts");
            stopped
        })
        .expect("a thread")
        .join()
        .unwrap_or_else(|_| panic!("{name}: panicked"));
    // oxc reads it, or stops and the fallback reads it; never a stop.
    assert!(
        matches!(stopped, None | Some(ExtractError::Fallback)),
        "{name}: {stopped:?}"
    );
}

#[test]
fn every_shape_parses_on_half_the_stack_it_asks_for() {
    for shape in SHAPES {
        let (path, bytes) = input(shape, largest(shape));
        run(shape, usize::try_from(stack_for(&path, &bytes) / 2).expect("fits"));
    }
}

/// One shape on one stack, in a child process: an overflow aborts the
/// process, so [`measure`] runs each attempt here. Not run on its own.
#[test]
#[ignore = "run by measure, with FX_HOSTILE_SHAPE and FX_HOSTILE_STACK"]
#[expect(
    clippy::disallowed_methods,
    reason = "a measurement harness: the shape and stack come from the parent process, which re-runs this binary"
)]
fn child() {
    let name = std::env::var("FX_HOSTILE_SHAPE").expect("FX_HOSTILE_SHAPE");
    let stack: usize = std::env::var("FX_HOSTILE_STACK")
        .expect("FX_HOSTILE_STACK")
        .parse()
        .expect("a number");
    let shape = SHAPES.iter().find(|s| s.0 == name).expect("a known shape");
    run(shape, stack);
}

/// Measures each shape's smallest stack, to 1 %, and writes
/// `shape, bytes, stack, stack per byte` to `FX_HOSTILE_OUT` (ADR-0012's
/// table). Run it in both profiles:
/// `cargo test [--release] -p fx-lang-js --test hostile -- --ignored --exact measure`.
#[test]
#[ignore = "a measurement, minutes long; writes FX_HOSTILE_OUT"]
#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "a measurement harness: the shape and stack come from the parent process, which re-runs this binary"
)]
fn measure() {
    let out = std::env::var("FX_HOSTILE_OUT").expect("FX_HOSTILE_OUT");
    let exe = std::env::current_exe().expect("this test binary");
    let passes = |name: &str, stack: u64| {
        std::process::Command::new(&exe)
            .args(["--ignored", "--exact", "child", "--test-threads=1"])
            .env("FX_HOSTILE_SHAPE", name)
            .env("FX_HOSTILE_STACK", stack.to_string())
            .output()
            .expect("run the child")
            .status
            .success()
    };
    let mut table = String::from("shape\tbytes\tstack\tper_byte\n");
    for shape in SHAPES {
        let (path, bytes) = input(shape, largest(shape));
        let (mut lo, mut hi) = (64 << 10, 4 * stack_for(&path, &bytes));
        assert!(passes(shape.0, hi), "{}: fails on 4x its stack", shape.0);
        while hi - lo > hi / 100 {
            let mid = lo + (hi - lo) / 2;
            if passes(shape.0, mid) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let len = u64::try_from(bytes.len()).expect("fits");
        table.push_str(&format!("{}\t{len}\t{hi}\t{}\n", shape.0, hi / len));
    }
    std::fs::write(out, table).expect("write the table");
}

#[test]
fn one_byte_more_is_the_fallback() {
    // The guard's edges, through the extractor: size and bracket depth.
    let path = RelPath::new("a.js").expect("a valid path");
    let at_cap = vec![b' '; fx_lang_js::MAX_OXC_BYTES];
    let over = vec![b' '; fx_lang_js::MAX_OXC_BYTES + 1];
    assert!(stack_for(&path, &at_cap) > 0);
    assert_eq!(stack_for(&path, &over), 0);
    let deep = |d: usize| format!("x={}1{}", "(".repeat(d), ")".repeat(d)).into_bytes();
    assert!(stack_for(&path, &deep(fx_lang_js::MAX_OPENERS)) > 0);
    assert_eq!(stack_for(&path, &deep(fx_lang_js::MAX_OPENERS + 1)), 0);
    // Closers in a comment cannot hide nesting (the #96 review's bypass).
    let hidden = format!(
        "/*{}*/x={}1",
        ")".repeat(80_000),
        "(".repeat(fx_lang_js::MAX_OPENERS + 1)
    );
    assert_eq!(stack_for(&path, hidden.as_bytes()), 0);
}
