//! Go modules: `go.mod`.
//!
//! Format (<https://go.dev/ref/mod>, "go.mod files", checked 2026-12-11): one
//! directive per line, an empty one-line block `verb ()`, or a multi-line
//! block `verb (` … `)` with one entry per line; `//` starts a comment.
//! An argument is a bare word or a double-quoted Go string with Go's escapes.
//! Go refuses a raw string (`` `…` ``) or a quote inside a bare word as an
//! argument, and so does this reader. The `go` version follows `GoVersionRE`
//! from `golang.org/x/mod/modfile/rule.go` (`^([1-9][0-9]*)\.(0|[1-9][0-9]*)
//! (\.(0|[1-9][0-9]*))?([a-z]+[0-9]+)?$`). Each other rule here was checked
//! against `go mod edit -json` and `go list -m` (Go 1.27).
//!
//! - `require path version` names a module the build needs. From `go 1.17`
//!   the file lists every module that provides a package to the build, at its
//!   selected version (module graph pruning), so those facts are `proven`.
//!   Before 1.17, and with no `go` directive (which Go reads as 1.16), a
//!   requirement is a minimum that another module can raise: `inferred`.
//! - `replace old [version] => new [version]` swaps what is built. A module
//!   replacement is reported in place of the original; a replacement by a
//!   local folder is the project's own code and is skipped (A-9). A
//!   replacement for one version wins over one for all versions. The same
//!   replacement written twice is accepted; two different ones for the same
//!   module version are malformed, as the go command stops with
//!   "conflicting replacements".
//! - Other directives (`module`, `exclude`, `retract`, `toolchain`,
//!   `godebug`, `tool`, `ignore`, and any later ones) name no dependency.
//!
//! `go.sum` is not read: it holds checksums of every version the build
//! looked at, not of the ones it selected. `go.work` lists local modules.

use crate::common::{Budget, dependency, file_name, offset_in, range_of, text, to_u64};
use fx_core::{
    ByteRange, Confidence, DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, Limits,
    StepId,
};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

/// Reads `go.mod`.
#[derive(Clone, Copy, Debug, Default)]
pub struct GoMod;

impl Extractor for GoMod {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-go").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file_name(file.path().as_str()) == "go.mod"
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        let module = parse(whole, body, &mut Budget::new(limits))?;
        let confidence = match module.go {
            Some((major, minor)) if (major, minor) >= (1, 17) => Confidence::Proven,
            Some(_) | None => Confidence::Inferred,
        };
        let id = |s: &str| StepId::new(s).expect("a valid step id");
        let (require_step, version_step, replace_step) =
            (id("deps.go.require"), id("deps.go.version"), id("deps.go.replace"));
        for req in &module.requires {
            let path_range = req.path.range(whole)?;
            let mut derivation = vec![
                DraftStep {
                    step: require_step.clone(),
                    range: Some(path_range),
                },
                DraftStep {
                    step: version_step.clone(),
                    range: Some(req.version.range(whole)?),
                },
            ];
            let exact = module
                .replaces
                .get(&(req.path.text.clone(), Some(req.version.text.clone())));
            let (name, version) = match exact.or_else(|| module.replaces.get(&(req.path.text.clone(), None))) {
                None => (&req.path, &req.version),
                Some(Target::Local(_)) => continue, // The project's own code (A-9).
                Some(Target::Module(path, version)) => {
                    derivation.push(DraftStep {
                        step: replace_step.clone(),
                        range: Some(path.range(whole)?),
                    });
                    (path, version)
                }
            };
            let at = path_range.start;
            let mut draft = dependency(Ecosystem::Go, &name.text, &version.text, path_range, derivation, at)?;
            draft.confidence = confidence;
            sink.push(draft)?;
        }
        Ok(())
    }
}

/// One token with its decoded text and the raw slice of the file it came from.
#[derive(Clone, Debug)]
struct Token<'a> {
    text: Cow<'a, str>,
    raw: &'a str,
}

impl Token<'_> {
    /// The token's range in the file; a quoted token's without its quotes.
    fn range(&self, whole: &str) -> Result<ByteRange, ExtractError> {
        let range = range_of(whole, self.raw)?;
        if self.raw.starts_with('"') {
            // A quoted token holds at least its two quotes.
            return Ok(ByteRange::new(
                range.start.saturating_add(1),
                range.end.saturating_sub(1),
            )?);
        }
        Ok(range)
    }

    /// Whether Go reads the token as an argument: a double-quoted string,
    /// or a bare word without quote characters or block parentheses.
    fn is_arg(&self) -> bool {
        self.raw.starts_with('"') || (!matches!(self.raw, "(" | ")") && !self.raw.contains(['"', '\'', '`']))
    }
}

struct Require<'a> {
    path: Token<'a>,
    version: Token<'a>,
}

enum Target<'a> {
    /// A folder: the project's own code.
    Local(Token<'a>),
    /// A module path and version.
    Module(Token<'a>, Token<'a>),
}

impl Target<'_> {
    /// Whether two replacements name the same target.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Local(a), Self::Local(b)) => a.text == b.text,
            (Self::Module(a, v), Self::Module(b, w)) => a.text == b.text && v.text == w.text,
            (Self::Local(_), Self::Module(..)) | (Self::Module(..), Self::Local(_)) => false,
        }
    }
}

type Replaces<'a> = BTreeMap<(Cow<'a, str>, Option<Cow<'a, str>>), Target<'a>>;

struct Module<'a> {
    go: Option<(u32, u32)>,
    requires: Vec<Require<'a>>,
    replaces: Replaces<'a>,
}

fn parse<'a>(whole: &'a str, body: &'a str, budget: &mut Budget) -> Result<Module<'a>, ExtractError> {
    let mut module = Module {
        go: None,
        requires: Vec::new(),
        replaces: Replaces::new(),
    };
    let mut block: Option<(&'a str, u64)> = None;
    for line in body.split('\n') {
        let at = offset_in(whole, line);
        let tokens = tokens(line).map_err(|i| ExtractError::Malformed {
            at: at.saturating_add(to_u64(i)),
        })?;
        let Some((first, rest)) = tokens.split_first() else {
            continue;
        };
        let (verb, args) = match &block {
            Some(_) if first.raw == ")" && rest.is_empty() => {
                block = None;
                continue;
            }
            Some((verb, _)) => (*verb, tokens.as_slice()),
            // A verb is a bare word: Go reads `"require"` as an unknown directive.
            None if !matches!(first.raw, "(" | ")") && rest.len() == 1 && rest[0].raw == "(" => {
                block = Some((first.raw, at));
                continue;
            }
            None if !matches!(first.raw, "(" | ")") && rest.len() == 2 && rest[0].raw == "(" && rest[1].raw == ")" => {
                budget.take()?;
                continue; // An empty one-line block (`require ()`, `replace ()`, …).
            }
            None => (first.raw, rest),
        };
        let malformed = || ExtractError::Malformed { at };
        budget.take()?; // Every directive counts, whether or not it names a dependency.
        if matches!(verb, "require" | "replace" | "go") && !args.iter().all(Token::is_arg) {
            return Err(malformed());
        }
        match verb {
            "require" => {
                let [path, version] = args else { return Err(malformed()) };
                module.requires.push(Require {
                    path: path.clone(),
                    version: version.clone(),
                });
            }
            "replace" => {
                let arrow = args.iter().position(|t| t.raw == "=>").ok_or_else(malformed)?;
                let (old, new) = (&args[..arrow], &args[arrow + 1..]);
                let key = match old {
                    [path] => (path.text.clone(), None),
                    [path, version] => (path.text.clone(), Some(version.text.clone())),
                    _ => return Err(malformed()),
                };
                let target = match new {
                    [dir] if is_local_dir(&dir.text) => Target::Local(dir.clone()),
                    [path, version] => Target::Module(path.clone(), version.clone()),
                    _ => return Err(malformed()),
                };
                match module.replaces.entry(key) {
                    Entry::Vacant(slot) => {
                        slot.insert(target);
                    }
                    Entry::Occupied(slot) => {
                        if !slot.get().same(&target) {
                            return Err(malformed()); // "conflicting replacements"
                        }
                    }
                }
            }
            "go" => {
                let [version] = args else { return Err(malformed()) };
                if module.go.is_some() {
                    return Err(malformed());
                }
                module.go = Some(go_version(&version.text).ok_or_else(malformed)?);
            }
            "(" | ")" => return Err(malformed()), // Outside a block, Go refuses both.
            _ => {}                               // Directives that name no dependency.
        }
    }
    match block {
        Some((_, at)) => Err(ExtractError::Malformed { at }), // A block never closed.
        None => Ok(module),
    }
}

/// Splits one line into tokens; the error is the offset of the bad byte.
fn tokens(line: &str) -> Result<Vec<Token<'_>>, usize> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let start = i;
        let end = match b {
            b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c' => {
                i += 1;
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => break, // A comment to the end of the line.
            b'(' | b')' => i + 1,
            b'=' if bytes.get(i + 1) == Some(&b'>') => i + 2,
            b'"' => {
                let mut j = i + 1;
                loop {
                    match bytes.get(j) {
                        Some(b'\\') => j += 2,
                        Some(b'"') => break j + 1,
                        Some(_) => j += 1,
                        None => return Err(start),
                    }
                }
            }
            b'`' => {
                let close = line.get(i + 1..).and_then(|s| s.find('`')).ok_or(start)?;
                i + 1 + close + 1
            }
            _ => {
                let mut j = i;
                while let Some(&c) = bytes.get(j) {
                    let comment = c == b'/' && bytes.get(j + 1) == Some(&b'/');
                    if c.is_ascii_whitespace() || matches!(c, b'(' | b')' | b'"' | b'`') || comment {
                        break;
                    }
                    j += 1;
                }
                j
            }
        };
        let raw = line.get(start..end).ok_or(start)?;
        let text = match raw.as_bytes().first() {
            Some(b'"') => unescape(&raw[1..raw.len() - 1]).ok_or(start)?,
            Some(b'`') => Cow::Borrowed(&raw[1..raw.len() - 1]),
            _ => Cow::Borrowed(raw),
        };
        out.push(Token { text, raw });
        i = end;
    }
    Ok(out)
}

/// A double-quoted string's content, with Go's escapes (`strconv.Unquote`):
/// `\a \b \f \n \r \t \v \\ \"`, `\xHH`, `\ooo` (octal), `\uHHHH`,
/// `\UHHHHHHHH`. `None` for an escape Go refuses, or bytes that are not UTF-8.
fn unescape(s: &str) -> Option<Cow<'_, str>> {
    if !s.contains('\\') {
        return Some(Cow::Borrowed(s));
    }
    let digits = |t: &str, n: usize, radix: u32| -> Option<u32> {
        let d = t.get(..n)?;
        if !d.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        u32::from_str_radix(d, radix).ok()
    };
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('\\') {
        out.extend_from_slice(rest.get(..i)?.as_bytes());
        let tail = rest.get(i + 1..)?;
        let (byte, char, used) = match tail.bytes().next()? {
            b'a' => (Some(0x07), None, 1),
            b'b' => (Some(0x08), None, 1),
            b'f' => (Some(0x0c), None, 1),
            b'n' => (Some(b'\n'), None, 1),
            b'r' => (Some(b'\r'), None, 1),
            b't' => (Some(b'\t'), None, 1),
            b'v' => (Some(0x0b), None, 1),
            b'\\' => (Some(b'\\'), None, 1),
            b'"' => (Some(b'"'), None, 1),
            b'x' => (Some(u8::try_from(digits(tail.get(1..)?, 2, 16)?).ok()?), None, 3),
            b'0'..=b'7' => (Some(u8::try_from(digits(tail, 3, 8)?).ok()?), None, 3),
            b'u' => (None, Some(char::from_u32(digits(tail.get(1..)?, 4, 16)?)?), 5),
            b'U' => (None, Some(char::from_u32(digits(tail.get(1..)?, 8, 16)?)?), 9),
            _ => return None,
        };
        if let Some(b) = byte {
            out.push(b);
        }
        if let Some(c) = char {
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        rest = tail.get(used..)?;
    }
    out.extend_from_slice(rest.as_bytes());
    String::from_utf8(out).ok().map(Cow::Owned)
}

/// A replacement without a version must be a directory: rooted, or starting
/// with `./` or `../` (go.dev/ref/mod, "replace directive").
fn is_local_dir(path: &str) -> bool {
    let b = path.as_bytes();
    let drive = b.get(1) == Some(&b':') && b.first().is_some_and(u8::is_ascii_alphabetic);
    path == "."
        || path == ".."
        || ["./", "../", ".\\", "..\\", "/", "\\"]
            .iter()
            .any(|p| path.starts_with(p))
        || drive
}

/// Strict Go version (`GoVersionRE` in `golang.org/x/mod/modfile/rule.go`,
/// <https://go.dev/ref/mod>, checked 2026-12-11):
/// `^([1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?([a-z]+[0-9]+)?$`.
fn go_version(v: &str) -> Option<(u32, u32)> {
    let b = v.as_bytes();
    let mut i = 0;
    let positive_num = |i: &mut usize| -> Option<u32> {
        let start = *i;
        if !matches!(b.get(*i), Some(b'1'..=b'9')) {
            return None;
        }
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        v.get(start..*i)?.parse().ok()
    };
    let nonneg_num = |i: &mut usize| -> Option<u32> {
        let start = *i;
        match b.get(*i)? {
            b'0' => {
                *i += 1;
                Some(0)
            }
            b'1'..=b'9' => {
                while b.get(*i).is_some_and(u8::is_ascii_digit) {
                    *i += 1;
                }
                v.get(start..*i)?.parse().ok()
            }
            _ => None,
        }
    };
    let major = positive_num(&mut i)?;
    if b.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let minor = nonneg_num(&mut i)?;
    if b.get(i) == Some(&b'.') {
        i += 1;
        nonneg_num(&mut i)?;
    }
    if i < b.len() {
        let letters_start = i;
        while b.get(i).is_some_and(u8::is_ascii_lowercase) {
            i += 1;
        }
        let digits_start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if letters_start == digits_start || digits_start == i || i != b.len() {
            return None;
        }
    }
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(line: &str) -> Vec<String> {
        tokens(line).unwrap().into_iter().map(|t| t.text.into_owned()).collect()
    }

    #[test]
    fn tokens_split_on_space_comments_parens_and_arrows() {
        assert_eq!(texts("require a v1 // indirect"), ["require", "a", "v1"]);
        assert_eq!(texts("\ta => ../b"), ["a", "=>", "../b"]);
        assert_eq!(texts("require ("), ["require", "("]);
        assert_eq!(texts("\"a/b\" `v1.0.0`"), ["a/b", "v1.0.0"]);
        assert_eq!(texts(r#""a\"b""#), [r#"a"b"#]);
        assert_eq!(texts("a//comment"), ["a"]);
        assert_eq!(texts("   "), Vec::<String>::new());
        assert_eq!(tokens("\"open").map(|_| ()), Err(0));
        assert_eq!(tokens("a `open").map(|_| ()), Err(2));
        assert_eq!(tokens(r#""\q""#).map(|_| ()), Err(0));
    }

    /// The cases Go's `strconv.Unquote` accepts and refuses, as `go mod edit` showed.
    #[test]
    fn go_escapes() {
        for (escaped, plain) in [
            (r"example", "example"),
            (r"ex\U00000061mple", "example"),
            (r"ex\x61mple", "example"),
            (r"ex\141mple", "example"),
            (r"a\\b", r"a\b"),
            (r#"a\"b"#, r#"a"b"#),
            (r"a\nb", "a\nb"),
            (r"\a\b\f\r\t\v", "\x07\x08\x0c\r\t\x0b"),
            (r"éé", "éé"),
        ] {
            assert_eq!(unescape(escaped).as_deref(), Some(plain), "{escaped}");
        }
        for bad in [
            r"a\'b",
            r"a\q",
            r"a\x6",
            r"a\x+1",
            r"a\400",
            r"a\18",
            r"a\uD800",
            r"a\u12",
            r"a\U00110000",
            r"a\xff",
            r"a\",
        ] {
            assert_eq!(unescape(bad), None, "{bad}");
        }
    }

    #[test]
    fn go_versions() {
        assert_eq!(go_version("1.16"), Some((1, 16)));
        assert_eq!(go_version("1.21.0"), Some((1, 21)));
        assert_eq!(go_version("1.22rc1"), Some((1, 22)));
        assert_eq!(go_version("1"), None);
        assert_eq!(go_version("x.y"), None);
    }

    #[test]
    fn local_dirs() {
        for p in [".", "..", "./a", "../a", "/abs", "C:\\a", ".\\a", "\\\\server\\a"] {
            assert!(is_local_dir(p), "{p}");
        }
        for p in ["example.com/a", "a", "v1.0.0"] {
            assert!(!is_local_dir(p), "{p}");
        }
    }
}
