//! pip requirements files: `requirements.txt` and its common variants.
//!
//! A requirements file is not a lockfile, but a pinned one (as
//! `pip-compile` and `pip freeze` write it) names exact versions. Only an
//! exact pin is a fact: one `==` clause with a valid PEP 440 version or one
//! `===` arbitrary-equality clause (<https://peps.python.org/pep-0440/>,
//! checked 2026-12-11) and valid PEP 508 extras
//! (<https://peps.python.org/pep-0508/>, checked 2026-12-11). pip accepts
//! two degenerate `===` forms (`a====1` with version `=1`, and `a===` with
//! an empty version) that this extractor skips on purpose. Ranges, wildcards, several clauses, URLs (`name @ url`),
//! environment variables and options are skipped, not reported as malformed:
//! a requirements file may hold any of them.
//!
//! Lines are read as pip reads them (pip's `req_file.py`): a line ending in
//! `\` continues on the next unless it is a comment; a `#` at the start or
//! after whitespace starts a comment; a line whose first word starts with
//! `-` is an option (`-r`, `-c`, `-e`, `--index-url`); a word starting with
//! `-` ends the requirement (`--hash`); `;` starts environment markers.
//!
//! Names are kept as written; PEP 503 normalization belongs to whoever
//! joins on them.

use crate::common::{Budget, dependency, is_pep440_version, offset_in, text, to_u64};
use fx_core::{
    ByteRange, DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, Limits, StepId,
};
use std::ops::Range;

/// Reads exact pins from pip requirements files.
#[derive(Clone, Copy, Debug, Default)]
pub struct Requirements;

impl Extractor for Requirements {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-requirements").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && is_requirements_path(file.path().as_str())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        let id = |s: &str| StepId::new(s).expect("a valid step id");
        let mut run = Run {
            sink,
            budget: Budget::new(limits),
            name_step: id("deps.requirements.name"),
            version_step: id("deps.requirements.version"),
        };
        let mut joined: Option<Logical> = None;
        for raw in body.split('\n') {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            let comment = line.trim_start().starts_with('#');
            let mut logical = joined.take().unwrap_or_default();
            if line.ends_with('\\') && !comment {
                // pip strips backslashes from both ends of a continued line.
                let piece = line.trim_matches('\\');
                logical.push(piece, offset_in(whole, piece));
                joined = Some(logical);
                continue;
            }
            if comment {
                logical.text.push(' '); // As pip does, so the comment is always stripped.
            }
            logical.push(line, offset_in(whole, line));
            run.line(&logical)?;
        }
        if let Some(logical) = joined {
            run.line(&logical)?; // The file ended on a continuation.
        }
        Ok(())
    }
}

/// `requirements.txt`; a `.txt` name with `requirements` and a `-`, `_` or
/// `.` before or after it (`requirements-dev.txt`, `test_requirements.txt`);
/// or any `.txt` in a `requirements/` folder. Letter case is ignored.
/// `requirements.in`, pip-compile's input, is not a pinned file.
fn is_requirements_path(path: &str) -> bool {
    let mut segments = path.rsplit('/');
    let name = segments.next().unwrap_or(path).to_ascii_lowercase();
    let Some(stem) = name.strip_suffix(".txt") else {
        return false;
    };
    let separator = |c: Option<char>| matches!(c, Some('-' | '_' | '.'));
    stem == "requirements"
        || stem
            .strip_prefix("requirements")
            .is_some_and(|rest| separator(rest.chars().next()))
        || stem
            .strip_suffix("requirements")
            .is_some_and(|rest| separator(rest.chars().last()))
        || segments.any(|dir| dir.eq_ignore_ascii_case("requirements"))
}

/// One logical line: physical lines joined, with where each piece came from.
#[derive(Default)]
struct Logical {
    text: String,
    /// For each piece copied from the file: its start in `text` and in the file.
    pieces: Vec<(usize, u64)>,
}

impl Logical {
    fn push(&mut self, piece: &str, at: u64) {
        self.pieces.push((self.text.len(), at));
        self.text.push_str(piece);
    }

    /// The file offset of byte `i` of `text`, which lies in a copied piece.
    fn file_offset(&self, i: usize) -> u64 {
        let piece = self.pieces.partition_point(|&(start, _)| start <= i).saturating_sub(1);
        let (start, at) = self.pieces.get(piece).copied().unwrap_or((0, 0));
        at.saturating_add(to_u64(i.saturating_sub(start)))
    }

    fn range(&self, r: Range<usize>) -> Result<ByteRange, ExtractError> {
        let start = self.file_offset(r.start);
        let end = self.file_offset(r.end.saturating_sub(1)).saturating_add(1);
        Ok(ByteRange::new(start, end)?)
    }
}

struct Run<'s, 'f> {
    sink: &'s mut FactSink<'f>,
    budget: Budget,
    name_step: StepId,
    version_step: StepId,
}

impl Run<'_, '_> {
    fn line(&mut self, logical: &Logical) -> Result<(), ExtractError> {
        if logical.text.trim().is_empty() {
            return Ok(());
        }
        self.budget.take()?;
        let Some((name, version)) = requirement(&logical.text) else {
            return Ok(()); // Not an exact pin.
        };
        let name_range = logical.range(name.clone())?;
        let version_range = logical.range(version.clone())?;
        let derivation = vec![
            DraftStep {
                step: self.name_step.clone(),
                range: Some(name_range),
            },
            DraftStep {
                step: self.version_step.clone(),
                range: Some(version_range),
            },
        ];
        let text = |r: Range<usize>| logical.text.get(r).unwrap_or_default();
        let draft = dependency(
            Ecosystem::Pypi,
            text(name),
            text(version),
            version_range,
            derivation,
            version_range.start,
        )?;
        self.sink.push(draft)?;
        Ok(())
    }
}

/// The name and version of an exact pin in one logical line, as ranges of it.
fn requirement(line: &str) -> Option<(Range<usize>, Range<usize>)> {
    // A comment: `#` at the start or after whitespace.
    let mut end = line.len();
    let mut after_space = true;
    for (i, c) in line.char_indices() {
        if c == '#' && after_space {
            end = i;
            break;
        }
        after_space = c.is_whitespace();
    }
    let kept = line.get(..end)?;
    let start = kept.len().saturating_sub(kept.trim_start().len());
    let kept = kept.trim();
    // Words split on spaces up to the first option; none when the line is an option.
    let mut args_end = 0;
    let mut pos = 0;
    for word in kept.split(' ') {
        if word.starts_with('-') {
            break;
        }
        pos += word.len();
        args_end = pos;
        pos += 1;
    }
    let args = kept.get(..args_end)?;
    let requirement = args.split(';').next().unwrap_or(args);
    let (name, version) = pin(requirement)?;
    let shift = |r: Range<usize>| r.start + start..r.end + start;
    Some((shift(name), shift(version)))
}

/// `name[extras] == version`, optionally in parentheses, and nothing else.
fn pin(req: &str) -> Option<(Range<usize>, Range<usize>)> {
    let b = req.as_bytes();
    let run = |mut i: usize, ok: fn(u8) -> bool| {
        while b.get(i).copied().is_some_and(ok) {
            i += 1;
        }
        i
    };
    let space = |c: u8| c.is_ascii_whitespace();
    // PEP 508 name: letters, digits, `.`, `_`, `-`; a letter or digit at each end.
    let name = 0..run(0, |c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    let n = req.get(name.clone())?.as_bytes();
    if !(n.first()?.is_ascii_alphanumeric() && n.last()?.is_ascii_alphanumeric()) {
        return None;
    }
    let mut i = run(name.end, space);
    if b.get(i) == Some(&b'[') {
        let close = i + req.get(i..)?.find(']')?;
        if !valid_extras(req.get(i + 1..close)?) {
            return None;
        }
        i = run(close + 1, space);
    }
    let paren = b.get(i) == Some(&b'(');
    if paren {
        i = run(i + 1, space);
    }
    let rest = req.get(i..)?;
    let operator = if rest.starts_with("===") {
        3
    } else if rest.starts_with("==") {
        2
    } else {
        return None;
    };
    let start = run(i + operator, space);
    let end = if operator == 3 {
        // PEP 440 arbitrary equality (`===`): any non-empty run up to
        // whitespace, `;`, `,` or `)` (`packaging`'s `===` pattern `[^\s;)]*`
        // plus comma clause split), rejecting a leading `=` (`a====1`).
        let end = run(start, |c| !c.is_ascii_whitespace() && !matches!(c, b';' | b',' | b')'));
        let v = req.get(start..end)?;
        if v.is_empty() || v.starts_with('=') {
            return None;
        }
        end
    } else {
        // PEP 440 characters only: no `*`, `,`, `$`, `@` or spaces.
        let end = run(start, |c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'!' | b'-')
        });
        if !is_pep440_version(req.get(start..end)?) {
            return None;
        }
        end
    };
    let mut i = run(end, space);
    if paren {
        if b.get(i) != Some(&b')') {
            return None;
        }
        i = run(i + 1, space);
    }
    (i == b.len()).then_some((name, start..end))
}

/// PEP 508 `extras_list`: empty, or comma-separated PEP 508 identifiers.
fn valid_extras(inside: &str) -> bool {
    let trimmed = inside.trim();
    if trimmed.is_empty() {
        return true;
    }
    trimmed.split(',').all(|item| {
        let b = item.trim().as_bytes();
        b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned(line: &str) -> Option<(&str, &str)> {
        let (n, v) = requirement(line)?;
        Some((&line[n], &line[v]))
    }

    #[test]
    fn exact_pins_only() {
        assert_eq!(pinned("a==1"), Some(("a", "1")));
        assert_eq!(
            pinned("  A.b-c_d[x,y] ( === 1.0+local ) ; os_name=='nt'"),
            Some(("A.b-c_d", "1.0+local"))
        );
        assert_eq!(pinned("a==1 --hash=sha256:00 # c"), Some(("a", "1")));
        assert_eq!(pinned("a==1#not-a-comment"), None);
        assert_eq!(pinned("a == 1 # comment"), Some(("a", "1")));
        assert_eq!(pinned("a==1.0.post1.dev2"), Some(("a", "1.0.post1.dev2")));
        assert_eq!(pinned("a==1!2.0"), Some(("a", "1!2.0")));
        assert_eq!(pinned("a===TBD"), Some(("a", "TBD")));
        assert_eq!(pinned("a===1.0-legacy"), Some(("a", "1.0-legacy")));
        assert_eq!(pinned("a ( === foo ) ; python_version<'3.12'"), Some(("a", "foo")));
        assert_eq!(pinned("a===1.0;python_version<'3.12'"), Some(("a", "1.0")));
        assert_eq!(pin("a===1.0;python_version<'3.12'"), None);
        for line in [
            "",
            "# a==1",
            "-r a.txt",
            "--hash=x a==1",
            "a>=1",
            "a~=1",
            "a!=1",
            "a==1.*",
            "a==1,!=1.1",
            "a===1.0,!=1.1",
            "a===1.0 )",
            "a===a b",
            "a==",
            "a @ https://x/a-1.whl",
            "a==${V}",
            "-a==1",
            "a-==1",
            "a===",
            "(a==1)",
            "a==(1)",
            "a==1)",
            "a[x==1",
            "./a.whl",
            "a====1",
        ] {
            assert_eq!(pinned(line), None, "{line}");
        }
    }

    #[test]
    fn requirements_paths() {
        for p in [
            "requirements.txt",
            "a/Requirements.TXT",
            "requirements-dev.txt",
            "requirements_all.txt",
            "test-requirements.txt",
            "ci-constraints-requirements.txt",
            "dev.requirements.txt",
            "requirements/dev.txt",
            "x/requirements/base.txt",
            "requirements/prod/base.txt",
            "a/requirements/prod/linux.txt",
        ] {
            assert!(is_requirements_path(p), "{p}");
        }
        for p in [
            "requirements.in",
            "myrequirements.txt",
            "requirementsdev.txt",
            "notes.txt",
            "requirements",
        ] {
            assert!(!is_requirements_path(p), "{p}");
        }
    }

    #[test]
    fn file_offsets_cross_pieces() {
        let mut l = Logical::default();
        l.push("ab", 10);
        l.text.push(' ');
        l.push("cd", 20);
        assert_eq!(l.file_offset(0), 10);
        assert_eq!(l.file_offset(1), 11);
        assert_eq!(l.file_offset(3), 20);
        assert_eq!(l.range(1..5).unwrap(), ByteRange::new(11, 22).unwrap());
    }
}
