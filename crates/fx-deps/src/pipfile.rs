//! Pipenv's `Pipfile.lock`.
//!
//! A JSON object whose keys are package categories (`default`, `develop`,
//! and any custom category a Pipfile names) plus `_meta`. Each category maps
//! package names to entries; an installed version is written as `==X` (where
//! `X` is a valid PEP 440 version) or `===X` (PEP 440 arbitrary equality, any
//! non-empty run without whitespace, `;`, `,` or `)` — <https://peps.python.org/pep-0440/>,
//! checked 2026-12-11), and the operator is not part of the version. The two
//! degenerate forms pip accepts (`====1` with version `=1`, and empty `===`)
//! are rejected on purpose.
//!
//! - An entry with `path` is a local folder: the project's own code (A-9),
//!   skipped. Pipenv writes `file` for an archive (a local wheel or a URL)
//!   and `path` for a folder.
//! - `editable` does not make an entry local: an editable `git` entry is a
//!   checkout of someone else's code.
//! - A `git` or `file` entry without a version has no version to report
//!   (Q-E11), skipped.
//! - Any other entry without an exact version is malformed.

use crate::common::{Budget, dependency, depth_budget, file_name, is_pep440_version, json_too_deep, text, to_u64};
use crate::json::Json;
use fx_core::{
    ByteRange, DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits,
    StepId,
};
use std::borrow::Cow;

/// Reads Pipenv's `Pipfile.lock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PipfileLock;

impl Extractor for PipfileLock {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-pipfile").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file_name(file.path().as_str()) == "Pipfile.lock"
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        if json_too_deep(body, depth_budget(limits)) {
            return Err(ExtractError::LimitExceeded(LimitKind::Depth));
        }
        let json = Json::new(whole);
        let id = |s: &str| StepId::new(s).expect("a valid step id");
        let (entry_step, version_step) = (id("deps.pipfile.entry"), id("deps.pipfile.version"));
        let mut budget = Budget::new(limits);
        for (category, (_, packages)) in json.entries(json.document(body)?, &mut budget)? {
            if category == "_meta" {
                continue;
            }
            for (name, (key_raw, value_raw)) in json.entries(packages, &mut budget)? {
                let at = json.at(key_raw);
                let [version, path, git, file] = json.fields(value_raw, ["version", "path", "git", "file"])?;
                if path.is_some() {
                    continue; // A local folder (A-9).
                }
                let Some(version_raw) = version else {
                    if git.is_some() || file.is_some() {
                        continue; // No version to report (Q-E11).
                    }
                    return Err(ExtractError::Malformed { at });
                };
                let written = json.string(version_raw)?;
                let written_range = json.range(version_raw)?;
                let escaped = match &written {
                    Cow::Borrowed(_) => false,
                    Cow::Owned(_) => true,
                };
                let (version, version_range) =
                    exact(&written, escaped, written_range).ok_or(ExtractError::Malformed {
                        at: json.at(version_raw),
                    })?;
                let key_range = json.range(key_raw)?;
                let derivation = vec![
                    DraftStep {
                        step: entry_step.clone(),
                        range: Some(key_range),
                    },
                    DraftStep {
                        step: version_step.clone(),
                        range: Some(written_range),
                    },
                ];
                let draft = dependency(Ecosystem::Pypi, &name, version, version_range, derivation, at)?;
                sink.push(draft)?;
            }
        }
        Ok(())
    }
}

/// The version of an exact pin, `==X` (PEP 440 version) or `===X` (PEP 440
/// arbitrary equality: any non-empty run without whitespace, `;`, `,` or `)`,
/// not starting with `=` for `====`), with its range: after the operator when
/// the string was written without escapes (its text is then the file's), the
/// whole string otherwise.
fn exact(written: &str, escaped: bool, range: ByteRange) -> Option<(&str, ByteRange)> {
    let (operator, version) = if let Some(v) = written.strip_prefix("===") {
        if v.is_empty()
            || v.starts_with('=')
            || v.bytes()
                .any(|c| c.is_ascii_whitespace() || matches!(c, b';' | b',' | b')'))
        {
            return None;
        }
        (3, v)
    } else {
        let v = written.strip_prefix("==")?;
        if !is_pep440_version(v) {
            return None;
        }
        (2, v)
    };
    let range = if escaped {
        range
    } else {
        ByteRange::new(range.start.saturating_add(to_u64(operator)), range.end).ok()?
    };
    Some((version, range))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_pins_drop_the_operator() {
        let r = ByteRange::new(10, 18).unwrap();
        let (v, at) = exact("==1.2.3", false, r).unwrap();
        assert_eq!((v, at), ("1.2.3", ByteRange::new(12, 18).unwrap()));
        let (v, at) = exact("===1.2.3", false, r).unwrap();
        assert_eq!((v, at), ("1.2.3", ByteRange::new(13, 18).unwrap()));
        let (v, at) = exact("===latest", false, ByteRange::new(10, 19).unwrap()).unwrap();
        assert_eq!((v, at), ("latest", ByteRange::new(13, 19).unwrap()));
        let (v, at) = exact("===1.0-legacy", false, ByteRange::new(10, 23).unwrap()).unwrap();
        assert_eq!((v, at), ("1.0-legacy", ByteRange::new(13, 23).unwrap()));
        let (v, at) = exact("==1.2.3", true, r).unwrap();
        assert_eq!((v, at), ("1.2.3", r));
        for bad in [
            "1.2.3",
            ">=1.2.3",
            "==",
            "===",
            "=1.2.3",
            "*",
            "====1.0",
            "==1.2.*",
            "==1.0,!=1.1",
            "==TBD",
            "===a b",
            "===1.0,!=1.1",
            "===1.0;x",
            "===1.0)",
        ] {
            assert!(exact(bad, false, r).is_none(), "{bad}");
        }
    }
}
