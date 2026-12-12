//! `Cargo.lock`, all formats (versions 1 to 4).
//!
//! Every `[[package]]` table names a package and its exact version. A
//! package with a `source` (a registry, a sparse registry or a git commit)
//! is a dependency. One without is a workspace member or a path crate:
//! first-party code. The old `[root]` and `[metadata]` tables of format 1
//! list nothing that `[[package]]` does not.
//!
//! Tables are read as tables only (`toml_tree`): a positional array is
//! malformed rather than deserialized by field order.

use crate::common::{Budget, dependency, file_name, text, toml_at, toml_range, toml_tree};
use fx_core::{DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, Limits, StepId};
use std::ops::Range;
use toml::Spanned;
use toml::de::{DeString, DeTable, DeValue};

/// Reads `Cargo.lock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CargoLock;

impl Extractor for CargoLock {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-cargo").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file_name(file.path().as_str()) == "Cargo.lock"
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        let doc = toml_tree(whole, body, limits)?;
        let malformed = |span: &Range<usize>| ExtractError::Malformed {
            at: toml_at(whole, body, span),
        };
        let [list] = fields(&doc, ["package"]);
        let Some((_, list)) = list else {
            return Ok(()); // A lockfile with no packages.
        };
        let DeValue::Array(items) = list.get_ref() else {
            return Err(malformed(&list.span()));
        };
        let package_step = StepId::new("deps.cargo.package").expect("a valid step id");
        let source_step = StepId::new("deps.cargo.source").expect("a valid step id");
        let mut budget = Budget::new(limits);
        for item in items.iter() {
            budget.take()?;
            let DeValue::Table(package) = item.get_ref() else {
                return Err(malformed(&item.span()));
            };
            let [name, version, source] = fields(package, ["name", "version", "source"]);
            let (_, name) = name.ok_or_else(|| malformed(&item.span()))?;
            let name_text = name.get_ref().as_str().ok_or_else(|| malformed(&name.span()))?;
            let (_, version) = version.ok_or_else(|| malformed(&item.span()))?;
            let version_text = version.get_ref().as_str().ok_or_else(|| malformed(&version.span()))?;
            let Some((_, source)) = source else {
                continue; // A workspace member or a path crate.
            };
            if source.get_ref().as_str().is_none() {
                return Err(malformed(&source.span()));
            }
            let name_range = toml_range(whole, body, name.span())?;
            let version_range = toml_range(whole, body, version.span())?;
            let derivation = vec![
                DraftStep {
                    step: package_step.clone(),
                    range: Some(name_range),
                },
                DraftStep {
                    step: source_step.clone(),
                    range: Some(toml_range(whole, body, source.span())?),
                },
            ];
            let draft = dependency(
                Ecosystem::Cargo,
                name_text,
                version_text,
                version_range,
                derivation,
                version_range.start,
            )?;
            sink.push(draft)?;
        }
        Ok(())
    }
}

type Entry<'t, 'i> = (&'t Spanned<DeString<'i>>, &'t Spanned<DeValue<'i>>);

fn fields<'t, 'i, const N: usize>(table: &'t DeTable<'i>, names: [&str; N]) -> [Option<Entry<'t, 'i>>; N] {
    let mut out = [None; N];
    for (key, value) in table.iter() {
        if let Some(i) = names.iter().position(|n| *n == key.get_ref().as_ref())
            && let Some(slot) = out.get_mut(i)
        {
            *slot = Some((key, value));
        }
    }
    out
}
