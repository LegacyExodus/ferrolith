//! `Cargo.lock`, all formats (versions 1 to 4).
//!
//! Every `[[package]]` table names a package and its exact version. A
//! package with a `source` (a registry, a sparse registry or a git commit)
//! is a dependency. One without is a workspace member or a path crate:
//! first-party code. The old `[root]` and `[metadata]` tables of format 1
//! list nothing that `[[package]]` does not.

use crate::common::{Budget, dependency, file_name, text, toml_document, toml_range};
use fx_core::{DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, Limits, StepId};
use serde::Deserialize;
use toml::Spanned;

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
        let lock: Lock = toml_document(whole, body, limits)?;
        let package_step = StepId::new("deps.cargo.package").expect("a valid step id");
        let source_step = StepId::new("deps.cargo.source").expect("a valid step id");
        let mut budget = Budget::new(limits);
        for package in &lock.package {
            budget.take()?;
            let Some(source) = &package.source else {
                continue; // A workspace member or a path crate.
            };
            let token = |s: &Spanned<String>| toml_range(whole, body, s.span());
            let name_range = token(&package.name)?;
            let version_range = token(&package.version)?;
            let derivation = vec![
                DraftStep {
                    step: package_step.clone(),
                    range: Some(name_range),
                },
                DraftStep {
                    step: source_step.clone(),
                    range: Some(token(source)?),
                },
            ];
            let draft = dependency(
                Ecosystem::Cargo,
                package.name.get_ref(),
                package.version.get_ref(),
                version_range,
                derivation,
                version_range.start,
            )?;
            sink.push(draft)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Lock {
    #[serde(default)]
    package: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: Spanned<String>,
    version: Spanned<String>,
    #[serde(default)]
    source: Option<Spanned<String>>,
}
