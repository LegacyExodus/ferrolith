//! `Cargo.lock`, all formats (versions 1 to 4).
//!
//! Every `[[package]]` table names a package and its exact version. A
//! package with a `source` (a registry, a sparse registry or a git commit)
//! is a dependency. One without is a workspace member or a path crate:
//! first-party code. The old `[root]` and `[metadata]` tables of format 1
//! list nothing that `[[package]]` does not.

use crate::common::{Budget, dependency, depth_budget, range_of, text, to_u64, toml_too_deep, unquoted};
use fx_core::{
    ByteRange, DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits,
    StepId,
};
use serde::Deserialize;
use std::ops::Range;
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
        file.is_text() && file.path().as_str().rsplit('/').next() == Some("Cargo.lock")
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        if toml_too_deep(body, depth_budget(limits)) {
            return Err(ExtractError::LimitExceeded(LimitKind::Depth));
        }
        // Spans from the TOML parser are offsets into `body`.
        let base = to_u64(whole.len().saturating_sub(body.len()));
        let lock: Lock = toml::from_str(body).map_err(|e| ExtractError::Malformed {
            at: base.saturating_add(e.span().map_or(0, |s| to_u64(s.start))),
        })?;
        let package_step = StepId::new("deps.cargo.package").expect("a valid step id");
        let source_step = StepId::new("deps.cargo.source").expect("a valid step id");
        let mut budget = Budget::new(limits);
        for package in &lock.package {
            budget.take()?;
            let Some(source) = &package.source else {
                continue; // A workspace member or a path crate.
            };
            let token = |s: &Spanned<String>| -> Result<ByteRange, ExtractError> {
                let Range { start, end } = s.span();
                let part = body.get(start..end).ok_or(ExtractError::Malformed {
                    at: base.saturating_add(to_u64(start)),
                })?;
                unquoted(range_of(whole, part)?, part)
            };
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
