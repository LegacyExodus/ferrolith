//! Python lockfiles in TOML: Poetry's `poetry.lock`, uv's `uv.lock` and the
//! standard `pylock.toml` (PEP 751).
//!
//! Each lists packages as an array of tables, one table per installed
//! package, with its `name`, its exact `version` and where it comes from.
//! The source decides whether a package is a dependency (A-9):
//!
//! | Format | Dependency | Local source tree (skipped) |
//! |---|---|---|
//! | `poetry.lock`, `[[package]]` | no `[package.source]`, or `type` `legacy`, `git`, `url`, `file` | `type = "directory"` |
//! | `uv.lock`, `[[package]]` | `source` `registry`, `git`, `url`, `path` | `source` `editable`, `virtual`, `directory` |
//! | `pylock.toml`, `[[packages]]` | `index`, `sdist`, `wheels`, `vcs`, `archive`, or none | `directory` |
//!
//! A local archive (`file`, `path`, `archive`) is a third-party package
//! whose code is not scanned as source, so it is a dependency. A source type
//! not listed is malformed rather than guessed.
//!
//! A package without a version cannot be a fact (Q-E11). Poetry and uv's
//! registry packages always have one, so its absence is malformed; PEP 751
//! and uv's git, URL and path packages may leave it out, and are skipped.
//!
//! Tables are read as tables only: an array is never read by position.

use crate::common::{Budget, dependency, file_name, text, toml_at, toml_range, toml_tree};
use fx_core::{DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, Limits, StepId};
use std::ops::Range;
use toml::Spanned;
use toml::de::{DeString, DeTable, DeValue};

/// Reads Poetry's `poetry.lock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PoetryLock;

/// Reads uv's `uv.lock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UvLock;

/// Reads `pylock.toml` and `pylock.<name>.toml` (PEP 751).
#[derive(Clone, Copy, Debug, Default)]
pub struct PylockToml;

impl Extractor for PoetryLock {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-poetry").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file_name(file.path().as_str()) == "poetry.lock"
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        read(sink, limits, Format::Poetry)
    }
}

impl Extractor for UvLock {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-uv").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file_name(file.path().as_str()) == "uv.lock"
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        read(sink, limits, Format::Uv)
    }
}

impl Extractor for PylockToml {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-pylock").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && is_pylock_name(file_name(file.path().as_str()))
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        read(sink, limits, Format::Pylock)
    }
}

/// `pylock.toml`, or `pylock.<name>.toml` where the name has no dot
/// (PEP 751, "File Name").
fn is_pylock_name(name: &str) -> bool {
    match name.strip_prefix("pylock.").and_then(|s| s.strip_suffix(".toml")) {
        Some(middle) => !middle.is_empty() && !middle.contains('.'),
        None => name == "pylock.toml",
    }
}

#[derive(Clone, Copy)]
enum Format {
    Poetry,
    Uv,
    Pylock,
}

impl Format {
    /// The key of the array of package tables.
    fn list(self) -> &'static str {
        match self {
            Self::Poetry | Self::Uv => "package",
            Self::Pylock => "packages",
        }
    }

    fn steps(self) -> (StepId, StepId) {
        let (package, source) = match self {
            Self::Poetry => ("deps.poetry.package", "deps.poetry.source"),
            Self::Uv => ("deps.uv.package", "deps.uv.source"),
            Self::Pylock => ("deps.pylock.package", "deps.pylock.source"),
        };
        let id = |s: &str| StepId::new(s).expect("a valid step id");
        (id(package), id(source))
    }
}

/// What a package's source makes of it.
enum Verdict {
    /// A dependency. `source` is the span that says where it comes from;
    /// `needs_version` says whether a missing version is malformed.
    Dependency {
        source: Option<Range<usize>>,
        needs_version: bool,
    },
    /// A local source tree: the project's own code (A-9).
    Local,
}

type Entry<'t, 'i> = (&'t Spanned<DeString<'i>>, &'t Spanned<DeValue<'i>>);

/// The named entries of a table, in the order of `names`, in one pass.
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

fn read(sink: &mut FactSink<'_>, limits: &Limits, format: Format) -> Result<(), ExtractError> {
    let (whole, body) = text(sink.file().bytes(), limits)?;
    let doc = toml_tree(whole, body, limits)?;
    let malformed = |span: &Range<usize>| ExtractError::Malformed {
        at: toml_at(whole, body, span),
    };
    let [list] = fields(&doc, [format.list()]);
    let Some((_, list)) = list else {
        return Ok(()); // A lock of a project with no packages.
    };
    let DeValue::Array(items) = list.get_ref() else {
        return Err(malformed(&list.span()));
    };
    let (package_step, source_step) = format.steps();
    let mut budget = Budget::new(limits);
    for item in items.iter() {
        budget.take()?;
        let DeValue::Table(package) = item.get_ref() else {
            return Err(malformed(&item.span()));
        };
        let [name, version] = fields(package, ["name", "version"]);
        let (_, name) = name.ok_or_else(|| malformed(&item.span()))?;
        let name_text = name.get_ref().as_str().ok_or_else(|| malformed(&name.span()))?;
        let verdict = match format {
            Format::Poetry => poetry(package, &malformed)?,
            Format::Uv => uv(package, &item.span(), &malformed)?,
            Format::Pylock => pylock(package),
        };
        let Verdict::Dependency { source, needs_version } = verdict else {
            continue; // The project's own code (A-9).
        };
        let Some((_, version)) = version else {
            if needs_version {
                return Err(malformed(&item.span()));
            }
            continue; // No version to report (Q-E11).
        };
        let version_text = version.get_ref().as_str().ok_or_else(|| malformed(&version.span()))?;
        let version_range = toml_range(whole, body, version.span())?;
        let mut derivation = vec![DraftStep {
            step: package_step.clone(),
            range: Some(toml_range(whole, body, name.span())?),
        }];
        if let Some(span) = source {
            derivation.push(DraftStep {
                step: source_step.clone(),
                range: Some(toml_range(whole, body, span)?),
            });
        }
        let draft = dependency(
            Ecosystem::Pypi,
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

/// Poetry: `[package.source]` with a `type`; no source is the package index.
fn poetry(package: &DeTable<'_>, malformed: &dyn Fn(&Range<usize>) -> ExtractError) -> Result<Verdict, ExtractError> {
    let [source] = fields(package, ["source"]);
    let Some((_, source)) = source else {
        return Ok(Verdict::Dependency {
            source: None,
            needs_version: true,
        });
    };
    let DeValue::Table(table) = source.get_ref() else {
        return Err(malformed(&source.span()));
    };
    let [kind] = fields(table, ["type"]);
    let (_, kind) = kind.ok_or_else(|| malformed(&source.span()))?;
    match kind.get_ref().as_str() {
        Some("directory") => Ok(Verdict::Local),
        Some("legacy" | "git" | "url" | "file") => Ok(Verdict::Dependency {
            source: Some(kind.span()),
            needs_version: true,
        }),
        Some(_) | None => Err(malformed(&kind.span())),
    }
}

/// uv: `source` is an inline table matching `SourceWire` (`astral-sh/uv` at
/// `6923f6f`, `crates/uv-lock/src/lock/mod.rs:8730-8755`): one key naming the
/// source kind, except `Direct` (`url`), which also permits an optional string
/// `subdirectory`.
fn uv(
    package: &DeTable<'_>,
    item: &Range<usize>,
    malformed: &dyn Fn(&Range<usize>) -> ExtractError,
) -> Result<Verdict, ExtractError> {
    let [source] = fields(package, ["source"]);
    let (_, source) = source.ok_or_else(|| malformed(item))?;
    let DeValue::Table(table) = source.get_ref() else {
        return Err(malformed(&source.span()));
    };
    let kind = match table.len() {
        1 => table
            .iter()
            .next()
            .map(|(k, _)| k)
            .ok_or_else(|| malformed(&source.span()))?,
        2 => match fields(table, ["url", "subdirectory"]) {
            [Some((url, _)), Some((_, sub))] if sub.get_ref().as_str().is_some() => url,
            _ => return Err(malformed(&source.span())),
        },
        _ => return Err(malformed(&source.span())),
    };
    let dependency = |needs_version| Verdict::Dependency {
        source: Some(kind.span()),
        needs_version,
    };
    match kind.get_ref().as_ref() {
        "registry" => Ok(dependency(true)),
        "git" | "url" | "path" => Ok(dependency(false)),
        "editable" | "virtual" | "directory" => Ok(Verdict::Local),
        _ => Err(malformed(&kind.span())),
    }
}

/// PEP 751: `directory` is a local source tree; any other source, or none,
/// is a dependency. The first source key present is the one cited.
fn pylock(package: &DeTable<'_>) -> Verdict {
    let [directory, vcs, archive, sdist, wheels, index] =
        fields(package, ["directory", "vcs", "archive", "sdist", "wheels", "index"]);
    if directory.is_some() {
        return Verdict::Local;
    }
    let source = [vcs, archive, sdist, wheels, index].into_iter().flatten().next();
    Verdict::Dependency {
        source: source.map(|(key, _)| key.span()),
        needs_version: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pylock_names() {
        assert!(is_pylock_name("pylock.toml"));
        assert!(is_pylock_name("pylock.dev.toml"));
        assert!(!is_pylock_name("pylock..toml"));
        assert!(!is_pylock_name("pylock.a.b.toml"));
        assert!(!is_pylock_name("pylock.json"));
        assert!(!is_pylock_name("my-pylock.toml"));
    }
}
