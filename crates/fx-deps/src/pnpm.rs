//! pnpm lockfiles: `pnpm-lock.yaml`, lockfile versions 5.x, 6.x and 9.x.
//!
//! Format (pnpm's `@pnpm/dependency-path` and its lockfile docs, checked
//! 2026-12-14): `packages` lists every resolved package once per key, and
//! the key says which:
//! - **5.x** (pnpm 5 to 7): `/name/1.2.3`, `/@scope/name/1.2.3`, with peers
//!   after an underscore (`/a/1.0.0_react@18.0.0`);
//! - **6.x** (pnpm 8): `/name@1.2.3`, with peers in parentheses
//!   (`/a@1.0.0(react@18.0.0)`);
//! - **9.x** (pnpm 9 and later): `name@1.2.3`, with peers only in the
//!   separate `snapshots` section, which repeats `packages` per peer set.
//!
//! A package from somewhere other than a registry (a tarball, git) carries
//! `version`, and in 5.x and 6.x also `name`; those fields win over the key.
//! The `importers` section lists the workspace's own projects: first-party,
//! never read. pnpm 10 may write an "env lockfile" first, as its own YAML
//! document (the `pnpm` binaries and config dependencies it installs for
//! itself); every document is read alike.

use crate::common::{Budget, dependency, depth_budget, file_name, is_npm_name, split_at_version, text};
use crate::yaml::{self, Node, Scalar};
use fx_core::{
    ByteRange, DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, Limits, StepId,
};

/// Reads pnpm's `pnpm-lock.yaml`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PnpmLock;

impl Extractor for PnpmLock {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-pnpm").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        // 3: the #99 review (names with `_`, `_` peers in 6.0).
        // 4: schema 1.4.
        // 5: schema 1.5 (B-02f).
        5
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file_name(file.path().as_str()) == "pnpm-lock.yaml"
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        let mut budget = Budget::new(limits);
        let docs = yaml::documents(whole, body, depth_budget(limits), &mut budget)?;
        let steps = Steps::new();
        for doc in docs.iter().filter(|d| !d.is_null()) {
            let version = doc
                .get("lockfileVersion")?
                .ok_or(ExtractError::Malformed { at: doc.at })?;
            let format = Format::of(version.scalar()?);
            let Some(packages) = doc.get("packages")? else {
                continue;
            };
            for (key, entry) in packages.entries()? {
                if let Some(draft) = read(format, key, entry, &steps)? {
                    sink.push(draft)?;
                }
            }
        }
        Ok(())
    }
}

/// How a `packages` key is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    /// `/name/version_peers`: lockfile versions before 6.
    Slash,
    /// `/name@version(peers)` (6.x) or `name@version` (7 and later).
    At,
}

impl Format {
    fn of(version: &Scalar<'_>) -> Self {
        let major = version.text.split('.').next().and_then(|m| m.parse::<u32>().ok());
        if major.is_some_and(|m| m < 6) {
            Self::Slash
        } else {
            Self::At
        }
    }
}

struct Steps {
    entry: StepId,
    name: StepId,
    version: StepId,
}

impl Steps {
    fn new() -> Self {
        let id = |s: &str| StepId::new(s).expect("a valid step id");
        Self {
            entry: id("deps.pnpm.packages-entry"),
            name: id("deps.pnpm.name"),
            version: id("deps.pnpm.version"),
        }
    }
}

/// One `packages` entry: its fact, or `None` for a skipped package.
fn read(
    format: Format,
    key: &Scalar<'_>,
    entry: &Node<'_>,
    steps: &Steps,
) -> Result<Option<fx_core::FactDraft>, ExtractError> {
    let at = key.range.start;
    let bad = || ExtractError::Malformed { at };
    let resolution = entry.get("resolution")?;
    // A local folder is first-party (A-9): `file:` and injected workspace
    // packages resolve to `{directory: …, type: directory}`, the one
    // resolution with a `directory` (pnpm's `DirectoryResolution`).
    if let Some(r) = resolution
        && r.get("directory")?.is_some()
    {
        return Ok(None);
    }
    let split = split_key(format, &key.text);
    // Workspace links and runtimes (`node@runtime:22.0.0`, the Node.js
    // binary) are not npm packages.
    if split.is_some_and(|(_, v)| v.starts_with("link:") || v.starts_with("runtime:")) {
        return Ok(None);
    }
    let name_field = entry.get("name")?.map(Node::scalar).transpose()?;
    let version_field = entry.get("version")?.map(Node::scalar).transpose()?;
    let name = match (name_field, split) {
        (Some(n), _) => n.text.as_ref(),
        (None, Some((n, _))) => n,
        (None, None) => return Err(bad()),
    };
    let (version, version_range) = match (version_field, split) {
        (Some(v), _) => (v.text.as_ref(), v.range),
        // Another protocol with no `version` field names no version (Q-E11).
        (None, Some((_, v))) if v.contains(':') => return Ok(None),
        (None, Some((_, v))) => (v, sub_range(key, v)),
        (None, None) => return Err(bad()),
    };
    if !is_npm_name(name) {
        return Err(bad());
    }
    let mut derivation = vec![DraftStep {
        step: steps.entry.clone(),
        range: Some(key.range),
    }];
    if let Some(n) = name_field {
        derivation.push(DraftStep {
            step: steps.name.clone(),
            range: Some(n.range),
        });
    }
    derivation.push(DraftStep {
        step: steps.version.clone(),
        range: Some(version_range),
    });
    dependency(Ecosystem::Npm, name, version, key.range, derivation, at).map(Some)
}

/// A key's package name and version, without peers or a patch hash.
fn split_key(format: Format, key: &str) -> Option<(&str, &str)> {
    match format {
        Format::Slash => {
            // The name first, from the left: one segment, or two when scoped.
            // Names and scopes may hold `_` (the #99 review).
            let path = key.strip_prefix('/')?;
            let cut = if path.starts_with('@') {
                path.match_indices('/').nth(1)?.0
            } else {
                path.find('/')?
            };
            let (name, rest) = path.split_at(cut);
            // Peers follow the version after `_`, or after `/` in older 5.x
            // files (the #99 review; not seen in the corpus).
            let version = rest.strip_prefix('/')?.split(['_', '/']).next()?;
            (!name.is_empty() && !version.is_empty()).then_some((name, version))
        }
        Format::At => {
            let (name, rest) = split_at_version(key.strip_prefix('/').unwrap_or(key))?;
            // Peers and a patch hash follow `(` (pnpm 8.1 on) or `_` (pnpm
            // 8.0, also lockfile 6.0; the #99 review). SemVer has no `_`; a
            // URL or other protocol keeps its own.
            let version = if rest.contains(':') {
                rest.split('(').next()?
            } else {
                rest.split(['(', '_']).next()?
            };
            (!version.is_empty()).then_some((name, version))
        }
    }
}

/// The range of `part`, a slice of `scalar.text`, when the text is written as
/// read (no escapes); otherwise the whole scalar.
fn sub_range(scalar: &Scalar<'_>, part: &str) -> ByteRange {
    let written = usize::try_from(scalar.range.end - scalar.range.start).ok();
    let offset = part.as_ptr().addr().wrapping_sub(scalar.text.as_ptr().addr());
    match (written, u64::try_from(offset), u64::try_from(part.len())) {
        (Some(w), Ok(o), Ok(n)) if w == scalar.text.len() && offset <= scalar.text.len() => {
            ByteRange::new(scalar.range.start + o, scalar.range.start + o + n).unwrap_or(scalar.range)
        }
        _ => scalar.range,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_split_by_format() {
        let s = |k| split_key(Format::Slash, k);
        assert_eq!(s("/a/1.0.0"), Some(("a", "1.0.0")));
        assert_eq!(s("/@s/a/1.0.0"), Some(("@s/a", "1.0.0")));
        assert_eq!(s("/a/1.0.0_react@18.0.0+@types+react@18.0.1"), Some(("a", "1.0.0")));
        assert_eq!(s("/a/"), None);
        // The #99 review: `_` in names and scopes; older `/` peers.
        assert_eq!(s("/my_pkg/1.2.3"), Some(("my_pkg", "1.2.3")));
        assert_eq!(s("/@my_org/pkg/1.2.3"), Some(("@my_org/pkg", "1.2.3")));
        assert_eq!(s("/@scope/my_pkg/1.2.3"), Some(("@scope/my_pkg", "1.2.3")));
        assert_eq!(s("/lodash_es/4.17.21_react@18.0.0"), Some(("lodash_es", "4.17.21")));
        assert_eq!(s("/react-dom/17.0.2/react@17.0.2"), Some(("react-dom", "17.0.2")));
        assert_eq!(s("/@s/a/1.0.0/@types+react@18.0.1"), Some(("@s/a", "1.0.0")));
        assert_eq!(s("/@s/1.0.0"), None, "a scope alone");
        assert_eq!(s("github.com/o/r/abc"), None);
        let a = |k| split_key(Format::At, k);
        assert_eq!(a("/a@1.0.0"), Some(("a", "1.0.0")));
        assert_eq!(a("/@s/a@1.0.0(react@18.0.0)(b@2.0.0)"), Some(("@s/a", "1.0.0")));
        assert_eq!(a("a@1.0.0"), Some(("a", "1.0.0")));
        assert_eq!(a("@s/a@1.0.0(patch_hash=abc)"), Some(("@s/a", "1.0.0")));
        assert_eq!(a("a@https://x.test/a.tgz"), Some(("a", "https://x.test/a.tgz")));
        // The #99 review: pnpm 8.0 wrote `_` peers and patch hashes.
        assert_eq!(a("/jose@4.15.0_patch_hash=abc123"), Some(("jose", "4.15.0")));
        assert_eq!(a("/a@1.0.0_react@18.0.0"), Some(("a", "1.0.0")));
        assert_eq!(a("a@https://x.test/a_b.tgz"), Some(("a", "https://x.test/a_b.tgz")));
        assert_eq!(a("@s/a"), None);
        assert_eq!(a("a@(react@1.0.0)"), None);
    }

    #[test]
    fn lockfile_versions_choose_the_key_format() {
        let f = |t: &str| {
            Format::of(&Scalar {
                text: t.into(),
                range: ByteRange::new(0, 0).expect("a range"),
                null: false,
            })
        };
        assert_eq!(f("5.4"), Format::Slash);
        assert_eq!(f("5"), Format::Slash);
        assert_eq!(f("6.0"), Format::At);
        assert_eq!(f("9.0"), Format::At);
        assert_eq!(f("x"), Format::At);
    }
}
