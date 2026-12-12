//! npm lockfiles: `package-lock.json` and `npm-shrinkwrap.json`, formats v1 to v3.
//!
//! Format (<https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json>,
//! checked 2026-12-11):
//! - **v2 and v3** (npm 7 and later) list every installed package in
//!   `packages`, keyed by its folder: `node_modules/a`,
//!   `node_modules/a/node_modules/@s/b`, `packages/web/node_modules/c`.
//!   The key `""` is the root project. An entry with `"link": true` is a
//!   symbolic link to a workspace folder. An uninstalled optional peer
//!   dependency has `"peer": true` and `"optional": true` with no `version`,
//!   and is skipped. v2 also carries the v1 section for old npm versions;
//!   npm ignores it when `packages` exists, and so do we.
//! - **v1** (npm 5 and 6) has only `dependencies`: entries keyed by name,
//!   each with a `version` and its own nested `dependencies`. Aliases are
//!   written `npm:<package>@<spec>`, where `<package>` is unscoped or
//!   `@scope/name`, so the separator is the first `@` after byte 0.

use crate::common::{Budget, dependency, depth_budget, file_name, json_too_deep, text};
use crate::json::Json;
use fx_core::{
    DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, StepId,
};
use serde_json::value::RawValue;
use std::borrow::Cow;

/// Reads npm's `package-lock.json` and `npm-shrinkwrap.json`.
///
/// It does not read `node_modules/.package-lock.json`: npm writes that file
/// as a cache of one machine's install, not as the project's lockfile.
#[derive(Clone, Copy, Debug, Default)]
pub struct NpmLock;

impl NpmLock {
    const FILE_NAMES: [&'static str; 2] = ["package-lock.json", "npm-shrinkwrap.json"];
}

impl Extractor for NpmLock {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-npm").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && Self::FILE_NAMES.contains(&file_name(file.path().as_str()))
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        if json_too_deep(body, depth_budget(limits)) {
            return Err(ExtractError::LimitExceeded(LimitKind::Depth));
        }
        let json = Json::new(whole);
        let [packages, dependencies] = json.fields(json.document(body)?, ["packages", "dependencies"])?;
        let mut run = Run {
            json,
            sink,
            budget: Budget::new(limits),
            steps: Steps::new(),
        };
        // npm reads `packages` when it exists and never looks at `dependencies` then.
        match (packages, dependencies) {
            (Some(packages), _) => run.packages(packages),
            (None, Some(dependencies)) => run.v1(dependencies),
            (None, None) => Ok(()),
        }
    }
}

struct Steps {
    packages_entry: StepId,
    v1_entry: StepId,
    version: StepId,
    alias: StepId,
}

impl Steps {
    fn new() -> Self {
        let id = |s: &str| StepId::new(s).expect("a valid step id");
        Self {
            packages_entry: id("deps.npm.packages-entry"),
            v1_entry: id("deps.npm.v1-dependencies-entry"),
            version: id("deps.npm.version"),
            alias: id("deps.npm.alias"),
        }
    }
}

struct Run<'a, 's, 'f> {
    json: Json<'a>,
    sink: &'s mut FactSink<'f>,
    budget: Budget,
    steps: Steps,
}

impl<'a> Run<'a, '_, '_> {
    /// v2 and v3: one fact per installed package folder.
    fn packages(&mut self, packages: &'a RawValue) -> Result<(), ExtractError> {
        let json = self.json;
        for (key, (key_raw, value_raw)) in json.entries(packages, &mut self.budget)? {
            let at = json.at(key_raw);
            let Some(folder_name) = installed_name(&key).map_err(|()| ExtractError::Malformed { at })? else {
                // First-party: the root project (key ""), a workspace folder,
                // anything not under a node_modules segment.
                continue;
            };
            let [name, version, link, peer, optional] =
                json.fields(value_raw, ["name", "version", "link", "peer", "optional"])?;
            if let Some(link) = link
                && json.parse::<bool>(link)?
            {
                continue; // A link to a workspace folder, listed under its own key.
            }
            let Some(version_raw) = version else {
                // Uninstalled optional peer dependencies omit `version` and carry
                // `"peer": true` and `"optional": true` (npm package-lock.json docs).
                let is_peer = peer.map(|p| json.parse::<bool>(p)).transpose()?.unwrap_or(false);
                let is_optional = optional.map(|o| json.parse::<bool>(o)).transpose()?.unwrap_or(false);
                if is_peer && is_optional {
                    continue;
                }
                return Err(ExtractError::Malformed { at });
            };
            let version = json.string(version_raw)?;
            let name = match name {
                Some(n) => json.string(n)?,
                None => Cow::Borrowed(folder_name),
            };
            let key_range = json.range(key_raw)?;
            let derivation = vec![
                DraftStep {
                    step: self.steps.packages_entry.clone(),
                    range: Some(key_range),
                },
                DraftStep {
                    step: self.steps.version.clone(),
                    range: Some(json.range(version_raw)?),
                },
            ];
            let draft = dependency(Ecosystem::Npm, &name, &version, key_range, derivation, at)?;
            self.sink.push(draft)?;
        }
        Ok(())
    }

    /// v1: entries keyed by name, each with its own nested `dependencies`.
    /// Recursion is bounded by the depth pre-scan: every level is two
    /// brackets deeper.
    fn v1(&mut self, dependencies: &'a RawValue) -> Result<(), ExtractError> {
        let json = self.json;
        for (key, (key_raw, value_raw)) in json.entries(dependencies, &mut self.budget)? {
            let at = json.at(key_raw);
            let [version, nested] = json.fields(value_raw, ["version", "dependencies"])?;
            let Some(version_raw) = version else {
                return Err(ExtractError::Malformed { at });
            };
            let written = json.string(version_raw)?;
            let key_range = json.range(key_raw)?;
            let version_range = json.range(version_raw)?;
            let mut derivation = vec![
                DraftStep {
                    step: self.steps.v1_entry.clone(),
                    range: Some(key_range),
                },
                DraftStep {
                    step: self.steps.version.clone(),
                    range: Some(version_range),
                },
            ];
            // A local folder (`file:`) is first-party; its own dependencies are still read.
            if !written.starts_with("file:") {
                let (name, version) = match written.strip_prefix("npm:") {
                    Some(alias) => {
                        derivation.push(DraftStep {
                            step: self.steps.alias.clone(),
                            range: Some(version_range),
                        });
                        split_alias(alias).ok_or(ExtractError::Malformed {
                            at: version_range.start,
                        })?
                    }
                    None => (key.as_ref(), written.as_ref()),
                };
                let draft = dependency(Ecosystem::Npm, name, version, key_range, derivation, at)?;
                self.sink.push(draft)?;
            }
            if let Some(nested) = nested {
                self.v1(nested)?;
            }
        }
        Ok(())
    }
}

/// The package name of an installed folder: what follows the last
/// `node_modules` segment, one segment or a scope and a name. `None` when
/// the folder is not under `node_modules` (first-party); an error when the
/// rest is not a package name.
fn installed_name(key: &str) -> Result<Option<&str>, ()> {
    let mut rest = None;
    let mut search = key;
    while let Some(i) = search.find("node_modules/") {
        let at_segment_start = i == 0 || search.as_bytes().get(i.wrapping_sub(1)) == Some(&b'/');
        let after = &search[i + "node_modules/".len()..];
        if at_segment_start {
            rest = Some(after);
        }
        search = after;
    }
    let Some(rest) = rest else {
        return Ok(None);
    };
    let mut parts = rest.split('/');
    let valid = match (parts.next(), parts.next(), parts.next()) {
        (Some(name), None, None) => !name.is_empty() && !name.starts_with('@'),
        (Some(scope), Some(name), None) => scope.len() > 1 && scope.starts_with('@') && !name.is_empty(),
        _ => false,
    };
    if valid { Ok(Some(rest)) } else { Err(()) }
}

/// `jsonwebtoken@8.5.1` or `@scope/name@git+ssh://git@github.com/...` into
/// package name and version/specifier. An npm package name never contains `@`
/// after byte 0, so the first `@` after byte 0 separates name and version.
fn split_alias(alias: &str) -> Option<(&str, &str)> {
    let at = alias.get(1..)?.find('@')?.checked_add(1)?;
    let (name, version) = (&alias[..at], &alias[at + 1..]);
    let mut parts = name.split('/');
    let valid_name = match (parts.next(), parts.next(), parts.next()) {
        (Some(pkg), None, None) => !pkg.is_empty() && !pkg.starts_with('@'),
        (Some(scope), Some(pkg), None) => scope.len() > 1 && scope.starts_with('@') && !pkg.is_empty(),
        _ => false,
    };
    (valid_name && !version.is_empty()).then_some((name, version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_name_follows_the_last_node_modules_segment() {
        assert_eq!(installed_name("node_modules/a"), Ok(Some("a")));
        assert_eq!(installed_name("node_modules/@s/b"), Ok(Some("@s/b")));
        assert_eq!(installed_name("node_modules/a/node_modules/@s/b"), Ok(Some("@s/b")));
        assert_eq!(installed_name("packages/web/node_modules/c"), Ok(Some("c")));
        // A scope named like the folder is not a segment boundary.
        assert_eq!(
            installed_name("node_modules/@x/my-node_modules"),
            Ok(Some("@x/my-node_modules"))
        );
        assert_eq!(
            installed_name("node_modules/@node_modules/a"),
            Ok(Some("@node_modules/a"))
        );
        // First-party folders.
        assert_eq!(installed_name("packages/web"), Ok(None));
        assert_eq!(installed_name("my_node_modules/a"), Ok(None));
        // Not a package name after the segment.
        assert_eq!(installed_name("node_modules/"), Err(()));
        assert_eq!(installed_name("node_modules/a/b"), Err(()));
        assert_eq!(installed_name("node_modules/@s"), Err(()));
        assert_eq!(installed_name("node_modules/@/b"), Err(()));
    }

    #[test]
    fn split_alias_handles_scopes() {
        assert_eq!(split_alias("jsonwebtoken@8.5.1"), Some(("jsonwebtoken", "8.5.1")));
        assert_eq!(split_alias("@s/b@1.0.0-rc.1"), Some(("@s/b", "1.0.0-rc.1")));
        assert_eq!(
            split_alias("@s/b@git+ssh://git@github.com/org/repo.git#abc"),
            Some(("@s/b", "git+ssh://git@github.com/org/repo.git#abc"))
        );
        assert_eq!(split_alias("@@1.0.0"), None);
        assert_eq!(split_alias("@/b@1.0.0"), None);
        assert_eq!(split_alias("@s/b"), None);
        assert_eq!(split_alias("a@"), None);
        assert_eq!(split_alias(""), None);
    }
}
