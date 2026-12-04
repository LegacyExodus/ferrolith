//! npm lockfiles: `package-lock.json` and `npm-shrinkwrap.json`, formats v1 to v3.
//!
//! Format (docs.npmjs.com, "package-lock.json"):
//! - **v2 and v3** (npm 7 and later) list every installed package in
//!   `packages`, keyed by its folder: `node_modules/a`,
//!   `node_modules/a/node_modules/@s/b`, `packages/web/node_modules/c`.
//!   The key `""` is the root project. An entry with `"link": true` is a
//!   symbolic link to a workspace folder. v2 also carries the v1 section for
//!   old npm versions; npm ignores it when `packages` exists, and so do we.
//! - **v1** (npm 5 and 6) has only `dependencies`: entries keyed by name,
//!   each with a `version` and its own nested `dependencies`.

use crate::common::{Budget, dependency, depth_budget, json_too_deep, offset_in, range_of, text, to_u64, unquoted};
use fx_core::{
    DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits, StepId,
};
use serde::Deserialize;
use serde::de::{self, Deserializer as _, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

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
        let top: Fields<'_> = serde_json::from_str(body).map_err(|e| malformed(whole, body, &e))?;
        let mut run = Run {
            whole,
            sink,
            budget: Budget::new(limits),
            steps: Steps::new(),
        };
        // npm reads `packages` when it exists and never looks at `dependencies` then.
        match (top.packages, top.dependencies) {
            (Some(packages), _) => run.packages(packages),
            (None, Some(dependencies)) => run.v1(dependencies),
            (None, None) => Ok(()),
        }
    }
}

/// The last `/`-separated part of a path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The fields read from any lockfile object: the top level (`packages`,
/// `dependencies`), a `packages` entry (`name`, `version`, `link`) or a v1
/// entry (`version`, `dependencies`). Other fields say nothing about which
/// package is installed and are skipped unread.
///
/// Only a JSON object is accepted. serde's derived structs would also read an
/// array by position, which npm never does. A repeated field keeps its last
/// value and `null` counts as absent, as with `JSON.parse`.
#[derive(Default)]
struct Fields<'a> {
    packages: Option<&'a RawValue>,
    dependencies: Option<&'a RawValue>,
    name: Option<&'a RawValue>,
    version: Option<&'a RawValue>,
    link: Option<&'a RawValue>,
}

impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(FieldsVisitor)
    }
}

struct FieldsVisitor;

impl<'de> Visitor<'de> for FieldsVisitor {
    type Value = Fields<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = Fields::default();
        while let Some(key) = map.next_key::<JsonStr<'de>>()? {
            let slot = match key.0.as_ref() {
                "packages" => &mut fields.packages,
                "dependencies" => &mut fields.dependencies,
                "name" => &mut fields.name,
                "version" => &mut fields.version,
                "link" => &mut fields.link,
                _ => {
                    map.next_value::<de::IgnoredAny>()?;
                    continue;
                }
            };
            let value: &'de RawValue = map.next_value()?;
            *slot = (value.get() != "null").then_some(value);
        }
        Ok(fields)
    }
}

/// One JSON string, borrowed when it has no escapes.
#[derive(Deserialize)]
struct JsonStr<'a>(#[serde(borrow)] Cow<'a, str>);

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
    whole: &'a str,
    sink: &'s mut FactSink<'f>,
    budget: Budget,
    steps: Steps,
}

impl<'a> Run<'a, '_, '_> {
    /// v2 and v3: one fact per installed package folder.
    fn packages(&mut self, packages: &'a RawValue) -> Result<(), ExtractError> {
        for (key, (key_raw, value_raw)) in self.entries(packages)? {
            let at = offset_in(self.whole, key_raw.get());
            let Some(folder_name) = installed_name(&key).map_err(|()| ExtractError::Malformed { at })? else {
                // First-party: the root project (key ""), a workspace folder,
                // anything not under a node_modules segment.
                continue;
            };
            let entry: Fields<'_> = self.parse(value_raw)?;
            if let Some(link) = entry.link
                && self.parse::<bool>(link)?
            {
                continue; // A link to a workspace folder, listed under its own key.
            }
            let Some(version_raw) = entry.version else {
                return Err(ExtractError::Malformed { at });
            };
            let version = self.string(version_raw)?;
            let name = match entry.name {
                Some(n) => self.string(n)?,
                None => Cow::Borrowed(folder_name),
            };
            let key_range = unquoted(range_of(self.whole, key_raw.get())?, key_raw.get())?;
            let version_range = unquoted(range_of(self.whole, version_raw.get())?, version_raw.get())?;
            let derivation = vec![
                DraftStep {
                    step: self.steps.packages_entry.clone(),
                    range: Some(key_range),
                },
                DraftStep {
                    step: self.steps.version.clone(),
                    range: Some(version_range),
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
        for (key, (key_raw, value_raw)) in self.entries(dependencies)? {
            let at = offset_in(self.whole, key_raw.get());
            let entry: Fields<'_> = self.parse(value_raw)?;
            let Some(version_raw) = entry.version else {
                return Err(ExtractError::Malformed { at });
            };
            let written = self.string(version_raw)?;
            let key_range = unquoted(range_of(self.whole, key_raw.get())?, key_raw.get())?;
            let version_range = unquoted(range_of(self.whole, version_raw.get())?, version_raw.get())?;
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
            if let Some(nested) = entry.dependencies {
                self.v1(nested)?;
            }
        }
        Ok(())
    }

    /// An object's entries, by decoded key. A repeated key keeps its last
    /// value, as `JSON.parse` does. Every entry read counts against the budget.
    fn entries(&mut self, object: &'a RawValue) -> Result<Entries<'a>, ExtractError> {
        let mut de = serde_json::Deserializer::from_str(object.get());
        let visitor = EntriesVisitor {
            budget: &mut self.budget,
        };
        match de.deserialize_map(visitor) {
            Ok(entries) => Ok(entries),
            Err(_) if self.budget.spent() => Err(ExtractError::LimitExceeded(LimitKind::Nodes)),
            Err(_) => Err(self.bad_value(object)),
        }
    }

    /// Reads a value of the shape `T`. The value's syntax was checked by the
    /// first parse, so an error here is a wrong shape: malformed at its start.
    fn parse<T: Deserialize<'a>>(&self, raw: &'a RawValue) -> Result<T, ExtractError> {
        serde_json::from_str(raw.get()).map_err(|_| self.bad_value(raw))
    }

    fn bad_value(&self, raw: &RawValue) -> ExtractError {
        ExtractError::Malformed {
            at: offset_in(self.whole, raw.get()),
        }
    }

    fn string(&self, raw: &'a RawValue) -> Result<Cow<'a, str>, ExtractError> {
        self.parse::<JsonStr<'a>>(raw).map(|s| s.0)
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

/// `jsonwebtoken@8.5.1` or `@scope/name@1.0.0` into name and version.
fn split_alias(alias: &str) -> Option<(&str, &str)> {
    let at = alias.get(1..)?.rfind('@')?.checked_add(1)?;
    let (name, version) = (&alias[..at], &alias[at + 1..]);
    (!name.is_empty() && !version.is_empty()).then_some((name, version))
}

/// Malformed input at a syntax error's line and column inside `part`, a slice of `whole`.
fn malformed(whole: &str, part: &str, e: &serde_json::Error) -> ExtractError {
    let mut at = 0_usize;
    for (i, line) in part.split_inclusive('\n').enumerate() {
        if i.saturating_add(1) >= e.line() {
            at = at.saturating_add(e.column().saturating_sub(1).min(line.len()));
            break;
        }
        at = at.saturating_add(line.len());
    }
    ExtractError::Malformed {
        at: offset_in(whole, part).saturating_add(to_u64(at.min(part.len()))),
    }
}

type Entries<'a> = BTreeMap<Cow<'a, str>, (&'a RawValue, &'a RawValue)>;

/// Collects an object's entries with their raw keys, so each key keeps its position.
struct EntriesVisitor<'b> {
    budget: &'b mut Budget,
}

impl<'de> Visitor<'de> for EntriesVisitor<'_> {
    type Value = Entries<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = Entries::new();
        while let Some((key_raw, value_raw)) = map.next_entry::<&'de RawValue, &'de RawValue>()? {
            // The caller tells this stop apart through `Budget::spent`.
            self.budget.take().map_err(|_| de::Error::custom("node budget spent"))?;
            let key = serde_json::from_str::<JsonStr<'de>>(key_raw.get())
                .map_err(de::Error::custom)?
                .0;
            out.insert(key, (key_raw, value_raw));
        }
        Ok(out)
    }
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
        assert_eq!(split_alias("@s/b"), None);
        assert_eq!(split_alias("a@"), None);
        assert_eq!(split_alias(""), None);
    }

    #[test]
    fn file_name_is_the_last_segment() {
        assert_eq!(file_name("a/b/package-lock.json"), "package-lock.json");
        assert_eq!(file_name("package-lock.json"), "package-lock.json");
    }
}
