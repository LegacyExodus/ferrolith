//! yarn lockfiles: `yarn.lock` from yarn 1 and from yarn 2 and later (Berry).
//!
//! - **v1** (`# yarn lockfile v1`) is yarn's own text format (yarn 1.22
//!   `src/lockfile/stringify.js`, checked 2026-12-14). An entry starts at
//!   column 0 with the specifiers that resolve to it, comma-separated and
//!   quoted when needed, and a colon: `"@s/a@^1.0.0", "@s/a@^1.1.0":`. Its
//!   fields follow, two spaces in: `version "1.2.3"`, `resolved "…"`, and
//!   blocks such as `dependencies:` whose lines sit four spaces in. A
//!   specifier `alias@npm:real@^1` installs `real`.
//! - **Berry** is YAML with a `__metadata` mapping. Every other top-level key
//!   is an entry with `version` and `resolution` (`name@npm:1.2.3`); the
//!   resolution's protocol says where the package comes from.
//!
//! First-party code is skipped (A-9): v1 `file:` and `link:` folders, Berry
//! `workspace:`, `link:`, `portal:` and `file:` folders. A local archive
//! (`file:a.tgz`) is someone else's package and is read. Berry's `patch:`
//! entries are the same package as the entry they patch, which is listed
//! too, so they are skipped rather than counted twice.

use crate::common::{
    Budget, dependency, depth_budget, file_name, is_npm_name, offset_in, range_of, split_at_version, text, unquoted,
};
use crate::yaml;
use fx_core::{DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, FactSink, FileInput, Limits, StepId};
use std::borrow::Cow;

/// Reads yarn's `yarn.lock`, v1 and Berry.
#[derive(Clone, Copy, Debug, Default)]
pub struct YarnLock;

impl Extractor for YarnLock {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("deps-yarn").expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        // 3: the #99 review (an alias with no range, trimmed blanks).
        // 4: schema 1.4; a range is not a name.
        // 5: schema 1.5 (B-02f).
        5
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file_name(file.path().as_str()) == "yarn.lock"
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let (whole, body) = text(sink.file().bytes(), limits)?;
        let mut budget = Budget::new(limits);
        let steps = Steps::new();
        if is_berry(body) {
            berry(sink, whole, body, limits, &mut budget, &steps)
        } else {
            v1(sink, whole, body, &mut budget, &steps)
        }
    }
}

struct Steps {
    entry: StepId,
    resolution: StepId,
    version: StepId,
    alias: StepId,
}

impl Steps {
    fn new() -> Self {
        let id = |s: &str| StepId::new(s).expect("a valid step id");
        Self {
            entry: id("deps.yarn.entry"),
            resolution: id("deps.yarn.resolution"),
            version: id("deps.yarn.version"),
            alias: id("deps.yarn.alias"),
        }
    }
}

/// Berry writes `__metadata:` at column 0; yarn 1 never does.
fn is_berry(body: &str) -> bool {
    body.lines().any(|l| l.starts_with("__metadata:"))
}

/// Whether a `file:` path names an archive, not a folder. Berry may end the
/// path with `::locator=` and no `#` (the #99 review).
fn is_archive(path: &str) -> bool {
    let p = path.split('#').next().unwrap_or(path);
    let p = p.split("::").next().unwrap_or(p).to_ascii_lowercase();
    [".tgz", ".tar.gz", ".tar"].iter().any(|ext| p.ends_with(ext))
}

fn berry(
    sink: &mut FactSink<'_>,
    whole: &str,
    body: &str,
    limits: &Limits,
    budget: &mut Budget,
    steps: &Steps,
) -> Result<(), ExtractError> {
    let docs = yaml::documents(whole, body, depth_budget(limits), budget)?;
    let [doc] = docs.as_slice() else {
        // yarn reads one document: a second is not a lockfile it wrote.
        let at = docs.get(1).map_or(0, |d| d.at);
        return Err(ExtractError::Malformed { at });
    };
    for (key, entry) in doc.entries()? {
        if key.text == "__metadata" {
            continue;
        }
        let at = key.range.start;
        let bad = || ExtractError::Malformed { at };
        let resolution = entry.get("resolution")?.ok_or_else(bad)?.scalar()?;
        let (name, rest) = split_at_version(&resolution.text).ok_or_else(bad)?;
        let protocol = rest.split_once(':').map_or("", |(p, _)| p);
        let local_folder = match protocol {
            "workspace" | "link" | "portal" => true,
            "file" => !is_archive(rest),
            _ => false,
        };
        if local_folder || protocol == "patch" {
            continue;
        }
        let version = entry.get("version")?.ok_or_else(bad)?.scalar()?;
        if !is_npm_name(name) {
            return Err(bad());
        }
        let derivation = vec![
            DraftStep {
                step: steps.entry.clone(),
                range: Some(key.range),
            },
            DraftStep {
                step: steps.resolution.clone(),
                range: Some(resolution.range),
            },
            DraftStep {
                step: steps.version.clone(),
                range: Some(version.range),
            },
        ];
        sink.push(dependency(
            Ecosystem::Npm,
            name,
            &version.text,
            key.range,
            derivation,
            at,
        )?)?;
    }
    Ok(())
}

/// One v1 entry being read: its header and the fields read so far.
struct Entry<'a> {
    header: &'a str,
    specs: Vec<Cow<'a, str>>,
    version: Option<(Cow<'a, str>, &'a str)>,
}

fn v1(
    sink: &mut FactSink<'_>,
    whole: &str,
    body: &str,
    budget: &mut Budget,
    steps: &Steps,
) -> Result<(), ExtractError> {
    let mut entry: Option<Entry<'_>> = None;
    let mut rest = body;
    while !rest.is_empty() {
        let (line, next) = rest.split_once('\n').unwrap_or((rest, ""));
        rest = next;
        let line = line.strip_suffix('\r').unwrap_or(line);
        let at = offset_in(whole, line);
        let bad = ExtractError::Malformed { at };
        let content = line.trim_start_matches(' ');
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        budget.take()?;
        let indent = line.len() - content.len();
        if content.starts_with('\t') {
            return Err(bad);
        }
        if indent == 0 {
            if let Some(done) = entry.take() {
                v1_entry(sink, whole, done, steps)?;
            }
            // yarn 1 trims each line (`parse.js`); hand edits leave blanks (#99 review).
            let header = content.trim_end().strip_suffix(':').ok_or(bad.clone())?;
            entry = Some(Entry {
                header,
                specs: specifiers(header).ok_or(bad)?,
                version: None,
            });
        } else if indent == 2 {
            let current = entry.as_mut().ok_or(bad.clone())?;
            if let Some(value) = content.strip_prefix("version ").map(str::trim_start) {
                if current.version.is_some() {
                    return Err(bad);
                }
                current.version = Some((v1_string(value).ok_or(bad)?, value));
            }
        } else if entry.is_none() {
            return Err(bad);
        }
    }
    if let Some(done) = entry {
        v1_entry(sink, whole, done, steps)?;
    }
    Ok(())
}

/// Whether an `npm:` alias with no `@range` names a package (`npm:real`), not
/// a range of the entry's own (`npm:^1.0.0`, `npm:>=1 <2`, `npm:1.x`): npm's
/// characters (either case, as old names have), and not a version. A tag
/// (`npm:latest`) is spelled like a name and is read as one.
fn names_a_package(alias: &str) -> bool {
    let segment = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
    };
    is_npm_name(alias) && alias.trim_start_matches('@').split('/').all(segment) && !is_version_range(alias)
}

/// Whether `s` is a version or a part of one: `1`, `v1.2`, `1.x`, `1.2.3-rc.1`.
/// A name may start with a digit (`7zip-min`, `2-thenable`).
fn is_version_range(s: &str) -> bool {
    let mut parts = s.strip_prefix('v').unwrap_or(s).splitn(3, '.');
    let number = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let wild = |p: &str| number(p) || matches!(p, "x" | "X");
    parts.next().is_some_and(number)
        && parts.next().is_none_or(wild)
        && parts
            .next()
            .is_none_or(|p| wild(p.split(['-', '+']).next().unwrap_or(p)))
}

/// The fact of one v1 entry, unless it is a local folder.
fn v1_entry(sink: &mut FactSink<'_>, whole: &str, e: Entry<'_>, steps: &Steps) -> Result<(), ExtractError> {
    let at = offset_in(whole, e.header);
    let bad = || ExtractError::Malformed { at };
    let first = e.specs.first().ok_or_else(bad)?;
    let (spec_name, range) = split_at_version(first).ok_or_else(bad)?;
    if range.starts_with("link:") || (range.starts_with("file:") && !is_archive(range)) {
        return Ok(());
    }
    let (version, version_text) = e.version.ok_or_else(bad)?;
    let header = range_of(whole, e.header)?;
    let mut derivation = vec![DraftStep {
        step: steps.entry.clone(),
        range: Some(header),
    }];
    let name = match range.strip_prefix("npm:") {
        Some(alias) => {
            derivation.push(DraftStep {
                step: steps.alias.clone(),
                range: Some(header),
            });
            // `npm:real@^1`; `npm:real` with no range (the #99 review); or
            // `npm:^1` for the same name.
            match split_at_version(alias) {
                Some((n, _)) => n,
                None if names_a_package(alias) => alias,
                None => spec_name,
            }
        }
        None => spec_name,
    };
    if !is_npm_name(name) {
        return Err(bad());
    }
    derivation.push(DraftStep {
        step: steps.version.clone(),
        range: Some(unquoted(range_of(whole, version_text)?, version_text)?),
    });
    sink.push(dependency(Ecosystem::Npm, name, &version, header, derivation, at)?)?;
    Ok(())
}

/// A v1 entry header's specifiers: `a@^1, "b@^2"` (yarn quotes a specifier
/// that needs it, as JSON does). `None` when a quote is not closed.
fn specifiers(header: &str) -> Option<Vec<Cow<'_, str>>> {
    let mut out = Vec::new();
    for part in split_outside_quotes(header)? {
        out.push(v1_string(part.trim())?);
    }
    Some(out)
}

/// `header` split at commas outside double quotes.
fn split_outside_quotes(header: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let (mut quoted, mut escaped, mut start) = (false, false, 0);
    for (i, c) in header.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                parts.push(header.get(start..i)?);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return None;
    }
    parts.push(header.get(start..)?);
    Some(parts)
}

/// A v1 value: a JSON string, or the bare text yarn wrote unquoted.
fn v1_string(value: &str) -> Option<Cow<'_, str>> {
    let value = value.trim_end();
    if value.starts_with('"') {
        let decoded: String = serde_json::from_str(value).ok()?;
        return Some(Cow::Owned(decoded));
    }
    (!value.is_empty() && !value.contains(char::is_whitespace)).then_some(Cow::Borrowed(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specifiers_split_outside_quotes() {
        assert_eq!(
            specifiers(r#""@s/a@^1.0.0", "@s/a@>=1, <2", b@1"#),
            Some(vec!["@s/a@^1.0.0".into(), "@s/a@>=1, <2".into(), "b@1".into()])
        );
        assert_eq!(specifiers(r#""a@\"x\"""#), Some(vec![r#"a@"x""#.into()]));
        assert_eq!(specifiers(r#""a@1"#), None);
        assert_eq!(specifiers("a b@1"), None);
    }

    #[test]
    fn archives_are_named_by_extension() {
        assert!(is_archive("file:./a-1.0.0.tgz"));
        assert!(is_archive("file:vendor/A.TAR.GZ#abc"));
        assert!(!is_archive("file:../a"));
        assert!(!is_archive("file:./a.tgz/b"));
        assert!(is_archive("file:./a.tgz::locator=root%40workspace%3A."));
        assert!(!is_archive("file:./a::locator=root%40workspace%3A."));
    }
}
