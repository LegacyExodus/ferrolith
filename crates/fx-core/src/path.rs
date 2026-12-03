//! Relative paths inside the scanned repository (D3, D6, D14).

use crate::ContractError;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use unicode_normalization::{UnicodeNormalization, is_nfc};

/// A path relative to the scan root: `/` separators, Unicode NFC, no `.` or
/// `..` segments, no empty segments, no backslashes, no control characters.
///
/// Order is byte order of the NFC string (D3, D8). Intake converts Windows
/// separators before building one, and reports two names that differ only by
/// normalization or case as a collision, never merged (D13, D14).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RelPath(String);

impl RelPath {
    /// The most characters a path may have.
    pub const MAX_CHARS: usize = 4096;

    /// Normalizes to NFC, then validates.
    pub fn new(path: &str) -> Result<Self, ContractError> {
        let nfc: String = path.nfc().collect();
        check(&nfc)?;
        Ok(Self(nfc))
    }

    /// The path.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn check(p: &str) -> Result<(), ContractError> {
    let err = |problem: String| Err(ContractError::new("RelPath", problem));
    crate::name::check_len(p, RelPath::MAX_CHARS, "RelPath")?;
    if p.contains('\\') {
        return err(format!("{p:?} contains a backslash; use '/'"));
    }
    if p.chars().any(char::is_control) {
        return err(format!("{p:?} contains a control character"));
    }
    if p.starts_with('/') {
        return err(format!("{p:?} is absolute"));
    }
    if p.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return err(format!("{p:?} has an empty, '.' or '..' segment"));
    }
    Ok(())
}

impl fmt::Debug for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelPath({:?})", self.0)
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RelPath {
    /// Reading is stricter than [`RelPath::new`]: the stored form must already be NFC.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if !is_nfc(&s) {
            return Err(serde::de::Error::custom(format!("RelPath: {s:?} is not in NFC")));
        }
        check(&s).map_err(serde::de::Error::custom)?;
        Ok(Self(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_relative_paths() {
        for ok in [
            "a",
            "src/main.rs",
            ".github/workflows/ci.yml",
            "a/..b/c..",
            "名前/ファイル.pem",
            "c:foo",
        ] {
            assert_eq!(RelPath::new(ok).map(|p| p.0), Ok(ok.to_owned()), "{ok}");
        }
    }

    #[test]
    fn refuses_paths_that_escape_or_are_ambiguous() {
        for bad in [
            "",
            "/etc/passwd",
            "a//b",
            "a/",
            "./a",
            "a/./b",
            "../a",
            "a/..",
            "a\\b",
            "a\nb",
            "a\u{0}b",
        ] {
            assert!(RelPath::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn nfd_names_get_the_same_path_as_nfc() {
        // D14: macOS may hand us NFD; ids must not change.
        let nfd = RelPath::new("cafe\u{301}.pem").map(|p| p.0);
        let nfc = RelPath::new("caf\u{e9}.pem").map(|p| p.0);
        assert_eq!(nfd, nfc);
    }

    #[test]
    fn reading_requires_canonical_nfc() {
        let ok: Result<RelPath, _> = serde_json::from_str("\"caf\u{e9}.pem\"");
        assert!(ok.is_ok());
        let nfd: Result<RelPath, _> = serde_json::from_str("\"cafe\u{301}.pem\"");
        assert!(nfd.is_err());
    }
}
