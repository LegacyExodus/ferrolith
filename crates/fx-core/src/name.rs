//! Validated names. Three shapes:
//!
//! - **lower names** are ids we mint (algorithms, rules, clauses): lowercase
//!   ASCII, so one value has exactly one spelling (D8);
//! - **tokens** come from scanned files (symbols, package names, versions):
//!   any Unicode except whitespace and control characters (R10: they are data);
//! - **text** is prose we write in packs: any Unicode except control characters.
//!
//! Lengths count Unicode scalar values, the same unit JSON Schema uses.

pub(crate) fn check_len(value: &str, max: usize, what: &'static str) -> Result<(), crate::ContractError> {
    let n = value.chars().count();
    if n == 0 || n > max {
        return Err(crate::ContractError::new(
            what,
            format!("length {n} is outside 1..={max}"),
        ));
    }
    Ok(())
}

/// `^[a-z0-9][a-z0-9._:/@+-]*$`
pub(crate) fn lower(value: &str) -> Result<(), String> {
    let mut chars = value.chars();
    let first = chars.next().unwrap_or(' ');
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(format!("{value:?} must start with a-z or 0-9"));
    }
    match value
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || "._:/@+-".contains(*c)))
    {
        Some(c) => Err(format!("{value:?} contains {c:?}; allowed: a-z 0-9 . _ : / @ + -")),
        None => Ok(()),
    }
}

/// No whitespace and no control characters.
pub(crate) fn token(value: &str) -> Result<(), String> {
    match value.chars().find(|c| c.is_whitespace() || c.is_control()) {
        Some(c) => Err(format!("contains whitespace or control character {c:?}")),
        None => Ok(()),
    }
}

/// No control characters (this includes line breaks).
pub(crate) fn text(value: &str) -> Result<(), String> {
    match value.chars().find(|c| c.is_control()) {
        Some(c) => Err(format!("contains control character {c:?}")),
        None => Ok(()),
    }
}

string_type! {
    /// A canonical algorithm name, such as `rsa`, `ecdsa-p384`, `ml-kem-768` or
    /// `x25519mlkem768`: registered ids only ([`crate::ALGORITHMS`], ADR-0008).
    /// `fx-vocab` maps the spellings found in files onto these ids.
    pub struct AlgorithmId, max = 64, check = crate::algo::registered;
}
string_type! {
    /// A parameter name, such as `key-bits`, `curve` or `position`.
    pub struct ParamName, max = 64, check = lower;
}
string_type! {
    /// The library, API family or tool that implements a use, such as
    /// `node:crypto`, `openssl`, `npm:@peculiar/x509` or `nginx`.
    pub struct ProviderId, max = 128, check = lower;
}
string_type! {
    /// One step of a derivation, such as `js.import.node-crypto`.
    pub struct StepId, max = 128, check = lower;
}
string_type! {
    /// A rule, such as `cnsa2.key-establishment.ml-kem-1024`.
    pub struct RuleId, max = 128, check = lower;
}
string_type! {
    /// A pack clause, unique across packs by convention `<pack>/<clause>`,
    /// such as `nsa-pp-26-4956/action-1`.
    pub struct ClauseId, max = 128, check = lower;
}
string_type! {
    /// A requirement pack, such as `nsa-pp-26-4956`: the prefix of its
    /// clause ids.
    pub struct PackId, max = 64, check = lower;
}
string_type! {
    /// A requirement profile, such as `cnsa-2.0` or `ir-8547`.
    pub struct ProfileId, max = 64, check = lower;
}
string_type! {
    /// An extractor, such as `x509` or `config-nginx`. Part of the cache key.
    pub struct ExtractorId, max = 64, check = lower;
}
string_type! {
    /// A symbol as written in the scanned file, such as `createSign` or
    /// `ssl_ecdh_curve`. Case is kept.
    pub struct Symbol, max = 256, check = token;
}
string_type! {
    /// A package name as written in the lockfile, such as `@peculiar/x509`.
    pub struct PackageName, max = 256, check = token;
}
string_type! {
    /// A package version as written in the lockfile, such as `1.4.0-beta.2`.
    pub struct PackageVersion, max = 128, check = token;
}
string_type! {
    /// A text parameter value, such as `p-256` or `2031-01-01`.
    pub struct ParamText, max = 256, check = token;
}
string_type! {
    /// One line of prose written by us, such as a pack summary.
    pub struct Text, max = 1000, check = text;
}

/// `YYYY-MM-DDTHH:MM:SSZ`, a real calendar day. Second 60 is allowed for a
/// leap second, as RFC 3339 allows it.
pub(crate) fn timestamp(value: &str) -> Result<(), String> {
    let b = value.as_bytes();
    let shape = b.len() == 20 && b[10] == b'T' && b[13] == b':' && b[16] == b':' && b[19] == b'Z';
    let day = value
        .get(..10)
        .filter(|_| shape)
        .ok_or_else(|| format!("{value:?} is not YYYY-MM-DDTHH:MM:SSZ"))?;
    crate::pack::date(day)?;
    let two = |at: usize| -> Result<u32, String> {
        match (b[at], b[at + 1]) {
            (hi @ b'0'..=b'9', lo @ b'0'..=b'9') => Ok(u32::from(hi - b'0') * 10 + u32::from(lo - b'0')),
            _ => Err(format!("{value:?} is not YYYY-MM-DDTHH:MM:SSZ")),
        }
    };
    let (hour, minute, second) = (two(11)?, two(14)?, two(17)?);
    if hour > 23 || minute > 59 || second > 60 {
        return Err(format!("{value:?} has no time {hour:02}:{minute:02}:{second:02}"));
    }
    Ok(())
}

string_type! {
    /// A UTC time to the second, `YYYY-MM-DDTHH:MM:SSZ`: the precision of
    /// X.509 validity times (RFC 5280 §4.1.2.5 requires seconds and UTC).
    pub struct Timestamp, max = 20, check = timestamp;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_names_have_one_spelling() {
        for ok in [
            "rsa",
            "ml-kem-768",
            "node:crypto",
            "npm:@peculiar/x509",
            "nsa-pp-26-4956/action-1",
            "0x1",
        ] {
            assert!(RuleId::new(ok).is_ok(), "{ok}");
        }
        for bad in ["", "RSA", "-rsa", "rsa 2048", "rsa\n", "é", ".hidden"] {
            assert!(RuleId::new(bad).is_err(), "{bad:?}");
        }
        assert!(RuleId::new("a".repeat(128)).is_ok());
        assert!(RuleId::new("a".repeat(129)).is_err());
    }

    #[test]
    fn tokens_keep_case_and_unicode_but_not_whitespace() {
        for ok in ["createSign", "@peculiar/x509", "名前", "SHA256withRSA"] {
            assert!(Symbol::new(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a b", "a\tb", "a\u{0}b", "a\u{3000}b", "a\u{85}b"] {
            assert!(Symbol::new(bad).is_err(), "{bad:?}");
        }
        // Lengths count characters, as JSON Schema does.
        assert!(Symbol::new("é".repeat(256)).is_ok());
        assert!(Symbol::new("é".repeat(257)).is_err());
    }

    #[test]
    fn timestamps_are_utc_seconds_on_real_days() {
        for ok in [
            "2030-12-31T23:59:59Z",
            "2024-02-29T00:00:00Z",
            "2016-12-31T23:59:60Z",
            "9999-12-31T23:59:59Z",
        ] {
            assert!(Timestamp::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "2030-12-31",
            "2030-12-31T23:59:59",
            "2030-12-31 23:59:59Z",
            "2030-12-31T23:59:59+00:00",
            "2030-12-31T23:59:59.5Z",
            "2030-12-31T23:59:59z",
            "2030-12-31T23:59:590",
            "2023-02-29T00:00:00Z",
            "2030-13-01T00:00:00Z",
            "2030-12-31T24:00:00Z",
            "2030-12-31T23:60:00Z",
            "2030-12-31T23:59:61Z",
            "2030-12-31T2a:59:59Z",
            "2030-12-31T23:59:5éZ",
            "203é-12-31T23:59:59Z",
        ] {
            assert!(Timestamp::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn text_refuses_control_characters() {
        assert!(Text::new("Inventory cryptographic assets, then rank them.").is_ok());
        assert!(Text::new("two\nlines").is_err());
        assert!(Text::new("\u{7f}").is_err());
    }
}
