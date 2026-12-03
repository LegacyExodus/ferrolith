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
    fn text_refuses_control_characters() {
        assert!(Text::new("Inventory cryptographic assets, then rank them.").is_ok());
        assert!(Text::new("two\nlines").is_err());
        assert!(Text::new("\u{7f}").is_err());
    }
}
