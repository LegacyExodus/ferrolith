//! The skip ledger (R12): every file that was not fully scanned, and why.
//! One record per line of `skipped.ndjson`. Nothing is skipped silently.

use crate::{ContractError, ExtractorId, SchemaVersion};
use serde::{Deserialize, Serialize};

kebab_enum! {
    /// What happened to the file.
    pub enum Outcome {
        /// Not scanned at all.
        Skipped => "skipped",
        /// Scanned until an extractor stopped; facts found before the stop are kept.
        Partial => "partial",
        /// Scanned in full; the record is a notice (a collision, for example).
        Scanned => "scanned",
    }
}

kebab_enum! {
    /// Why. Each reason has exactly one [`Outcome`] (see [`SkipReason::outcome`]).
    pub enum SkipReason {
        /// A symbolic link or junction: listed, never followed (D15).
        Symlink => "symlink",
        /// A FIFO, socket or device.
        NotRegularFile => "not-regular-file",
        /// A version-control directory such as `.git`, listed once.
        VcsMetadata => "vcs-metadata",
        /// Larger than the intake byte budget.
        TooLarge => "too-large",
        /// Deeper than the intake depth budget.
        TooDeep => "too-deep",
        /// The operating system refused to list or read it.
        Unreadable => "unreadable",
        /// The name is not valid UTF-8, or not a valid relative path.
        UnrepresentablePath => "unrepresentable-path",
        /// Two names with one NFC form (D14). Both are skipped, never merged.
        NormalizationCollision => "normalization-collision",
        /// Names that differ only by case (D13). Both are scanned, never merged.
        CaseCollision => "case-collision",
        /// It was a regular file when planned and was not when read.
        ChangedDuringScan => "changed-during-scan",
        /// An extractor's byte, depth or node budget ran out.
        LimitExceeded => "limit-exceeded",
        /// An extractor could not parse it.
        Malformed => "malformed",
        /// An extractor broke the contract: a bug to fix.
        ContractViolation => "contract-violation",
        /// Text in an encoding the extractors do not read, such as UTF-16
        /// with a byte order mark (schema 1.2, audit GA-17).
        UnsupportedEncoding => "unsupported-encoding",
        /// Read in full by a fallback parser, with less resolution (schema
        /// 1.4, ADR-0012): tree-sitter for a JavaScript or TypeScript file
        /// outside oxc's guard, or one oxc returns no tree for.
        ParserFallback => "parser-fallback",
    }
}

impl SkipReason {
    /// The one outcome this reason has. Every reason is listed, so a new one
    /// does not compile until its outcome is chosen.
    pub const fn outcome(self) -> Outcome {
        match self {
            SkipReason::CaseCollision | SkipReason::ParserFallback => Outcome::Scanned,
            SkipReason::LimitExceeded | SkipReason::Malformed | SkipReason::ContractViolation => Outcome::Partial,
            SkipReason::Symlink
            | SkipReason::NotRegularFile
            | SkipReason::VcsMetadata
            | SkipReason::TooLarge
            | SkipReason::TooDeep
            | SkipReason::Unreadable
            | SkipReason::UnrepresentablePath
            | SkipReason::NormalizationCollision
            | SkipReason::ChangedDuringScan
            | SkipReason::UnsupportedEncoding => Outcome::Skipped,
        }
    }
}

/// One line of `skipped.ndjson`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkipRecord {
    /// Always [`crate::SCHEMA_VERSION`].
    pub schema_version: SchemaVersion,
    /// The path relative to the scan root, with `/` separators, as named on
    /// disk (lossy when the name is not UTF-8).
    pub path: String,
    /// What happened.
    pub outcome: Outcome,
    /// Why.
    pub reason: SkipReason,
    /// The extractor that wrote the record: the one that stopped, for
    /// `partial` records; the one that fell back, for `parser-fallback`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extractor: Option<ExtractorId>,
}

impl SkipRecord {
    /// A record whose outcome follows from its reason.
    pub fn new(
        path: impl Into<String>,
        reason: SkipReason,
        extractor: Option<ExtractorId>,
    ) -> Result<Self, ContractError> {
        let r = Self {
            schema_version: SchemaVersion,
            path: path.into(),
            outcome: reason.outcome(),
            reason,
            extractor,
        };
        r.check()?;
        Ok(r)
    }

    /// The path is 1 to 4096 characters, the outcome matches the reason, and
    /// exactly the records an extractor wrote name it: `partial` ones and
    /// `parser-fallback` (which extractor fell back).
    pub fn check(&self) -> Result<(), ContractError> {
        crate::name::check_len(&self.path, crate::RelPath::MAX_CHARS, "SkipRecord.path")?;
        if self.outcome != self.reason.outcome() {
            return Err(ContractError::new(
                "SkipRecord",
                format!("{} has outcome {}", self.reason, self.reason.outcome()),
            ));
        }
        let by_extractor = self.outcome == Outcome::Partial || self.reason == SkipReason::ParserFallback;
        if by_extractor != self.extractor.is_some() {
            return Err(ContractError::new(
                "SkipRecord",
                "exactly the partial and parser-fallback records name an extractor",
            ));
        }
        Ok(())
    }
}
