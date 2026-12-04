//! JSON reading shared by the npm and Pipfile extractors.
//!
//! Values are borrowed from the file as `RawValue`s, so every one keeps its
//! position. Objects are read with `JSON.parse` semantics, the reading of
//! the tools that write these files:
//! - only an object is an object: serde's derived structs would also read an
//!   array by position, which `JSON.parse` never does;
//! - a repeated key keeps its last value;
//! - a `null` field counts as absent.

use crate::common::{Budget, offset_in, range_of, to_u64, unquoted};
use fx_core::{ByteRange, ExtractError, LimitKind};
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer as _, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

/// An object's entries by decoded key, each with its raw key and raw value.
pub(crate) type Entries<'a> = BTreeMap<Cow<'a, str>, (&'a RawValue, &'a RawValue)>;

/// Reads JSON values that are slices of one file's text.
#[derive(Clone, Copy)]
pub(crate) struct Json<'a> {
    whole: &'a str,
}

impl<'a> Json<'a> {
    /// A reader for slices of `whole`, the file's text.
    pub(crate) fn new(whole: &'a str) -> Self {
        Self { whole }
    }

    /// Checks the syntax of the whole document `body` (a slice of the file)
    /// and returns it as one value. A syntax error is malformed at its position.
    pub(crate) fn document(&self, body: &'a str) -> Result<&'a RawValue, ExtractError> {
        serde_json::from_str(body).map_err(|e| self.syntax_error(body, &e))
    }

    /// The named fields of an object, in the order of `names`.
    pub(crate) fn fields<const N: usize>(
        &self,
        object: &'a RawValue,
        names: [&'static str; N],
    ) -> Result<[Option<&'a RawValue>; N], ExtractError> {
        let mut de = serde_json::Deserializer::from_str(object.get());
        FieldsSeed { names }
            .deserialize(&mut de)
            .map_err(|_| self.bad_value(object))
    }

    /// An object's entries. Every entry read counts against `budget`.
    pub(crate) fn entries(&self, object: &'a RawValue, budget: &mut Budget) -> Result<Entries<'a>, ExtractError> {
        let mut de = serde_json::Deserializer::from_str(object.get());
        match de.deserialize_map(EntriesVisitor { budget: &mut *budget }) {
            Ok(entries) => Ok(entries),
            Err(_) if budget.spent() => Err(ExtractError::LimitExceeded(LimitKind::Nodes)),
            Err(_) => Err(self.bad_value(object)),
        }
    }

    /// A value of the shape `T`. Its syntax was checked by
    /// [`Json::document`], so an error is a wrong shape: malformed at its start.
    pub(crate) fn parse<T: Deserialize<'a>>(&self, raw: &'a RawValue) -> Result<T, ExtractError> {
        serde_json::from_str(raw.get()).map_err(|_| self.bad_value(raw))
    }

    /// A string value, borrowed when it has no escapes.
    pub(crate) fn string(&self, raw: &'a RawValue) -> Result<Cow<'a, str>, ExtractError> {
        self.parse::<JsonStr<'a>>(raw).map(|s| s.0)
    }

    /// Where a value starts in the file.
    pub(crate) fn at(&self, raw: &RawValue) -> u64 {
        offset_in(self.whole, raw.get())
    }

    /// A value's range in the file; a string's without its quotes.
    pub(crate) fn range(&self, raw: &RawValue) -> Result<ByteRange, ExtractError> {
        unquoted(range_of(self.whole, raw.get())?, raw.get())
    }

    fn bad_value(&self, raw: &RawValue) -> ExtractError {
        ExtractError::Malformed { at: self.at(raw) }
    }

    /// Malformed at a syntax error's line and column inside `part`.
    fn syntax_error(&self, part: &str, e: &serde_json::Error) -> ExtractError {
        let mut at = 0_usize;
        for (i, line) in part.split_inclusive('\n').enumerate() {
            if i.saturating_add(1) >= e.line() {
                at = at.saturating_add(e.column().saturating_sub(1).min(line.len()));
                break;
            }
            at = at.saturating_add(line.len());
        }
        ExtractError::Malformed {
            at: offset_in(self.whole, part).saturating_add(to_u64(at.min(part.len()))),
        }
    }
}

/// One JSON string, borrowed when it has no escapes.
#[derive(Deserialize)]
struct JsonStr<'a>(#[serde(borrow)] Cow<'a, str>);

/// Picks named fields from an object; everything else is skipped unread.
struct FieldsSeed<const N: usize> {
    names: [&'static str; N],
}

impl<'de, const N: usize> DeserializeSeed<'de> for FieldsSeed<N> {
    type Value = [Option<&'de RawValue>; N];

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de, const N: usize> Visitor<'de> for FieldsSeed<N> {
    type Value = [Option<&'de RawValue>; N];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = [None; N];
        while let Some(key) = map.next_key::<JsonStr<'de>>()? {
            match self.names.iter().position(|n| *n == key.0) {
                Some(i) => {
                    let value: &'de RawValue = map.next_value()?;
                    if let Some(slot) = out.get_mut(i) {
                        *slot = (value.get() != "null").then_some(value);
                    }
                }
                None => {
                    map.next_value::<de::IgnoredAny>()?;
                }
            }
        }
        Ok(out)
    }
}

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
