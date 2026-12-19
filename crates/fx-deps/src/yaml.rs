//! YAML for pnpm and yarn Berry lockfiles (Q-E10): `saphyr-parser` events
//! under a map-only reader.
//!
//! The lockfiles use a small part of YAML: block and flow mappings and
//! sequences of strings. The tree keeps every value as the text written, never
//! a typed value (`5.4` stays `"5.4"`), with its byte range in the file.
//! Anything a lockfile writer never writes is refused as `malformed` at its
//! position, so no YAML feature is ever followed:
//! - anchors and aliases (an alias could make one entry stand for many);
//! - tags (`!!binary`, `!custom`);
//! - a key that is not a scalar;
//! - a key twice in one mapping (the writers' parser, `js-yaml`, refuses it).
//!
//! **Budgets** (R12). Every node (scalar, mapping or sequence) spends one of
//! `max_nodes`, and collections nest at most `depth` deep: past either, the
//! read stops with `limit-exceeded`. The parser keeps its own state on the
//! heap, never on the stack.

use crate::common::{Budget, offset_in, range_of, to_u64, unquoted};
use fx_core::{ByteRange, ExtractError, LimitKind};
use saphyr_parser::{Event, Parser, ScalarStyle};
use std::borrow::Cow;
use std::collections::BTreeSet;

/// A scalar: its text as YAML reads it, and where it is written.
#[derive(Debug)]
pub(crate) struct Scalar<'a> {
    pub(crate) text: Cow<'a, str>,
    /// The written scalar, without its quotes.
    pub(crate) range: ByteRange,
    /// A plain empty, `~` or `null` scalar: YAML's null, read as absent.
    pub(crate) null: bool,
}

/// A value and the byte where it starts.
#[derive(Debug)]
pub(crate) struct Node<'a> {
    pub(crate) at: u64,
    pub(crate) kind: Kind<'a>,
}

#[derive(Debug)]
pub(crate) enum Kind<'a> {
    Scalar(Scalar<'a>),
    Map(Vec<(Scalar<'a>, Node<'a>)>),
    /// No lockfile rule reads a sequence's items; they are checked and counted.
    Seq,
}

impl<'a> Node<'a> {
    fn bad(&self) -> ExtractError {
        ExtractError::Malformed { at: self.at }
    }

    /// Whether this is YAML's null: absent, as a missing key is.
    pub(crate) fn is_null(&self) -> bool {
        matches!(&self.kind, Kind::Scalar(s) if s.null)
    }

    /// The entries of a mapping; anything else is malformed.
    pub(crate) fn entries(&self) -> Result<&[(Scalar<'a>, Node<'a>)], ExtractError> {
        match &self.kind {
            Kind::Map(m) => Ok(m),
            Kind::Scalar(_) | Kind::Seq => Err(self.bad()),
        }
    }

    /// A mapping's value for `key`, absent when missing or null.
    pub(crate) fn get(&self, key: &str) -> Result<Option<&Node<'a>>, ExtractError> {
        Ok(self
            .entries()?
            .iter()
            .find(|(k, _)| k.text == key)
            .map(|(_, v)| v)
            .filter(|v| !v.is_null()))
    }

    /// A scalar that is not null; anything else is malformed.
    pub(crate) fn scalar(&self) -> Result<&Scalar<'a>, ExtractError> {
        match &self.kind {
            Kind::Scalar(s) if !s.null => Ok(s),
            Kind::Scalar(_) | Kind::Map(_) | Kind::Seq => Err(self.bad()),
        }
    }
}

/// Byte offsets of the parser's character indexes, for a text that may hold
/// multi-byte characters. Indexes arrive nearly in order, so a cursor that
/// walks from the last one costs linear time over the file.
struct Offsets<'a> {
    text: &'a str,
    ascii: bool,
    chars: usize,
    bytes: usize,
}

impl<'a> Offsets<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            ascii: text.is_ascii(),
            chars: 0,
            bytes: 0,
        }
    }

    fn byte(&mut self, char_index: usize) -> usize {
        if self.ascii {
            return char_index.min(self.text.len());
        }
        while self.chars < char_index {
            let Some(c) = self.text.get(self.bytes..).and_then(|t| t.chars().next()) else {
                break;
            };
            self.bytes += c.len_utf8();
            self.chars += 1;
        }
        while self.chars > char_index {
            let Some(c) = self.text.get(..self.bytes).and_then(|t| t.chars().next_back()) else {
                break;
            };
            self.bytes -= c.len_utf8();
            self.chars -= 1;
        }
        self.bytes
    }
}

/// A collection being read.
enum Frame<'a> {
    Map {
        at: u64,
        entries: Vec<(Scalar<'a>, Node<'a>)>,
        key: Option<Scalar<'a>>,
        seen: BTreeSet<Cow<'a, str>>,
    },
    Seq {
        at: u64,
    },
}

/// Every document of `body`, a slice of the file `whole`, as a tree. An empty
/// document is a null scalar. `depth` caps collection nesting; every node
/// spends `budget`.
pub(crate) fn documents<'a>(
    whole: &'a str,
    body: &'a str,
    depth: u32,
    budget: &mut Budget,
) -> Result<Vec<Node<'a>>, ExtractError> {
    let base = offset_in(whole, body);
    let mut offsets = Offsets::new(body);
    let mut at = |char_index: usize| base.saturating_add(to_u64(offsets.byte(char_index)));
    let mut docs = Vec::new();
    let mut stack: Vec<Frame<'a>> = Vec::new();
    let mut root: Option<Node<'a>> = None;
    for event in Parser::new_from_str(body) {
        let (event, span) = event.map_err(|e| ExtractError::Malformed {
            at: at(e.marker().index()),
        })?;
        let start = at(span.start.index());
        let node = match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd => continue,
            Event::DocumentStart(_) => {
                root = None;
                continue;
            }
            Event::DocumentEnd => {
                docs.push(root.take().ok_or(ExtractError::Malformed { at: start })?);
                continue;
            }
            Event::Alias(_) => return Err(ExtractError::Malformed { at: start }),
            Event::Scalar(text, style, anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(ExtractError::Malformed { at: start });
                }
                budget.take()?;
                let end = at(span.end.index());
                let range = scalar_range(whole, start, end)?;
                let null = style == ScalarStyle::Plain && matches!(text.as_ref(), "" | "~" | "null" | "Null" | "NULL");
                Node {
                    at: start,
                    kind: Kind::Scalar(Scalar { text, range, null }),
                }
            }
            Event::MappingStart(anchor, ref tag) | Event::SequenceStart(anchor, ref tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(ExtractError::Malformed { at: start });
                }
                budget.take()?;
                if stack.len() >= usize::try_from(depth).unwrap_or(usize::MAX) {
                    return Err(ExtractError::LimitExceeded(LimitKind::Depth));
                }
                stack.push(if matches!(event, Event::MappingStart(..)) {
                    Frame::Map {
                        at: start,
                        entries: Vec::new(),
                        key: None,
                        seen: BTreeSet::new(),
                    }
                } else {
                    Frame::Seq { at: start }
                });
                continue;
            }
            Event::MappingEnd | Event::SequenceEnd => match stack.pop() {
                Some(Frame::Map {
                    at, entries, key: None, ..
                }) => Node {
                    at,
                    kind: Kind::Map(entries),
                },
                Some(Frame::Seq { at }) => Node { at, kind: Kind::Seq },
                Some(Frame::Map { key: Some(_), .. }) | None => return Err(ExtractError::Malformed { at: start }),
            },
        };
        match stack.last_mut() {
            None if root.is_none() => root = Some(node),
            None => return Err(ExtractError::Malformed { at: node.at }),
            Some(Frame::Seq { .. }) => {}
            Some(Frame::Map { entries, key, seen, .. }) => match key.take() {
                Some(k) => entries.push((k, node)),
                None => {
                    let Kind::Scalar(k) = node.kind else {
                        return Err(ExtractError::Malformed { at: node.at });
                    };
                    if !seen.insert(k.text.clone()) {
                        return Err(ExtractError::Malformed { at: node.at });
                    }
                    *key = Some(k);
                }
            },
        }
    }
    Ok(docs)
}

/// The range of a scalar written from `start` to `end`, without its quotes.
fn scalar_range(whole: &str, start: u64, end: u64) -> Result<ByteRange, ExtractError> {
    let bad = ExtractError::Malformed { at: start };
    let s = usize::try_from(start).map_err(|_| bad.clone())?;
    let e = usize::try_from(end).map_err(|_| bad.clone())?;
    let part = whole.get(s..e.max(s)).ok_or(bad)?;
    unquoted(range_of(whole, part)?, part)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fx_core::Limits;

    fn read(text: &str) -> Result<Vec<Node<'_>>, ExtractError> {
        let limits = Limits {
            max_bytes: 1 << 20,
            max_depth: 64,
            max_nodes: 1_000,
        };
        documents(text, text, 8, &mut Budget::new(&limits))
    }

    fn text_at(text: &str, r: ByteRange) -> &str {
        &text[usize::try_from(r.start).expect("fits")..usize::try_from(r.end).expect("fits")]
    }

    #[test]
    fn scalars_keep_their_text_and_range() {
        let t = "a: 5.4\n'b@1.0.0':\n  version: \"1.0\"\n  c: {d: [x, y]}\n  e:\n";
        let docs = read(t).expect("reads");
        let root = &docs[0];
        assert_eq!(root.get("a").expect("map").expect("a").scalar().expect("s").text, "5.4");
        let b = root.get("b@1.0.0").expect("map").expect("b");
        let key = &root.entries().expect("map")[1].0;
        assert_eq!(text_at(t, key.range), "b@1.0.0", "quotes are not in the range");
        let v = b.get("version").expect("map").expect("v").scalar().expect("s");
        assert_eq!((v.text.as_ref(), text_at(t, v.range)), ("1.0", "1.0"));
        assert!(
            b.get("e").expect("map").is_none(),
            "an empty value is null, read as absent"
        );
        assert!(b.get("c").expect("map").expect("c").get("d").expect("map").is_some());
    }

    #[test]
    fn multibyte_text_keeps_byte_ranges() {
        let t = "é: ü\n\"ñame\": ok\n";
        let docs = read(t).expect("reads");
        let e = docs[0].entries().expect("map");
        assert_eq!(text_at(t, e[0].1.scalar().expect("s").range), "ü");
        assert_eq!(text_at(t, e[1].0.range), "ñame");
        assert_eq!(text_at(t, e[1].1.scalar().expect("s").range), "ok");
    }

    #[test]
    fn documents_are_read_in_order() {
        let docs = read("---\na: 1\n---\nb: 2\n").expect("reads");
        assert_eq!(docs.len(), 2);
        assert!(docs[1].get("b").expect("map").is_some());
        assert!(read("").expect("reads").iter().all(Node::is_null));
    }

    #[test]
    fn yaml_features_a_lockfile_never_has_are_malformed_where_they_start() {
        let at = |t: &str| match read(t) {
            Err(ExtractError::Malformed { at }) => at,
            other => panic!("{t:?}: {other:?}"),
        };
        assert_eq!(at("a: &x 1\nb: 2\n"), 3, "an anchor");
        assert_eq!(at("a: 1\nb: *x\n"), 8, "an alias");
        assert_eq!(at("a: !!str 1\n"), 3, "a tag");
        assert_eq!(at("a: 1\nb: 2\na: 3\n"), 10, "a key twice");
        assert_eq!(at("? [a]\n: 1\n"), 2, "a key that is not a scalar");
        assert!(read("a: [1\n").is_err(), "a syntax error");
    }

    #[test]
    fn depth_and_nodes_are_budgets() {
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(read(&deep(8)).is_ok());
        assert_eq!(
            read(&deep(9)).err(),
            Some(ExtractError::LimitExceeded(LimitKind::Depth))
        );
        let wide = format!("[{}]", vec!["1"; 999].join(","));
        assert!(read(&wide).is_ok(), "1,000 nodes");
        let wider = format!("[{}]", vec!["1"; 1000].join(","));
        assert_eq!(read(&wider).err(), Some(ExtractError::LimitExceeded(LimitKind::Nodes)));
    }
}
