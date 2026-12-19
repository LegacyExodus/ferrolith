//! Budgeted, non-recursive YAML reader for `fx-config` (Spring Boot YAML and
//! Kubernetes manifests; QUEUE B-03b, B-03c), backed by `saphyr-parser`.
//!
//! Mirrors `fx-deps/src/yaml.rs` (Q-E10) while retaining sequence items (`Seq`)
//! needed for Spring Boot lists (`enabled-protocols`, `ciphers`) and Kubernetes
//! lists (`spec.tls`, `spec.listeners`, `containers`, `args`).
//!
//! Hostile YAML guards (R12):
//! - Byte budget checked before parsing (`limits.max_bytes`).
//! - Every scalar, mapping and sequence spends one node from `limits.max_nodes`.
//! - Collection nesting is capped at `limits.max_depth` on an explicit heap
//!   stack (zero call-stack recursion).
//! - Anchors, aliases, tags and non-scalar keys are refused as `Malformed` at
//!   their byte offset, so alias bombs and YAML type tags are never followed.

use crate::common::{limited_text, offset};
use fx_core::{ExtractError, LimitKind, Limits};
use saphyr_parser::{Event, Parser, ScalarStyle};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

/// One YAML scalar, its decoded text, and its unquoted byte range in the file.
#[derive(Debug)]
pub(crate) struct Scalar<'a> {
    pub(crate) text: Cow<'a, str>,
    pub(crate) range: Range<usize>,
    /// True when the scalar is YAML's plain null (`""`, `~`, `null`, `Null`, `NULL`).
    pub(crate) null: bool,
    /// True when `text` matches `&file[range]` verbatim (no escape sequences
    /// or folded block edits), so sub-ranges map directly to file bytes.
    pub(crate) verbatim: bool,
}

impl Scalar<'_> {
    pub(crate) fn subrange(&self, sub: &Range<usize>) -> Range<usize> {
        if self.verbatim {
            (self.range.start + sub.start)..(self.range.start + sub.end)
        } else {
            self.range.clone()
        }
    }
}

/// One YAML value node with its file byte range.
#[derive(Debug)]
pub(crate) struct Node<'a> {
    pub(crate) range: Range<usize>,
    pub(crate) kind: Kind<'a>,
}

#[derive(Debug)]
pub(crate) enum Kind<'a> {
    Scalar(Scalar<'a>),
    Map(Vec<(Scalar<'a>, Node<'a>)>),
    Seq(Vec<Node<'a>>),
}

impl<'a> Node<'a> {
    #[cfg(test)]
    pub(crate) fn is_null(&self) -> bool {
        matches!(&self.kind, Kind::Scalar(s) if s.null)
    }

    pub(crate) fn as_map(&self) -> Option<&[(Scalar<'a>, Node<'a>)]> {
        match &self.kind {
            Kind::Map(m) => Some(m),
            Kind::Scalar(_) | Kind::Seq(_) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self, key: &str) -> Option<&Node<'a>> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.text == key)
            .map(|(_, v)| v)
            .filter(|v| !v.is_null())
    }

    pub(crate) fn as_scalar(&self) -> Option<&Scalar<'a>> {
        match &self.kind {
            Kind::Scalar(s) if !s.null => Some(s),
            Kind::Scalar(_) | Kind::Map(_) | Kind::Seq(_) => None,
        }
    }
}

/// Cursor converting `saphyr-parser`'s char indexes to byte offsets in linear
/// time over the file.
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

enum Frame<'a> {
    Map {
        start: usize,
        entries: Vec<(Scalar<'a>, Node<'a>)>,
        key: Option<Scalar<'a>>,
        seen: BTreeSet<Cow<'a, str>>,
    },
    Seq {
        start: usize,
        items: Vec<Node<'a>>,
    },
}

/// Parses every YAML document in `raw` (stripping an optional UTF-8 BOM
/// without shifting byte offsets).
pub(crate) fn parse_documents<'a>(
    raw: &'a [u8],
    limits: &Limits,
    budget: &mut u64,
    allow_duplicate_keys: bool,
) -> Result<Vec<Node<'a>>, ExtractError> {
    let whole = limited_text(raw, limits)?;
    let (base, body) = match whole.strip_prefix('\u{feff}') {
        Some(rest) => (3usize, rest),
        None => (0usize, whole),
    };
    let mut offsets = Offsets::new(body);
    let mut at = |char_index: usize| base + offsets.byte(char_index);
    let max_depth = usize::try_from(limits.max_depth).unwrap_or(usize::MAX);

    let mut docs = Vec::new();
    let mut stack: Vec<Frame<'a>> = Vec::new();
    let mut root: Option<Node<'a>> = None;

    for event in Parser::new_from_str(body) {
        let (event, span) = event.map_err(|e| ExtractError::Malformed {
            at: offset(at(e.marker().index())),
        })?;
        let start = at(span.start.index());
        let end = at(span.end.index()).max(start);

        let node = match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd => continue,
            Event::DocumentStart(_) => {
                root = None;
                continue;
            }
            Event::DocumentEnd => {
                if let Some(doc) = root.take() {
                    docs.push(doc);
                }
                continue;
            }
            Event::Alias(_) => return Err(ExtractError::Malformed { at: offset(start) }),
            Event::Scalar(text, style, anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(ExtractError::Malformed { at: offset(start) });
                }
                *budget = budget
                    .checked_sub(1)
                    .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
                let range = unquoted_range(whole, start..end);
                let null = style == ScalarStyle::Plain && matches!(text.as_ref(), "" | "~" | "null" | "Null" | "NULL");
                let verbatim = whole.get(range.clone()) == Some(text.as_ref());
                Node {
                    range: range.clone(),
                    kind: Kind::Scalar(Scalar {
                        text,
                        range,
                        null,
                        verbatim,
                    }),
                }
            }
            Event::MappingStart(anchor, ref tag) | Event::SequenceStart(anchor, ref tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(ExtractError::Malformed { at: offset(start) });
                }
                *budget = budget
                    .checked_sub(1)
                    .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;
                if stack.len() >= max_depth {
                    return Err(ExtractError::LimitExceeded(LimitKind::Depth));
                }
                stack.push(if matches!(event, Event::MappingStart(..)) {
                    Frame::Map {
                        start,
                        entries: Vec::new(),
                        key: None,
                        seen: BTreeSet::new(),
                    }
                } else {
                    Frame::Seq {
                        start,
                        items: Vec::new(),
                    }
                });
                continue;
            }
            Event::MappingEnd | Event::SequenceEnd => match stack.pop() {
                Some(Frame::Map {
                    start: m_start,
                    entries,
                    key: None,
                    ..
                }) => Node {
                    range: m_start..end.max(m_start),
                    kind: Kind::Map(entries),
                },
                Some(Frame::Seq { start: s_start, items }) => Node {
                    range: s_start..end.max(s_start),
                    kind: Kind::Seq(items),
                },
                Some(Frame::Map { key: Some(_), .. }) | None => {
                    return Err(ExtractError::Malformed { at: offset(start) });
                }
            },
        };

        match stack.last_mut() {
            None if root.is_none() => root = Some(node),
            None => {
                return Err(ExtractError::Malformed {
                    at: offset(node.range.start),
                });
            }
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map { entries, key, seen, .. }) => match key.take() {
                Some(k) => entries.push((k, node)),
                None => {
                    let Kind::Scalar(k) = node.kind else {
                        return Err(ExtractError::Malformed {
                            at: offset(node.range.start),
                        });
                    };
                    if !seen.insert(k.text.clone()) && !allow_duplicate_keys {
                        return Err(ExtractError::Malformed {
                            at: offset(k.range.start),
                        });
                    }
                    *key = Some(k);
                }
            },
        }
    }

    Ok(docs)
}

fn unquoted_range(whole: &str, range: Range<usize>) -> Range<usize> {
    let Some(part) = whole.get(range.clone()) else {
        return range;
    };
    if part.len() >= 2
        && ((part.starts_with('"') && part.ends_with('"')) || (part.starts_with('\'') && part.ends_with('\'')))
    {
        (range.start + 1)..(range.end - 1)
    } else {
        range
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            max_bytes: 1 << 20,
            max_depth: 8,
            max_nodes: 1_000,
        }
    }

    #[test]
    fn parses_maps_seqs_and_multiple_documents() {
        let raw = b"---\na:\n  - x\n  - \"y\"\n---\nb: 1\n";
        let l = limits();
        let mut b = l.max_nodes;
        let docs = parse_documents(raw, &l, &mut b, false).expect("parses");
        assert_eq!(docs.len(), 2);
        let Kind::Seq(items) = &docs[0].get("a").expect("a").kind else {
            panic!("seq");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].as_scalar().expect("x").text, "x");
        assert_eq!(items[1].as_scalar().expect("y").text, "y");
        assert_eq!(docs[1].get("b").expect("b").as_scalar().expect("1").text, "1");
    }

    #[test]
    fn refuses_anchors_aliases_tags_and_enforces_budgets() {
        let l = limits();
        for bad in [
            &b"a: &x 1\n"[..],
            &b"a: *x\n"[..],
            &b"a:\n  - *x\n"[..],
            &b"a: !!str 1\n"[..],
            &b"a: 1\na: 2\n"[..],
        ] {
            let mut b = l.max_nodes;
            assert!(matches!(
                parse_documents(bad, &l, &mut b, false),
                Err(ExtractError::Malformed { .. })
            ));
        }
        let deep = format!("{}{}", "[".repeat(9), "]".repeat(9));
        let mut b = l.max_nodes;
        assert_eq!(
            parse_documents(deep.as_bytes(), &l, &mut b, false).err(),
            Some(ExtractError::LimitExceeded(LimitKind::Depth))
        );
    }
}
