//! The extractor contract: a pure function from one file's bytes to facts.

use crate::{
    ByteRange, Confidence, ContractError, ExtractorId, Fact, LineIndex, PathClass, Payload, RelPath, Resolved,
    SchemaVersion, Span, Step, StepId, UsageContext, lf_view,
};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

/// Budgets for one file (R12). Bytes, depth and nodes only, never time (D4),
/// so a slow runner gets the same facts as a fast one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most bytes the extractor may read.
    pub max_bytes: u64,
    /// Deepest nesting the parser may enter: blocks, sections and DER.
    /// Source parsers bound recursion by the stack instead
    /// ([`Extractor::stack_bytes`], ADR-0012), since code nests deeper.
    pub max_depth: u32,
    /// Most syntax nodes or records the parser may build.
    pub max_nodes: u64,
}

kebab_enum! {
    /// Which budget ran out.
    pub enum LimitKind {
        /// [`Limits::max_bytes`].
        Bytes => "bytes",
        /// [`Limits::max_depth`].
        Depth => "depth",
        /// [`Limits::max_nodes`].
        Nodes => "nodes",
    }
}

/// Why an extractor stopped early. Facts already pushed are kept, and intake
/// lists the file in `skipped.ndjson` with this reason (R2, R12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtractError {
    /// A budget ran out.
    LimitExceeded(LimitKind),
    /// The bytes do not parse, at this offset of the view.
    Malformed {
        /// Offset of the first bad byte.
        at: u64,
    },
    /// A draft broke the contract: an extractor bug.
    Contract(ContractError),
    /// Not a stop: the file was read in full, by a fallback parser with
    /// less resolution (ADR-0012). Intake lists it as a notice.
    Fallback,
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtractError::LimitExceeded(kind) => write!(f, "{kind} limit exceeded"),
            ExtractError::Malformed { at } => write!(f, "malformed input at byte {at}"),
            ExtractError::Contract(e) => write!(f, "contract violation: {e}"),
            ExtractError::Fallback => write!(f, "read by the fallback parser"),
        }
    }
}

impl std::error::Error for ExtractError {}

impl From<ContractError> for ExtractError {
    fn from(e: ContractError) -> Self {
        ExtractError::Contract(e)
    }
}

/// One file, as intake hands it to extractors. Its `Debug` output never
/// includes the bytes, which may hold secrets (R13).
pub struct FileInput<'a> {
    path: &'a RelPath,
    path_class: PathClass,
    raw: &'a [u8],
    view: Cow<'a, [u8]>,
    lines: Option<LineIndex>,
}

impl fmt::Debug for FileInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileInput")
            .field("path", &self.path)
            .field("path_class", &self.path_class)
            .field("raw_len", &self.raw.len())
            .field("view_len", &self.view.len())
            .field("is_text", &self.is_text())
            .finish()
    }
}

impl<'a> FileInput<'a> {
    /// A text file: extractors read its LF view (D5).
    pub fn text(path: &'a RelPath, path_class: PathClass, raw: &'a [u8]) -> Self {
        let view = lf_view(raw);
        let lines = Some(LineIndex::new(&view));
        Self {
            path,
            path_class,
            raw,
            view,
            lines,
        }
    }

    /// A binary file (DER, PKCS#12): extractors read its raw bytes; spans have no lines.
    pub fn binary(path: &'a RelPath, path_class: PathClass, raw: &'a [u8]) -> Self {
        Self {
            path,
            path_class,
            raw,
            view: Cow::Borrowed(raw),
            lines: None,
        }
    }

    /// The path.
    pub fn path(&self) -> &RelPath {
        self.path
    }

    /// The path class.
    pub fn path_class(&self) -> PathClass {
        self.path_class
    }

    /// The bytes as read from disk. Digests of whole files use these.
    pub fn raw(&self) -> &[u8] {
        self.raw
    }

    /// The bytes extractors read and spans point into: the LF view for text,
    /// the raw bytes for binary files.
    pub fn bytes(&self) -> &[u8] {
        &self.view
    }

    /// Whether this is a text file.
    pub fn is_text(&self) -> bool {
        self.lines.is_some()
    }

    /// A span over [`FileInput::bytes`].
    pub fn span(&self, range: ByteRange) -> Result<Span, ContractError> {
        Span::new(&self.view, self.lines.as_ref(), range)
    }
}

/// Turns one file's bytes into facts.
///
/// **Contract** (ADR-0002, ADR-0003, R10-R12):
/// - `extract` is a pure function of the file's bytes, path and the limits:
///   no I/O, network, processes, clocks, environment, randomness or threads;
/// - it never executes or obeys the content (R10, R11);
/// - every parser respects `limits` and returns
///   [`ExtractError::LimitExceeded`] rather than skipping silently;
/// - when it cannot tell a value, it writes an unresolved value with a
///   reason, never a guess (ADR-0001);
/// - it never depends on another extractor.
pub trait Extractor: Send + Sync {
    /// A stable id. With [`Extractor::version`] it keys the content cache.
    fn id(&self) -> ExtractorId;

    /// Bump on any change that can change facts. `fx-cli`'s
    /// `tests/extractor_versions.rs` pins each version to the digest of what
    /// the extractor gives over `probes/`, and fails until it grows (A-64).
    fn version(&self) -> u32;

    /// Whether this extractor reads the file, from its path, class and bytes. Pure.
    fn accepts(&self, file: &FileInput<'_>) -> bool;

    /// The stack `extract` needs for this file, in bytes; 0 for the
    /// worker's own. A recursive parser states its bound here (ADR-0012), and
    /// the pipeline runs the file on a stack at least this large, so
    /// `extract` itself never starts a thread. Pure.
    fn stack_bytes(&self, _file: &FileInput<'_>) -> u64 {
        0
    }

    /// Pushes facts about `sink.file()` into `sink`.
    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError>;
}

/// A derivation step as an extractor writes it: a range in the same file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftStep {
    /// The step.
    pub step: StepId,
    /// Where, in this file.
    pub range: Option<ByteRange>,
}

/// A fact as an extractor writes it. The sink adds the file, span, path
/// class, occurrence and id, so extractors cannot get them wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactDraft {
    /// Where, in this file's view.
    pub range: ByteRange,
    /// What it says.
    pub payload: Payload,
    /// The protocol it belongs to.
    pub context: Resolved<UsageContext>,
    /// How sure the extractor is.
    pub confidence: Confidence,
    /// How it was established.
    pub derivation: Vec<DraftStep>,
}

/// Collects one file's facts and gives them a canonical form: the same set of
/// drafts gives the same bytes, in whatever order they were pushed (D2, D3).
#[derive(Debug)]
pub struct FactSink<'f> {
    file: &'f FileInput<'f>,
    drafts: Vec<(Span, FactDraft)>,
    /// Every range the drafts name, hashed once: the facts of one long list
    /// all cite its directive, and hashing it for each is quadratic (A-76).
    spans: BTreeMap<ByteRange, Span>,
}

impl<'f> FactSink<'f> {
    /// A sink for one file.
    pub fn new(file: &'f FileInput<'f>) -> Self {
        Self {
            file,
            drafts: Vec::new(),
            spans: BTreeMap::new(),
        }
    }

    /// The file being extracted.
    pub fn file(&self) -> &'f FileInput<'f> {
        self.file
    }

    /// How many drafts were pushed.
    pub fn len(&self) -> usize {
        self.drafts.len()
    }

    /// Whether nothing was pushed.
    pub fn is_empty(&self) -> bool {
        self.drafts.is_empty()
    }

    /// Checks a draft and keeps it.
    pub fn push(&mut self, draft: FactDraft) -> Result<(), ContractError> {
        let span = self.span(draft.range)?;
        draft.payload.check()?;
        draft.context.check("FactDraft.context")?;
        for step in &draft.derivation {
            if let Some(r) = step.range {
                self.span(r)?;
            }
        }
        self.drafts.push((span, draft));
        Ok(())
    }

    /// The span of `range`, built the first time it is named.
    fn span(&mut self, range: ByteRange) -> Result<Span, ContractError> {
        if let Some(s) = self.spans.get(&range) {
            return Ok(s.clone());
        }
        let s = self.file.span(range)?;
        self.spans.insert(range, s.clone());
        Ok(s)
    }

    /// The facts, sorted by id.
    ///
    /// Drafts with the same kind, payload values and span digest are numbered
    /// by position (`occurrence`). Exact duplicates are merged. Two different
    /// drafts at the same range with the same kind and payload values are an
    /// extractor bug and an error, as is an id collision.
    pub fn finish(self) -> Result<Vec<Fact>, ContractError> {
        let file = self.file;
        let spans = self.spans;
        let mut items: Vec<(Vec<u8>, Span, FactDraft)> = self
            .drafts
            .into_iter()
            .map(|(span, d)| (identity_key(&d.payload), span, d))
            .collect();
        items.sort_by(|a, b| (&a.0, &a.1.digest, a.1.start, a.1.end).cmp(&(&b.0, &b.1.digest, b.1.start, b.1.end)));

        let mut facts: Vec<Fact> = Vec::with_capacity(items.len());
        let mut occurrence: u32 = 0;
        let mut prev: Option<&(Vec<u8>, Span, FactDraft)> = None;
        for item in &items {
            if let Some(p) = prev {
                let same_group = p.0 == item.0 && p.1.digest == item.1.digest;
                if same_group && p.1.start == item.1.start && p.1.end == item.1.end {
                    if p.2 == item.2 {
                        continue;
                    }
                    return Err(ContractError::new(
                        "FactSink",
                        format!(
                            "{}: two different {} drafts at {}..{}",
                            file.path(),
                            item.2.payload.kind(),
                            item.1.start,
                            item.1.end
                        ),
                    ));
                }
                occurrence = if same_group {
                    occurrence
                        .checked_add(1)
                        .ok_or_else(|| ContractError::new("FactSink", "occurrence overflow"))?
                } else {
                    0
                };
            }
            prev = Some(item);
            facts.push(build_fact(file, &spans, &item.1, &item.2, occurrence)?);
        }

        facts.sort_by_key(|f| f.id);
        if let Some(w) = facts.windows(2).find(|w| w[0].id == w[1].id) {
            return Err(ContractError::new("FactSink", format!("id collision on {}", w[0].id)));
        }
        Ok(facts)
    }
}

fn identity_key(payload: &Payload) -> Vec<u8> {
    let mut key = payload.kind().as_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(&payload.identity());
    key
}

fn build_fact(
    file: &FileInput<'_>,
    spans: &BTreeMap<ByteRange, Span>,
    span: &Span,
    d: &FactDraft,
    occurrence: u32,
) -> Result<Fact, ContractError> {
    let path = file.path();
    let derivation = d
        .derivation
        .iter()
        .map(|s| {
            let span = match s.range {
                // `push` built every range a draft names.
                Some(r) => Some(
                    spans
                        .get(&r)
                        .cloned()
                        .ok_or_else(|| ContractError::new("FactSink", "a range that was never pushed"))?,
                ),
                None => None,
            };
            Ok(Step {
                step: s.step.clone(),
                file: span.as_ref().map(|_| path.clone()),
                span,
                fact: None,
            })
        })
        .collect::<Result<Vec<_>, ContractError>>()?;
    Ok(Fact {
        schema_version: SchemaVersion,
        id: Fact::compute_id(path, &span.digest, occurrence, &d.payload),
        file: path.clone(),
        span: span.clone(),
        occurrence,
        payload: d.payload.clone(),
        context: d.context.clone(),
        confidence: d.confidence,
        derivation,
        path_class: file.path_class(),
    })
}
