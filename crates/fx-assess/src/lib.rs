//! Assessment: pack rules judge facts into findings (ADR-0009).
//!
//! [`assess`] reads the facts twice: once to index certificates and TLS
//! groups, once to judge. It never reads a clock; `as_of` is an input.

mod policy;

use fx_core::{
    AppliesTo, Certificate, ClauseId, Compliance, Confidence, ContractError, CryptoUse, Date, DocumentCounts,
    DocumentHead, Effect, Evidence, Fact, FactId, Finding, FindingDraft, NotJudged, PackId, PackRecord, PackRef,
    ParamValue, PathClass, Payload, ProfileId, ProtocolVersion, RelPath, Role, Route, RuleCounts, RuleId, Setting,
    Span, Step, StepId, Text, UnresolvedReason, UsageContext,
};
use fx_packs::Pack;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The rule ids this crate implements (ADR-0009 §3).
pub const IMPLEMENTED: &[&str] = &[
    "alg-transition",
    "cert-alg-not-approved",
    "cnsa-alg-not-approved",
    "hybrid-not-rfc10024",
    "root-base-below-3k-p384",
    "tls-pq-off",
    "tls-version-below-1.3",
    "trust-anchor-stale",
    "weak-groups-offered",
];

/// Rule ids a pack may name that wait on another queue item, with that item.
/// The result lists them; they are never skipped silently.
pub const WAITING: &[(&str, &str)] = &[("pq-capable-but-classic-default", "B-05"), ("sup-pqc-unknown", "B-05")];

/// RFC 10024's three hybrid groups (docs/standards/rfc-10024.md §1).
const RFC_10024: &[&str] = &["secp256r1mlkem768", "secp384r1mlkem1024", "x25519mlkem768"];

/// Ids whose curve or parameter set is not resolved (ADR-0008). A record
/// that lists one flags what cannot be resolved, so its finding is never
/// proven: the curve may be an approved one.
const GENERIC: &[&str] = &["aes", "ecdh", "ecdsa", "ml-dsa", "ml-kem", "slh-dsa"];

/// Pre-standard Kyber hybrids, obsoleted by RFC 10024 §7.4: not FIPS 203
/// ML-KEM, so never quantum-safe for `tls-pq-off`
/// (docs/standards/rfc-10024.md §2). `secp256r1kyber768draft00` waits on
/// its registry id (A-28); it is listed so the rule holds when it lands.
const PRE_STANDARD: &[&str] = &["secp256r1kyber768draft00", "x25519kyber768draft00"];

/// One implemented rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    CnsaAlgNotApproved,
    /// A dated transition: the record's milestones decide (ADR-0009 §3).
    AlgTransition,
    WeakGroupsOffered,
    CertAlgNotApproved,
    RootBaseBelow3kP384,
    TrustAnchorStale,
    TlsVersionBelow13,
    TlsPqOff,
    HybridNotRfc10024,
}

impl Rule {
    fn parse(id: &str) -> Option<Self> {
        Some(match id {
            "cnsa-alg-not-approved" => Self::CnsaAlgNotApproved,
            "alg-transition" => Self::AlgTransition,
            "weak-groups-offered" => Self::WeakGroupsOffered,
            "cert-alg-not-approved" => Self::CertAlgNotApproved,
            "root-base-below-3k-p384" => Self::RootBaseBelow3kP384,
            "trust-anchor-stale" => Self::TrustAnchorStale,
            "tls-version-below-1.3" => Self::TlsVersionBelow13,
            "tls-pq-off" => Self::TlsPqOff,
            "hybrid-not-rfc10024" => Self::HybridNotRfc10024,
            _ => return None,
        })
    }

    const fn id(self) -> &'static str {
        match self {
            Self::CnsaAlgNotApproved => "cnsa-alg-not-approved",
            Self::AlgTransition => "alg-transition",
            Self::WeakGroupsOffered => "weak-groups-offered",
            Self::CertAlgNotApproved => "cert-alg-not-approved",
            Self::RootBaseBelow3kP384 => "root-base-below-3k-p384",
            Self::TrustAnchorStale => "trust-anchor-stale",
            Self::TlsVersionBelow13 => "tls-version-below-1.3",
            Self::TlsPqOff => "tls-pq-off",
            Self::HybridNotRfc10024 => "hybrid-not-rfc10024",
        }
    }

    /// One line on what the rule flags (ADR-0009 §3), for reports such as
    /// SARIF's `shortDescription`.
    const fn summary(self) -> &'static str {
        match self {
            Self::CnsaAlgNotApproved => "Uses an algorithm that CNSA 2.0 does not approve",
            Self::AlgTransition => "Uses an algorithm on a dated transition: deprecated, then disallowed",
            Self::WeakGroupsOffered => "Offers a TLS or IPsec key-establishment group that is not approved",
            Self::CertAlgNotApproved => "A certificate uses an algorithm that is not approved",
            Self::RootBaseBelow3kP384 => "A root certificate's key is weaker than RSA-3072 or ECDSA P-384",
            Self::TrustAnchorStale => "A CA certificate expired before the as-of date",
            Self::TlsVersionBelow13 => "Enables, or allows as minimum or maximum, a TLS version below 1.3",
            Self::TlsPqOff => "A TLS group list does not put a quantum-safe group first",
            Self::HybridNotRfc10024 => "A TLS hybrid group is not one of RFC 10024's three",
        }
    }
}

/// One line on what rule `id` flags (ADR-0009 §3), or `None` if no rule
/// has that id.
#[must_use]
pub fn rule_summary(id: &str) -> Option<&'static str> {
    Rule::parse(id).map(Rule::summary)
}

/// What [`assess`] found, with the counts that give its numbers their
/// denominators (R4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    /// The findings, sorted by id.
    pub findings: Vec<Finding>,
    /// What was read, and what could not be judged.
    pub counts: Counts,
}

impl Assessment {
    /// The head of `findings.json` (ADR-0010): the packs that judged, with
    /// the counts tallied over these findings.
    ///
    /// # Errors
    ///
    /// A pack id that is not a valid [`PackId`], or a head that fails
    /// [`DocumentHead::check`] against the findings.
    pub fn document_head(&self, packs: &[Pack], as_of: &Date) -> Result<DocumentHead, ContractError> {
        let mut refs = packs
            .iter()
            .map(|p| {
                Ok(PackRef {
                    id: PackId::new(p.id())?,
                    version: p.version().clone(),
                    sha256: p.digest(),
                    reviewed: p.is_reviewed(),
                })
            })
            .collect::<Result<Vec<_>, ContractError>>()?;
        refs.sort_by(|a, b| a.id.cmp(&b.id));
        let c = &self.counts;
        let mut counts = DocumentCounts {
            facts: c.facts,
            rules: c
                .judged
                .iter()
                .map(|(rule, &judged)| {
                    (
                        rule.clone(),
                        RuleCounts {
                            judged,
                            ..RuleCounts::default()
                        },
                    )
                })
                .collect(),
            unsure: fx_core::Unsure {
                unknown_key_size: c.unknown_key_size,
                generic_ids: c.generic_ids,
                open_group_lists: c.open_group_lists,
            },
            not_judged: NotJudged {
                unresolved_algorithms: c.unresolved_algorithms,
                unjoined_certificate_uses: c.unjoined_certificate_uses,
                signature_sizes_at_issuer: c.signature_sizes_at_issuer,
                tls_files_without_groups: c.tls_files_without_groups,
                disabled_versions_not_judged: c.disabled_versions_not_judged,
            },
            waiting: c
                .waiting
                .iter()
                .map(|(rule, item)| Ok((rule.clone(), Text::new(*item)?)))
                .collect::<Result<_, ContractError>>()?,
        };
        counts.tally(&self.findings)?;
        let head = DocumentHead {
            as_of: as_of.clone(),
            packs: refs,
            counts,
        };
        head.check(&self.findings)?;
        Ok(head)
    }
}

/// The denominators and the unjudged (R4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Facts read.
    pub facts: u64,
    /// For each rule the packs run, the facts in its scope (ADR-0009 §3),
    /// each counted once however many records name the rule; for
    /// `tls-pq-off`, the TLS group lists that name a group. The
    /// denominators of ADR-0010.
    pub judged: BTreeMap<RuleId, u64>,
    /// Findings by rule, production and test apart (R5).
    pub findings: BTreeMap<RuleId, BTreeMap<PathClass, u64>>,
    /// Facts a record bounds by key size whose size is unknown; each gave
    /// a finding with an unresolved confidence.
    pub unknown_key_size: u64,
    /// Facts whose algorithm is a generic id (`ecdsa`, `ecdh`) that a record
    /// lists; each gave a finding with an unresolved confidence.
    pub generic_ids: u64,
    /// Certificate signatures that a record bounds by key size. The key is
    /// the issuer's, so it is judged at the issuer's certificate when the
    /// scan holds it, and never guessed from the signature.
    pub signature_sizes_at_issuer: u64,
    /// TLS group lists that hold a member this build cannot name or
    /// place (OpenSSL `DEFAULT`, a name without a registry id, a group after
    /// `DEFAULT`): a `tls-pq-off` verdict on them is never a proven "off".
    pub open_group_lists: u64,
    /// Certificate algorithm uses whose `certificate` fact is missing from
    /// their file.
    pub unjoined_certificate_uses: u64,
    /// Files with TLS settings but no TLS key-establishment groups.
    pub tls_files_without_groups: u64,
    /// `disabled-versions` settings, which no rule judges (ADR-0009 §3).
    pub disabled_versions_not_judged: u64,
    /// `crypto-use` facts whose algorithm is unresolved (an unknown OID, a
    /// value from a variable, unsupported syntax). No rule can judge them,
    /// since an unresolved value matches no record (ADR-0009 §2): they stay
    /// in the unknowns ledger, and are never counted as compliant (A-34).
    pub unresolved_algorithms: u64,
    /// Rules the packs name that wait on another item, with that item.
    pub waiting: BTreeMap<RuleId, &'static str>,
}

/// Why an assessment could not run.
#[derive(Debug)]
pub enum AssessError {
    /// A pack names a rule that is neither implemented nor waiting.
    UnknownRule {
        /// The clause that names it.
        clause: ClauseId,
        /// The rule.
        rule: RuleId,
    },
    /// Reading the facts failed.
    Read(Box<dyn std::error::Error + Send + Sync>),
    /// A finding broke the contract: a bug in this crate.
    Contract(ContractError),
}

impl fmt::Display for AssessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownRule { clause, rule } => write!(f, "{clause} names rule {rule}, which is not implemented"),
            Self::Read(e) => write!(f, "reading facts: {e}"),
            Self::Contract(e) => write!(f, "finding contract: {e}"),
        }
    }
}

impl std::error::Error for AssessError {}

/// Judges `facts` against every record of `packs` on the day `as_of`.
///
/// `facts` is called twice and must give the same facts each time, in any
/// order: the result does not depend on the order.
pub fn assess<I, E>(facts: impl Fn() -> I, packs: &[Pack], as_of: &Date) -> Result<Assessment, AssessError>
where
    I: IntoIterator<Item = Result<Fact, E>>,
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut counts = Counts::default();
    let mut plan: Vec<(&PackRecord, Rule)> = Vec::new();
    let mut judged: BTreeMap<Rule, (RuleId, u64)> = BTreeMap::new();
    for record in packs.iter().flat_map(Pack::records) {
        for rule in &record.tests {
            if let Some(r) = Rule::parse(rule.as_str()) {
                plan.push((record, r));
                judged.entry(r).or_insert_with(|| (rule.clone(), 0));
            } else if let Some((_, blocker)) = WAITING.iter().find(|(w, _)| *w == rule.as_str()) {
                counts.waiting.insert(rule.clone(), blocker);
            } else {
                return Err(AssessError::UnknownRule {
                    clause: record.id.clone(),
                    rule: rule.clone(),
                });
            }
        }
    }

    let mut index = Index::default();
    for fact in facts() {
        index.add(&fact.map_err(|e| AssessError::Read(e.into()))?);
    }

    let mut judge = Judge {
        as_of,
        index: &index,
        out: BTreeMap::new(),
        unknown_size: BTreeSet::new(),
        generic: BTreeSet::new(),
        at_issuer: BTreeSet::new(),
        unjoined: BTreeSet::new(),
        disabled: BTreeSet::new(),
    };
    for fact in facts() {
        let fact = fact.map_err(|e| AssessError::Read(e.into()))?;
        counts.facts = counts.facts.saturating_add(1);
        if let Payload::CryptoUse(u) = &fact.payload
            && u.algorithm.value.is_none()
        {
            counts.unresolved_algorithms = counts.unresolved_algorithms.saturating_add(1);
        }
        for &(record, rule) in &plan {
            judge.fact(record, rule, &fact);
        }
        for (&rule, (_, n)) in &mut judged {
            if judge.in_scope(rule, &fact) {
                *n = n.saturating_add(1);
            }
        }
    }
    if let Some((_, n)) = judged.get_mut(&Rule::TlsPqOff) {
        *n = count(index.groups.len());
    }
    counts.judged = judged.into_values().collect();
    for &(record, rule) in &plan {
        if rule == Rule::TlsPqOff {
            judge.groups(record);
        }
    }

    counts.unknown_key_size = count(judge.unknown_size.len());
    counts.generic_ids = count(judge.generic.len());
    counts.open_group_lists = count(index.open.len());
    counts.signature_sizes_at_issuer = count(judge.at_issuer.len());
    counts.unjoined_certificate_uses = count(judge.unjoined.len());
    counts.disabled_versions_not_judged = count(judge.disabled.len());
    let with_groups: BTreeSet<&RelPath> = index.groups.keys().map(|(file, ..)| file).collect();
    counts.tls_files_without_groups = count(index.tls_files.iter().filter(|f| !with_groups.contains(f)).count());

    let mut findings = Vec::with_capacity(judge.out.len());
    for ((rule, _), acc) in judge.out {
        let finding = acc.finish(rule)?;
        let by_class = counts.findings.entry(finding.rule.clone()).or_default();
        let n = by_class.entry(finding.path_class).or_default();
        *n = n.saturating_add(1);
        findings.push(finding);
    }
    findings.sort_by_key(|f| f.id);
    Ok(Assessment { findings, counts })
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A piece of evidence, kept small so the indexes stay small.
#[derive(Clone, Debug)]
struct Ev {
    id: FactId,
    file: RelPath,
    span: Span,
    path_class: PathClass,
    confidence: Confidence,
}

impl Ev {
    fn of(f: &Fact) -> Self {
        Self {
            id: f.id,
            file: f.file.clone(),
            span: f.span.clone(),
            path_class: f.path_class,
            confidence: f.confidence,
        }
    }
}

struct Cert {
    ev: Ev,
    /// A CA that issued itself: a root.
    root: bool,
}

struct Group {
    ev: Ev,
    algorithm: fx_core::AlgorithmId,
    /// Its place in the list, lowest preferred; `None` when not known.
    position: Option<u64>,
    /// Its OpenSSL group tuple (`/` separates tuples; 1-based). A fact
    /// without one is in the first: a list without `/` is one tuple.
    tuple: u64,
    strength: Strength,
}

/// What a group is for `tls-pq-off` (ADR-0009 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Strength {
    /// Not breakable by Shor's algorithm, its parameter set resolved, and
    /// standardized: ML-KEM or an ML-KEM hybrid.
    QuantumSafe,
    /// Post-quantum, but its parameter set is not resolved (a generic id):
    /// never compliant (ADR-0008), so a verdict that rests on it is unsure.
    Generic,
    /// Breakable by Shor's algorithm, or a pre-standard draft.
    Classical,
}

impl Strength {
    fn of(algorithm: &fx_core::AlgorithmId) -> Self {
        let id = algorithm.as_str();
        if algorithm.info().shor_vulnerable || PRE_STANDARD.contains(&id) {
            Self::Classical
        } else if GENERIC.contains(&id) {
            Self::Generic
        } else {
            Self::QuantumSafe
        }
    }
}

/// One TLS group list (ADR-0009 §3): the TLS key-establishment facts of a
/// file that share their first derivation step, the directive that
/// configures them. Two server blocks are two lists. A fact without a
/// derivation is a list of its own.
type ListKey = (RelPath, u64, u64);

fn list_key(fact: &Fact) -> ListKey {
    let at = fact
        .derivation
        .first()
        .and_then(|s| s.span.as_ref())
        .unwrap_or(&fact.span);
    (fact.file.clone(), at.start, at.end)
}

/// A TLS group list holds members this build cannot name or place
/// (ADR-0009 §3): OpenSSL's `DEFAULT`, whose groups the build decides, a
/// name without a registry id, or a group after `DEFAULT`, whose place is
/// unresolved. Any of them may be quantum-safe.
#[derive(Clone, Default)]
struct Open {
    /// The lowest known place of a member whose algorithm is unknown: no
    /// group after it is known to be preferred.
    first_unknown: Option<u64>,
    /// The tuples that hold a member this build cannot name or place. A
    /// first tuple among them may hold a classical group, or one the client
    /// already sent a key share for.
    tuples: BTreeSet<u64>,
}

/// Pass 1: what later facts are joined to (ADR-0009 §1).
#[derive(Default)]
struct Index {
    /// By file and fingerprint: a certificate's uses come from its own file.
    /// The same certificate twice in one file keeps the lowest fact id, so
    /// the join does not depend on the order facts arrive in.
    certs: BTreeMap<(RelPath, String), Cert>,
    groups: BTreeMap<ListKey, Vec<Group>>,
    /// TLS group lists that are open.
    open: BTreeMap<ListKey, Open>,
    tls_files: BTreeSet<RelPath>,
}

/// A CA as OpenSSL's `check_ca` reads one (v3_purp.c at fc9cc249), without
/// its keyUsage test, which the fact does not carry: basicConstraints decides
/// when present; without it, only a self-signed version 1 certificate
/// (`V1_ROOT`) is a CA (audit GA-14).
fn is_ca(c: &Certificate) -> bool {
    match c.basic_constraints {
        Some(b) => b.ca,
        None => c.version == Some(1) && self_signed(c),
    }
}

/// OpenSSL's likely-self-signed test, from the fact (schema 1.2). A 1.1
/// record lacks it, so self-issued stands in, as it did in 1.1. A
/// self-issued certificate that another key signed (key rollover) is no
/// root (audit GA-24).
fn self_signed(c: &Certificate) -> bool {
    c.self_signed.unwrap_or(c.self_issued)
}

impl Index {
    fn add(&mut self, fact: &Fact) {
        match &fact.payload {
            Payload::Certificate(c) => {
                let key = (fact.file.clone(), c.sha256.to_hex());
                if self.certs.get(&key).is_none_or(|old| fact.id < old.ev.id) {
                    let root = is_ca(c) && self_signed(c);
                    self.certs.insert(key, Cert { ev: Ev::of(fact), root });
                }
            }
            Payload::CryptoUse(u) => {
                let tls = fact.context.value == Some(UsageContext::Tls);
                if !(tls && u.role.value == Some(Role::KeyEstablishment)) {
                    return;
                }
                let position = int_param(u, "position");
                let unplaced = u
                    .params
                    .iter()
                    .any(|(k, v)| k.as_str() == "position" && v.value.is_none());
                let tuple = int_param(u, "tuple").unwrap_or(1);
                let list = list_key(fact);
                if let Some(algorithm) = &u.algorithm.value {
                    // A group whose place is unresolved follows `DEFAULT`,
                    // which the build expands into its own tuple members.
                    if unplaced {
                        self.open.entry(list.clone()).or_default().tuples.insert(tuple);
                    }
                    let group = Group {
                        ev: Ev::of(fact),
                        algorithm: algorithm.clone(),
                        position,
                        tuple,
                        strength: Strength::of(algorithm),
                    };
                    self.groups.entry(list).or_default().push(group);
                } else {
                    let open = self.open.entry(list).or_default();
                    open.tuples.insert(tuple);
                    if let Some(p) = position {
                        open.first_unknown = Some(open.first_unknown.map_or(p, |q| q.min(p)));
                    }
                }
            }
            Payload::ProtocolSetting(s) => {
                if s.protocol == UsageContext::Tls {
                    self.tls_files.insert(fact.file.clone());
                }
            }
            Payload::Dependency(_) => {}
        }
    }
}

fn param<'a>(u: &'a CryptoUse, name: &str) -> Option<&'a ParamValue> {
    u.params
        .iter()
        .find(|(k, _)| k.as_str() == name)
        .and_then(|(_, v)| v.value.as_ref())
}

fn int_param(u: &CryptoUse, name: &str) -> Option<u64> {
    match param(u, name) {
        Some(ParamValue::Int(n)) => Some(*n),
        Some(ParamValue::Text(_)) | None => None,
    }
}

fn text_param<'a>(u: &'a CryptoUse, name: &str) -> Option<&'a str> {
    match param(u, name) {
        Some(ParamValue::Text(t)) => Some(t.as_str()),
        Some(ParamValue::Int(_)) | None => None,
    }
}

/// How a rule sees one fact.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Compliant,
    /// Present but not preferred: interim (ADR-0006 §5).
    Advertised,
    Violation,
}

#[derive(Clone, Copy)]
enum Match {
    No,
    Yes,
    /// The record bounds the key size and the fact's is unknown.
    UnknownSize,
    /// The record lists a generic id, which the fact carries.
    Generic,
}

/// Why a finding is not proven, though its facts are.
#[derive(Clone, Copy)]
enum Unsure {
    KeySize,
    Generic,
    /// A TLS group list holds members this build cannot name or place.
    OpenList,
    /// A quantum-safe group is first in a first tuple that also holds a
    /// classical group: OpenSSL takes any key share in the tuple, but a
    /// library that orders a tuple by the server's list would not.
    Library,
}

/// ADR-0009 §2: every non-empty list holds the resolved value; the size lies
/// in `key_bits`. An unresolved value never matches a non-empty list.
/// `context` is passed in: a certificate's uses are `x509-pki` by the join,
/// whatever their own context says.
fn applies(a: &AppliesTo, u: &CryptoUse, context: Option<&UsageContext>) -> Match {
    fn has<T: PartialEq>(list: &[T], value: Option<&T>) -> bool {
        list.is_empty() || value.is_some_and(|v| list.contains(v))
    }
    if !(has(&a.algorithms, u.algorithm.value.as_ref())
        && has(&a.roles, u.role.value.as_ref())
        && has(&a.contexts, context))
    {
        return Match::No;
    }
    let sized = match (a.key_bits, int_param(u, "key-bits")) {
        (None, _) => true,
        (Some(_), None) => return Match::UnknownSize,
        (Some(r), Some(bits)) => r.min.is_none_or(|lo| bits >= lo) && r.max.is_none_or(|hi| bits <= hi),
    };
    if !sized {
        Match::No
    } else if u
        .algorithm
        .value
        .as_ref()
        .is_some_and(|alg| GENERIC.contains(&alg.as_str()))
    {
        Match::Generic
    } else {
        Match::Yes
    }
}

/// Lists without algorithms or roles: the record speaks of a context only.
fn applies_to_context(a: &AppliesTo, context: &UsageContext) -> bool {
    a.algorithms.is_empty() && a.roles.is_empty() && (a.contexts.is_empty() || a.contexts.contains(context))
}

/// ADR-0009 §4: a violation's compliance on `as_of`. The latest milestone
/// on or before `as_of` decides; two on that day give the worse verdict.
fn dated(record: &PackRecord, as_of: &Date) -> Compliance {
    if record.dates.is_empty() {
        return Compliance::NonCompliant;
    }
    let reached = record.dates.iter().filter(|m| m.date.as_str() <= as_of.as_str());
    let Some(day) = reached.clone().map(|m| m.date.as_str()).max() else {
        return Compliance::Interim;
    };
    reached
        .filter(|m| m.date.as_str() == day)
        .map(|m| match m.effect {
            Effect::Disallowed | Effect::Exclusive => Compliance::NonCompliant,
            Effect::Deprecated | Effect::SupportAndPrefer => Compliance::Interim,
        })
        .max_by_key(|c| worst(*c))
        .unwrap_or(Compliance::Interim)
}

const fn worst(c: Compliance) -> u8 {
    match c {
        Compliance::NotApplicable => 0,
        Compliance::Compliant => 1,
        Compliance::Interim => 2,
        Compliance::NonCompliant => 3,
    }
}

const fn below_13(v: ProtocolVersion) -> bool {
    match v {
        ProtocolVersion::Ssl2
        | ProtocolVersion::Ssl3
        | ProtocolVersion::Tls10
        | ProtocolVersion::Tls11
        | ProtocolVersion::Tls12
        | ProtocolVersion::Dtls10
        | ProtocolVersion::Dtls12 => true,
        ProtocolVersion::Tls13 | ProtocolVersion::Dtls13 | ProtocolVersion::Ikev1 | ProtocolVersion::Ikev2 => false,
    }
}

/// One finding being built: records that share a rule and facts merge (§5).
struct Acc {
    requirement: BTreeSet<ClauseId>,
    profiles: BTreeSet<ProfileId>,
    compliance: Compliance,
    main: Ev,
    evidence: Vec<Ev>,
    /// Every record that reached it was unsure (§2): one sure record makes
    /// the finding as sure as its facts.
    unsure: bool,
}

impl Acc {
    fn finish(self, rule: Rule) -> Result<Finding, AssessError> {
        let mut evidence = self.evidence;
        evidence.sort_by_key(|e| e.id);
        let weakest = evidence
            .iter()
            .map(|e| &e.confidence)
            .min_by_key(|c| policy::rank(c))
            .copied()
            .unwrap_or(Confidence::Proven);
        let confidence = if self.unsure && policy::rank(&weakest) > 0 {
            Confidence::Unresolved {
                reason: UnresolvedReason::NotProven,
            }
        } else {
            weakest
        };
        let route = if policy::rank(&confidence) == 3 {
            Route::SourceChange
        } else {
            Route::Unknown {
                reason: UnresolvedReason::NotProven,
            }
        };
        let severity = policy::severity(rule);
        let step = StepId::new(format!("assess.{}", rule.id())).map_err(AssessError::Contract)?;
        let derivation = evidence
            .iter()
            .map(|e| Step {
                step: step.clone(),
                file: Some(e.file.clone()),
                span: Some(e.span.clone()),
                fact: Some(e.id),
            })
            .collect();
        let draft = FindingDraft {
            rule: RuleId::new(rule.id()).map_err(AssessError::Contract)?,
            requirement: self.requirement.into_iter().collect(),
            file: self.main.file.clone(),
            span: self.main.span.clone(),
            path_class: self.main.path_class,
            evidence: Evidence {
                facts: evidence.iter().map(|e| e.id).collect(),
                derivation,
            },
            score_permille: policy::score(severity, self.compliance, &confidence, self.main.path_class),
            confidence,
            compliance: self.compliance,
            route,
            severity_by_profile: self.profiles.into_iter().map(|p| (p, severity)).collect(),
        };
        Finding::from_draft(draft).map_err(AssessError::Contract)
    }
}

/// Pass 2.
struct Judge<'a> {
    as_of: &'a Date,
    index: &'a Index,
    out: BTreeMap<(Rule, Vec<FactId>), Acc>,
    unknown_size: BTreeSet<FactId>,
    generic: BTreeSet<FactId>,
    at_issuer: BTreeSet<FactId>,
    unjoined: BTreeSet<FactId>,
    disabled: BTreeSet<FactId>,
}

impl Judge<'_> {
    fn emit(
        &mut self,
        record: &PackRecord,
        rule: Rule,
        verdict: Verdict,
        main: Ev,
        others: Vec<Ev>,
        why: Option<Unsure>,
    ) {
        let compliance = match verdict {
            Verdict::Compliant => Compliance::Compliant,
            Verdict::Advertised => Compliance::Interim,
            Verdict::Violation => dated(record, self.as_of),
        };
        let mut evidence = others;
        evidence.push(main.clone());
        let mut ids: Vec<FactId> = evidence.iter().map(|e| e.id).collect();
        ids.sort();
        ids.dedup();
        match why {
            Some(Unsure::KeySize) => self.unknown_size.insert(main.id),
            Some(Unsure::Generic) => self.generic.insert(main.id),
            Some(Unsure::OpenList | Unsure::Library) | None => false,
        };
        let unsure = why.is_some();
        let acc = self.out.entry((rule, ids)).or_insert_with(|| Acc {
            requirement: BTreeSet::new(),
            profiles: BTreeSet::new(),
            compliance,
            main,
            evidence,
            unsure,
        });
        acc.requirement.insert(record.id.clone());
        acc.profiles.extend(record.profiles.iter().cloned());
        // A finding is as sure as the records behind its worst verdict: a
        // sure lesser verdict from another record never makes it proven.
        if worst(compliance) > worst(acc.compliance) {
            acc.compliance = compliance;
            acc.unsure = unsure;
        } else if worst(compliance) == worst(acc.compliance) {
            acc.unsure &= unsure;
        }
    }

    fn fact(&mut self, record: &PackRecord, rule: Rule, fact: &Fact) {
        match (&fact.payload, rule) {
            (Payload::CryptoUse(u), Rule::CnsaAlgNotApproved | Rule::AlgTransition | Rule::WeakGroupsOffered) => {
                let m = applies(&record.applies_to, u, fact.context.value.as_ref());
                // A certificate signature's size is the issuer key's, judged
                // where that key is found: never an unknown size here.
                if matches!(m, Match::UnknownSize) && text_param(u, "cert-field") == Some("signature") {
                    self.at_issuer.insert(fact.id);
                    return;
                }
                self.flag(record, rule, fact, m, Vec::new());
            }
            (Payload::CryptoUse(u), Rule::CertAlgNotApproved | Rule::RootBaseBelow3kP384) => {
                let Some(hex) = text_param(u, "cert-sha256") else {
                    return;
                };
                let Some(cert) = self.index.certs.get(&(fact.file.clone(), hex.to_owned())) else {
                    self.unjoined.insert(fact.id);
                    return;
                };
                let field = text_param(u, "cert-field");
                if rule == Rule::RootBaseBelow3kP384 && !(cert.root && field == Some("subject-public-key")) {
                    return;
                }
                let m = applies(&record.applies_to, u, Some(&UsageContext::X509Pki));
                if field == Some("signature") && record.applies_to.key_bits.is_some() {
                    if !matches!(m, Match::No) {
                        self.at_issuer.insert(fact.id);
                    }
                    return;
                }
                self.flag(record, rule, fact, m, vec![cert.ev.clone()]);
            }
            (Payload::CryptoUse(u), Rule::HybridNotRfc10024) => {
                let m = applies(&record.applies_to, u, fact.context.value.as_ref());
                if let (Match::Yes, Some(alg)) = (m, &u.algorithm.value)
                    && alg.info().family == "hybrid-kem"
                {
                    let verdict = if RFC_10024.contains(&alg.as_str()) {
                        Verdict::Compliant
                    } else {
                        Verdict::Violation
                    };
                    self.emit(record, rule, verdict, Ev::of(fact), Vec::new(), None);
                }
            }
            (Payload::Certificate(c), Rule::TrustAnchorStale) => {
                let ca = is_ca(c);
                let expired = c
                    .not_after
                    .as_str()
                    .get(..10)
                    .is_some_and(|day| day < self.as_of.as_str());
                if ca && expired && applies_to_context(&record.applies_to, &UsageContext::X509Pki) {
                    self.emit(record, rule, Verdict::Violation, Ev::of(fact), Vec::new(), None);
                }
            }
            (Payload::ProtocolSetting(s), Rule::TlsVersionBelow13) => {
                if s.protocol != UsageContext::Tls || !applies_to_context(&record.applies_to, &s.protocol) {
                    return;
                }
                let below = s.versions.iter().any(|v| below_13(*v));
                let verdict = match s.setting {
                    Setting::Versions | Setting::MinVersion => {
                        Some(if below { Verdict::Violation } else { Verdict::Compliant })
                    }
                    Setting::MaxVersion => below.then_some(Verdict::Violation),
                    Setting::DisabledVersions => {
                        self.disabled.insert(fact.id);
                        None
                    }
                    Setting::CipherSelector => None,
                };
                if let Some(v) = verdict {
                    self.emit(record, rule, v, Ev::of(fact), Vec::new(), None);
                }
            }
            (Payload::CryptoUse(_), Rule::TrustAnchorStale | Rule::TlsVersionBelow13 | Rule::TlsPqOff)
            | (
                Payload::Certificate(_),
                Rule::CnsaAlgNotApproved
                | Rule::AlgTransition
                | Rule::WeakGroupsOffered
                | Rule::CertAlgNotApproved
                | Rule::RootBaseBelow3kP384
                | Rule::TlsVersionBelow13
                | Rule::TlsPqOff
                | Rule::HybridNotRfc10024,
            )
            | (
                Payload::ProtocolSetting(_),
                Rule::CnsaAlgNotApproved
                | Rule::AlgTransition
                | Rule::WeakGroupsOffered
                | Rule::CertAlgNotApproved
                | Rule::RootBaseBelow3kP384
                | Rule::TrustAnchorStale
                | Rule::TlsPqOff
                | Rule::HybridNotRfc10024,
            )
            | (Payload::Dependency(_), _) => {}
        }
    }

    /// Whether `fact` is in `rule`'s scope: ADR-0009 §3's "Judges" column.
    /// `tls-pq-off` judges group lists, counted from the index instead.
    fn in_scope(&self, rule: Rule, fact: &Fact) -> bool {
        let use_of = || match &fact.payload {
            Payload::CryptoUse(u) => Some(u),
            Payload::Certificate(_) | Payload::ProtocolSetting(_) | Payload::Dependency(_) => None,
        };
        let context = fact.context.value.as_ref();
        let key_establishment = |u: &CryptoUse| u.role.value == Some(Role::KeyEstablishment);
        match rule {
            Rule::CnsaAlgNotApproved | Rule::AlgTransition => use_of().is_some(),
            Rule::WeakGroupsOffered => use_of().is_some_and(|u| {
                key_establishment(u) && matches!(context, Some(UsageContext::Tls | UsageContext::Ipsec))
            }),
            Rule::CertAlgNotApproved | Rule::RootBaseBelow3kP384 => use_of().is_some_and(|u| {
                let joined = text_param(u, "cert-sha256")
                    .and_then(|hex| self.index.certs.get(&(fact.file.clone(), hex.to_owned())));
                joined.is_some_and(|cert| {
                    rule == Rule::CertAlgNotApproved
                        || (cert.root && text_param(u, "cert-field") == Some("subject-public-key"))
                })
            }),
            Rule::HybridNotRfc10024 => use_of().is_some_and(|u| {
                key_establishment(u)
                    && context == Some(&UsageContext::Tls)
                    && u.algorithm
                        .value
                        .as_ref()
                        .is_some_and(|a| a.info().family == "hybrid-kem")
            }),
            Rule::TrustAnchorStale => matches!(&fact.payload, Payload::Certificate(c) if is_ca(c)),
            Rule::TlsVersionBelow13 => matches!(
                &fact.payload,
                Payload::ProtocolSetting(s) if s.protocol == UsageContext::Tls
                    && matches!(s.setting, Setting::Versions | Setting::MinVersion | Setting::MaxVersion)
            ),
            Rule::TlsPqOff => false,
        }
    }

    /// A record that lists what is not approved: applying is the violation.
    fn flag(&mut self, record: &PackRecord, rule: Rule, fact: &Fact, m: Match, joined: Vec<Ev>) {
        let why = match m {
            Match::No => return,
            Match::Yes => None,
            Match::UnknownSize => Some(Unsure::KeySize),
            Match::Generic => Some(Unsure::Generic),
        };
        self.emit(record, rule, Verdict::Violation, Ev::of(fact), joined, why);
    }

    /// `tls-pq-off`: each TLS group list, judged on its own (§3).
    fn groups(&mut self, record: &PackRecord) {
        let index = self.index;
        for (list, groups) in &index.groups {
            let a = &record.applies_to;
            let mut listed: Vec<&Group> = groups
                .iter()
                .filter(|g| {
                    (a.algorithms.is_empty() || a.algorithms.contains(&g.algorithm))
                        && (a.roles.is_empty() || a.roles.contains(&Role::KeyEstablishment))
                        && (a.contexts.is_empty() || a.contexts.contains(&UsageContext::Tls))
                })
                .collect();
            listed.sort_by(|x, y| {
                (x.tuple, x.position.unwrap_or(u64::MAX), x.ev.span.start, x.ev.id).cmp(&(
                    y.tuple,
                    y.position.unwrap_or(u64::MAX),
                    y.ev.span.start,
                    y.ev.id,
                ))
            });
            let Some(first) = listed.first() else { continue };
            let open = index.open.get(list);
            let unsure = open.map(|_| Unsure::OpenList);
            // OpenSSL walks the server's tuples in order. In the first tuple
            // that shares a group with the client, a key share the client
            // already sent wins, by the client's order or, with server
            // preference, the server's; only without one does the server ask
            // for a group of that tuple again (HelloRetryRequest).
            // `ssl/statem/extensions_srvr.c` 886-990 at fc9cc24 (Q-E32). So
            // a client that supports post-quantum always gets it only when
            // the first tuple holds quantum-safe groups alone (ADR-0009 §3).
            let head_tuple = listed
                .iter()
                .map(|g| g.tuple)
                .chain(open.into_iter().flat_map(|o| o.tuples.iter().copied()))
                .min()
                .unwrap_or(1);
            let in_head: Vec<&Group> = listed.iter().filter(|g| g.tuple == head_tuple).copied().collect();
            let head_open = open.is_some_and(|o| o.tuples.contains(&head_tuple));
            let head_has = |s: Strength| in_head.iter().any(|g| g.strength == s);
            let head_closed = !head_open && !in_head.is_empty() && !head_has(Strength::Classical);
            // Only a known first place is preferred, and only when no member
            // this build cannot name comes before it.
            let preferred = first
                .position
                .is_some_and(|p| open.and_then(|o| o.first_unknown).is_none_or(|u| p < u));
            // A generic id is post-quantum with its parameter set unknown:
            // never compliant (ADR-0008), never "off" either.
            let find = |s: Strength| listed.iter().find(|g| g.strength == s).copied();
            let (verdict, main, why) = if head_closed && !head_has(Strength::Generic) {
                (Verdict::Compliant, in_head.first().copied().unwrap_or(*first), None)
            } else if head_closed {
                let g = in_head.iter().find(|g| g.strength == Strength::Generic).copied();
                (Verdict::Advertised, g.unwrap_or(*first), Some(Unsure::Generic))
            } else if preferred && first.strength == Strength::Generic {
                (Verdict::Advertised, *first, Some(Unsure::Generic))
            } else if find(Strength::QuantumSafe).is_some() {
                // One is offered, so never "off". Only the first tuple could
                // make it "on": an open member of a later one changes nothing,
                // nor does one after a classical group known to come first.
                let why = match first.strength {
                    Strength::QuantumSafe if preferred && first.tuple == head_tuple => {
                        Some(if head_open { Unsure::OpenList } else { Unsure::Library })
                    }
                    Strength::Classical if preferred && first.tuple == head_tuple => None,
                    Strength::QuantumSafe | Strength::Generic | Strength::Classical => {
                        head_open.then_some(Unsure::OpenList)
                    }
                };
                (Verdict::Advertised, *first, why)
            } else if let Some(g) = find(Strength::Generic) {
                (Verdict::Advertised, g, Some(Unsure::Generic))
            } else {
                (Verdict::Violation, *first, unsure)
            };
            let others = listed
                .iter()
                .filter(|g| g.ev.id != main.ev.id)
                .map(|g| g.ev.clone())
                .collect();
            self.emit(record, Rule::TlsPqOff, verdict, main.ev.clone(), others, why);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Strength;
    use fx_core::{ALGORITHMS, AlgorithmId, Role};

    /// Each registry id that establishes keys and resists Shor's algorithm is
    /// classified on purpose: a new one fails here until someone decides
    /// what `tls-pq-off` makes of it (ADR-0009 §3).
    #[test]
    fn every_post_quantum_key_establishment_id_is_classified() {
        let got: Vec<(&str, Strength)> = ALGORITHMS
            .iter()
            .filter(|a| a.roles.contains(&Role::KeyEstablishment) && !a.shor_vulnerable)
            .map(|a| (a.id, Strength::of(&AlgorithmId::new(a.id).expect("a registry id"))))
            .collect();
        let want = [
            ("ml-kem", Strength::Generic),
            ("ml-kem-1024", Strength::QuantumSafe),
            ("ml-kem-512", Strength::QuantumSafe),
            ("ml-kem-768", Strength::QuantumSafe),
            ("mlkem1024nistp384-sha384", Strength::QuantumSafe),
            ("mlkem768nistp256-sha256", Strength::QuantumSafe),
            ("mlkem768x25519-sha256", Strength::QuantumSafe),
            ("secp256r1mlkem768", Strength::QuantumSafe),
            ("secp384r1mlkem1024", Strength::QuantumSafe),
            ("x25519kyber768draft00", Strength::Classical),
            ("x25519mlkem768", Strength::QuantumSafe),
        ];
        assert_eq!(got, want);
    }
}
