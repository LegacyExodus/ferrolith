//! Ferrolith's command line (QUEUE A-11, PLAN §10.1): `fx scan`, `verify`,
//! `explain`, `rules`, `packs` and `schema`. This library holds what the
//! `fx` binary does, so tests call it without spawning a process.
//!
//! **`scan`** runs the engine end to end on one directory, the same path the
//! corpus assessment takes (A-32): intake, the pipeline with every shipped
//! extractor, `fx-assess` with the built-in packs, then the reports. It
//! writes, into an output folder outside the scanned tree:
//! - `facts.ndjson` and `skipped.ndjson` (the pipeline);
//! - `findings.ndjson`, `findings.json` (ADR-0010), `inventory.csv`, the
//!   CycloneDX 1.7 CBOM `cbom.cdx.json` and the SARIF 2.1.0 `results.sarif`
//!   (`fx-report`);
//! - `manifest.json`: the engine and pack versions, the pack digests, the
//!   extractors, the budgets, a digest of every file read, the counts, each
//!   output's size and SHA-256, and the **report digest**.
//!
//! **The report digest** (ADR-0003) is the SHA-256 of the manifest's
//! `digested` object, written as compact JSON with sorted keys. It covers
//! the inputs and everything that decides the outputs, and nothing that does not: the
//! `environment` object (thread count, operating system) sits outside it,
//! since resources change speed only (D9). The same inputs, engine and packs
//! give the same digest on any OS and thread count.
//!
//! **`verify`** re-reads a scan's output folder: each output's size and
//! SHA-256 against the manifest, and the report digest against the
//! manifest's `digested` object. Given the digest recorded at scan time
//! (`--expect`), it also proves the folder is that scan's.

use fx_assess::{Assessment, assess, rule_summary};
use fx_core::{Compliance, Date, Digest256, Extractor, Fact, Limits, PackRecord, PathClass};
use fx_intake::{Config, open_regular, plan_with_threads};
use fx_packs::Pack;
use fx_pipeline::{FACTS_FILE, Options, PipelineError, SKIPPED_FILE, Summary, run_with_progress};
use fx_report::{SarifRule, write_cbom, write_findings_json, write_findings_ndjson, write_inventory_csv, write_sarif};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write as _};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub mod ui;

/// The engine's budgets: intake's 4 MiB file cap, as the corpus run uses.
pub const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

/// Findings written by `scan`, one per line.
pub const FINDINGS_FILE: &str = "findings.ndjson";
/// The findings document written by `scan` (ADR-0010).
pub const FINDINGS_JSON_FILE: &str = "findings.json";
/// The inventory written by `scan`.
pub const INVENTORY_FILE: &str = "inventory.csv";
/// The CycloneDX 1.7 CBOM written by `scan` (A-09).
pub const CBOM_FILE: &str = "cbom.cdx.json";
/// The SARIF 2.1.0 log written by `scan` (A-09).
pub const SARIF_FILE: &str = "results.sarif";
/// The manifest written by `scan`.
pub const MANIFEST_FILE: &str = "manifest.json";

/// Every extractor this build ships, in a fixed order.
pub fn extractors() -> Vec<&'static dyn Extractor> {
    fx_deps::EXTRACTORS
        .iter()
        .chain(fx_config::EXTRACTORS)
        .chain(fx_x509::EXTRACTORS)
        .chain(fx_lang_js::EXTRACTORS)
        .chain(fx_lang_tree::EXTRACTORS)
        .copied()
        .collect()
}

/// What a scan needs besides the two folders.
#[derive(Clone, Debug)]
pub struct ScanOptions {
    /// Worker threads; speed only (D9).
    pub threads: NonZeroUsize,
    /// The day the packs' dates are judged on. Always given, never the clock
    /// (D6): the same scan on another day gives the same digest.
    pub as_of: Date,
}

/// A built-in requirement pack, as `fx packs` and the manifest name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackInfo {
    /// Its id.
    pub id: String,
    /// Its version.
    pub version: String,
    /// Whether every record has a named reviewer.
    pub reviewed: bool,
    /// Its records.
    pub records: u64,
    /// Its digest (D11), lowercase hex.
    pub digest: String,
}

impl PackInfo {
    fn json(&self) -> Value {
        json!({ "id": self.id, "version": self.version, "digest": self.digest, "reviewed": self.reviewed })
    }

    fn of(p: &Pack) -> Self {
        Self {
            id: p.id().to_owned(),
            version: p.version().as_str().to_owned(),
            reviewed: p.is_reviewed(),
            records: u64::try_from(p.records().len()).unwrap_or(u64::MAX),
            digest: p.digest().to_hex(),
        }
    }
}

/// The built-in packs, in their fixed order.
pub fn packs() -> Result<Vec<PackInfo>, CliError> {
    Ok(fx_packs::builtin()
        .map_err(|e| run_err("packs")(&e))?
        .iter()
        .map(PackInfo::of)
        .collect())
}

/// A rule, and the pack clauses it tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleInfo {
    /// The rule id.
    pub rule: String,
    /// Clause ids, sorted.
    pub clauses: Vec<String>,
    /// Whether this build runs it (`fx_assess::IMPLEMENTED`).
    pub implemented: bool,
    /// The queue item it waits on, when it does not run (`fx_assess::WAITING`).
    pub waiting_on: Option<String>,
}

/// Every rule the built-in packs test, sorted, with its clauses.
pub fn rules() -> Result<Vec<RuleInfo>, CliError> {
    let packs = fx_packs::builtin().map_err(|e| run_err("packs")(&e))?;
    let mut by_rule: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in packs.iter().flat_map(Pack::records) {
        for t in &r.tests {
            by_rule
                .entry(t.as_str().to_owned())
                .or_default()
                .insert(r.id.as_str().to_owned());
        }
    }
    Ok(by_rule
        .into_iter()
        .map(|(rule, clauses)| RuleInfo {
            implemented: fx_assess::IMPLEMENTED.contains(&rule.as_str()),
            waiting_on: fx_assess::WAITING
                .iter()
                .find(|(r, _)| *r == rule)
                .map(|(_, item)| (*item).to_owned()),
            clauses: clauses.into_iter().collect(),
            rule,
        })
        .collect())
}

/// Live counts another thread can read while a scan runs: display only,
/// never part of an output.
#[derive(Debug, Default)]
pub struct Progress {
    /// Files the plan lists; set once planning is done.
    pub planned: AtomicU64,
    /// Files finished, read or skipped.
    pub done: AtomicU64,
}

/// What a scan produced.
#[derive(Debug)]
pub struct Scan {
    /// The assessment: findings and counts.
    pub assessment: Assessment,
    /// The pipeline's counts and inputs digest.
    pub summary: Summary,
    /// The packs judged against.
    pub packs: Vec<PackInfo>,
    /// The day judged on.
    pub as_of: Date,
    /// The report digest, lowercase hex.
    pub report_digest: String,
}

impl Scan {
    /// Non-compliant findings in production paths (R5: test code apart).
    pub fn non_compliant_in_production(&self) -> u64 {
        let n = self
            .assessment
            .findings
            .iter()
            .filter(|f| f.compliance == Compliance::NonCompliant && f.path_class == PathClass::Prod)
            .count();
        u64::try_from(n).unwrap_or(u64::MAX)
    }
}

/// Why a command failed.
#[derive(Debug)]
pub enum CliError {
    /// The folder to scan is missing or is not a folder.
    InputFolder(String),
    /// The output folder is inside the scanned tree, or is a symbolic link.
    OutputFolder(String),
    /// An output of an earlier scan is in the output folder; outputs are
    /// never overwritten.
    Exists(String),
    /// Reading, running or writing failed.
    Run(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputFolder(m) => write!(f, "folder to scan: {m}"),
            Self::OutputFolder(m) => write!(f, "output folder: {m}"),
            Self::Exists(m) => write!(f, "{m} already exists"),
            Self::Run(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CliError {}

impl CliError {
    /// A stable name for the kind of failure, for `--format json`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::InputFolder(_) => "input-folder",
            Self::OutputFolder(_) => "output-folder",
            Self::Exists(_) => "exists",
            Self::Run(_) => "run",
        }
    }
}

fn run_err(what: &str) -> impl Fn(&dyn fmt::Display) -> CliError + '_ {
    move |e| CliError::Run(format!("{what}: {e}"))
}

/// The folder to scan must exist and be a folder: checked before the output
/// folder is created (audit GA-30).
fn check_input(root: &Path) -> Result<PathBuf, CliError> {
    let bad = |m: String| CliError::InputFolder(m);
    match std::fs::metadata(root) {
        Ok(m) if m.is_dir() => root.canonicalize().map_err(|e| bad(format!("{}: {e}", root.display()))),
        Ok(_) => Err(bad(format!("{} is not a folder", root.display()))),
        Err(e) => Err(bad(format!("{}: {e}", root.display()))),
    }
}

/// `a` is `b` or lies under it, by file identity (device and inode), so a
/// case-insensitive mount cannot hide it (audit GA-05). Windows paths from
/// `canonicalize` carry the case stored on disk, so a path test suffices there.
#[cfg(unix)]
fn within(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(b) = std::fs::metadata(b) else { return false };
    a.ancestors()
        .any(|p| std::fs::metadata(p).is_ok_and(|m| m.dev() == b.dev() && m.ino() == b.ino()))
}

#[cfg(not(unix))]
fn within(_: &Path, _: &Path) -> bool {
    false
}

/// The output folder must not be a symbolic link and must lie outside the
/// scanned tree (ARCHITECTURE §2), so a scan never reads its own outputs.
/// Checked before anything is created; then the folder is created if missing.
/// A link above the output folder is followed, and where it leads is checked.
fn check_output(root: &Path, out: &Path) -> Result<PathBuf, CliError> {
    let bad = |m: String| CliError::OutputFolder(m);
    // Without trailing separators: `link/` names the link's target, so the
    // test below would follow it (audit GA-05).
    let out: PathBuf = out.components().collect();
    let out = out.as_path();
    if std::fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(bad(format!("{} is a symbolic link", out.display())));
    }
    // The nearest folder of `out` that exists, made canonical, plus the rest.
    let absolute = if out.is_absolute() {
        out.to_path_buf()
    } else {
        std::env::current_dir().map_err(|e| bad(e.to_string()))?.join(out)
    };
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    while !existing.exists() {
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            return Err(bad(format!("{} has no existing parent", out.display())));
        };
        rest.push(name.to_owned());
        existing = parent;
    }
    let base = existing
        .canonicalize()
        .map_err(|e| bad(format!("{}: {e}", existing.display())))?;
    let mut resolved = base.clone();
    resolved.extend(rest.iter().rev());
    if resolved.starts_with(root) || within(&base, root) {
        return Err(bad(format!(
            "{} is inside the scanned tree {}",
            resolved.display(),
            root.display()
        )));
    }
    std::fs::create_dir_all(&resolved).map_err(|e| bad(format!("{}: {e}", resolved.display())))?;
    Ok(resolved)
}

/// The facts of a run, read strictly and checked one by one.
fn facts(path: &Path) -> impl Iterator<Item = Result<Fact, Box<dyn std::error::Error + Send + Sync>>> + use<> {
    let file = File::open(path);
    let lines = file.map(|f| BufReader::new(f).lines());
    let (ok, err) = match lines {
        Ok(l) => (Some(l), None),
        Err(e) => (None, Some(e)),
    };
    err.into_iter()
        .map(|e| Err(e.into()))
        .chain(ok.into_iter().flatten().map(|line| {
            let fact: Fact = serde_json::from_str(&line?)?;
            fact.check()?;
            Ok(fact)
        }))
}

/// The output folder twice: `real`, resolved, for file operations, and
/// `shown`, as the user named it, for messages (never Windows' `\\?\` form).
struct OutDir<'a> {
    real: PathBuf,
    shown: &'a Path,
}

impl OutDir<'_> {
    fn exists(&self, name: &str) -> CliError {
        CliError::Exists(self.shown.join(name).display().to_string())
    }

    /// Creates `name`, which must not exist yet: never follows or replaces
    /// anything already there.
    fn create(&self, name: &str) -> Result<File, CliError> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.real.join(name))
            .map_err(|e| {
                if e.kind() == ErrorKind::AlreadyExists {
                    self.exists(name)
                } else {
                    run_err("create")(&format!("{}: {e}", self.shown.join(name).display()))
                }
            })
    }
}

/// An output's size and SHA-256, streamed: memory stays one buffer however
/// large the file (ADR-0002).
fn hex_sha(path: &Path) -> Result<(u64, String), CliError> {
    use sha2::{Digest as _, Sha256};
    let (mut file, _) = open_regular(path).map_err(|e| run_err("read back")(&e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1 << 16];
    let mut bytes: u64 = 0;
    loop {
        let n = std::io::Read::read(&mut file, &mut buf).map_err(|e| run_err("read back")(&e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        bytes = bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((bytes, Digest256::from_bytes(digest).to_hex()))
}

/// Scans `root` into `out` (see the crate docs).
pub fn scan(root: &Path, out: &Path, opts: &ScanOptions) -> Result<Scan, CliError> {
    scan_with_progress(root, out, opts, &Progress::default())
}

/// As [`scan`], updating `progress` as it goes.
pub fn scan_with_progress(root: &Path, out: &Path, opts: &ScanOptions, progress: &Progress) -> Result<Scan, CliError> {
    let root_real = check_input(root)?;
    let dir = OutDir {
        real: check_output(&root_real, out)?,
        shown: out,
    };
    let out = &dir.real;
    // Every output is created new (create_new below); checking first means a
    // folder holding an earlier scan is refused before any work starts.
    for name in [
        FACTS_FILE,
        SKIPPED_FILE,
        FINDINGS_FILE,
        FINDINGS_JSON_FILE,
        INVENTORY_FILE,
        CBOM_FILE,
        SARIF_FILE,
        MANIFEST_FILE,
    ] {
        if std::fs::symlink_metadata(out.join(name)).is_ok() {
            return Err(dir.exists(name));
        }
    }
    let packs = fx_packs::builtin().map_err(|e| run_err("packs")(&e))?;
    let extractors = extractors();
    let p = plan_with_threads(root, &Config::default(), opts.threads).map_err(|e| run_err("intake")(&e))?;
    progress
        .planned
        .store(u64::try_from(p.files().len()).unwrap_or(u64::MAX), Ordering::Relaxed);
    let options = Options::new(opts.threads, LIMITS);
    let summary = run_with_progress(&p, &extractors, &options, out, &progress.done).map_err(|e| {
        if let PipelineError::Output { path, error } = &e
            && error.kind() == ErrorKind::AlreadyExists
        {
            dir.exists(
                &path
                    .file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            )
        } else {
            run_err("pipeline")(&e)
        }
    })?;
    let facts_path = out.join(FACTS_FILE);
    let assessment = assess(|| facts(&facts_path), &packs, &opts.as_of).map_err(|e| run_err("assess")(&e))?;
    let create = |name: &str| dir.create(name).map(BufWriter::new);
    write_findings_ndjson(create(FINDINGS_FILE)?, &assessment.findings).map_err(|e| run_err(FINDINGS_FILE)(&e))?;
    let head = assessment
        .document_head(&packs, &opts.as_of)
        .map_err(|e| run_err(FINDINGS_JSON_FILE)(&e))?;
    write_findings_json(create(FINDINGS_JSON_FILE)?, &head, &assessment.findings)
        .map_err(|e| run_err(FINDINGS_JSON_FILE)(&e))?;
    let inventory = write_inventory_csv(create(INVENTORY_FILE)?, facts(&facts_path), &assessment.findings)
        .map_err(|e| run_err(INVENTORY_FILE)(&e))?;
    let engine = env!("CARGO_PKG_VERSION");
    let cbom = write_cbom(create(CBOM_FILE)?, engine, facts(&facts_path)).map_err(|e| run_err(CBOM_FILE)(&e))?;
    let summaries: Vec<(&str, &str)> = assessment
        .counts
        .judged
        .keys()
        .map(|r| (r.as_str(), rule_summary(r.as_str()).unwrap_or(r.as_str())))
        .collect();
    let rules: Vec<SarifRule<'_>> = summaries
        .iter()
        .map(|&(id, summary)| SarifRule { id, summary })
        .collect();
    let clauses: Vec<PackRecord> = packs.iter().flat_map(|p| p.records()).cloned().collect();
    write_sarif(create(SARIF_FILE)?, engine, &rules, &clauses, &assessment.findings)
        .map_err(|e| run_err(SARIF_FILE)(&e))?;

    let mut outputs = Vec::new();
    for name in OUTPUTS {
        let (bytes, sha) = hex_sha(&out.join(name))?;
        outputs.push(json!({ "file": name, "bytes": bytes, "sha256": sha }));
    }
    let c = &assessment.counts;
    let digested = json!({
        "engine": { "name": "ferrolith", "version": env!("CARGO_PKG_VERSION") },
        "as_of": opts.as_of.as_str(),
        // The files read: `fx_pipeline::Summary::inputs`.
        "inputs": { "files_read": summary.read, "sha256": summary.inputs.to_hex() },
        "packs": packs.iter().map(|p| PackInfo::of(p).json()).collect::<Vec<_>>(),
        "extractors": extractors
            .iter()
            .map(|x| json!({ "id": x.id().as_str(), "version": x.version() }))
            .collect::<Vec<_>>(),
        "limits": { "max_bytes": LIMITS.max_bytes, "max_depth": LIMITS.max_depth, "max_nodes": LIMITS.max_nodes },
        "counts": {
            "files_planned": summary.planned,
            "files_read": summary.read,
            "facts": summary.facts,
            "skipped": summary.skipped,
            "findings": assessment.findings.len(),
            "inventory_rows": inventory.rows(),
            "cbom_components": cbom.algorithms + cbom.certificates + cbom.keys + cbom.protocols + cbom.libraries,
            "unresolved_algorithms": c.unresolved_algorithms,
            "unknown_key_size": c.unknown_key_size,
            "generic_ids": c.generic_ids,
            "open_group_lists": c.open_group_lists,
        },
        "outputs": outputs,
    });
    // serde_json's map is a BTreeMap (no `preserve_order`), so keys are sorted.
    let canonical = serde_json::to_string(&digested).map_err(|e| run_err("manifest")(&e))?;
    let report_digest = Digest256::of(canonical.as_bytes()).to_hex();
    let manifest = json!({
        "manifest_version": MANIFEST_VERSION,
        "digested": digested,
        "report_digest": report_digest,
        "environment": { "threads": opts.threads.get(), "os": std::env::consts::OS },
    });
    // Written last: a folder without manifest.json holds an incomplete scan.
    let mut text = serde_json::to_string_pretty(&manifest).map_err(|e| run_err("manifest")(&e))?;
    text.push('\n');
    dir.create(MANIFEST_FILE)?
        .write_all(text.as_bytes())
        .map_err(|e| run_err(MANIFEST_FILE)(&e))?;
    Ok(Scan {
        assessment,
        summary,
        packs: packs.iter().map(PackInfo::of).collect(),
        as_of: opts.as_of.clone(),
        report_digest,
    })
}

/// What `verify` found.
#[derive(Debug, Default)]
pub struct Verification {
    /// Outputs checked.
    pub outputs: u64,
    /// The report digest the folder's contents give.
    pub report_digest: String,
    /// Each mismatch, in words; empty when the folder is intact.
    pub problems: Vec<String>,
}

/// The manifest is small; a larger file is not one `scan` wrote.
const MANIFEST_MAX: u64 = 16 << 20;
/// The keys `scan` writes, sorted: at the top of the manifest, and in
/// `digested`.
const MANIFEST_KEYS: [&str; 4] = ["digested", "environment", "manifest_version", "report_digest"];
const DIGESTED_KEYS: [&str; 8] = [
    "as_of",
    "counts",
    "engine",
    "extractors",
    "inputs",
    "limits",
    "outputs",
    "packs",
];
/// The only files a manifest may list: a tampered manifest cannot make
/// `verify` read anything outside the folder.
const OUTPUTS: [&str; 7] = [
    FACTS_FILE,
    SKIPPED_FILE,
    FINDINGS_FILE,
    FINDINGS_JSON_FILE,
    INVENTORY_FILE,
    CBOM_FILE,
    SARIF_FILE,
];
/// 3 since the CBOM and SARIF (A-09), 2 since `findings.json` (ADR-0010):
/// an older manifest lists fewer outputs, and is refused rather than misread.
const MANIFEST_VERSION: u64 = 3;

/// Re-reads the output folder `out` of a scan (see the crate docs).
/// `expect`, if given, is the report digest recorded when the scan ran.
pub fn verify(out: &Path, expect: Option<&str>) -> Result<Verification, CliError> {
    let manifest_path = out.join(MANIFEST_FILE);
    // A regular file, never through a link, and its size checked before it
    // is decoded (audit GA-03, GA-35).
    let (file, _) = open_regular(&manifest_path)
        .map_err(|e| run_err(MANIFEST_FILE)(&format!("{}: {e}", manifest_path.display())))?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, MANIFEST_MAX + 1), &mut bytes)
        .map_err(|e| run_err(MANIFEST_FILE)(&e))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MANIFEST_MAX {
        return Err(run_err(MANIFEST_FILE)(&"larger than 16 MiB: not a manifest fx wrote"));
    }
    let text = String::from_utf8(bytes).map_err(|e| run_err(MANIFEST_FILE)(&e))?;
    let manifest: Value = serde_json::from_str(&text).map_err(|e| run_err(MANIFEST_FILE)(&e))?;
    if manifest["manifest_version"] != json!(MANIFEST_VERSION) {
        return Err(run_err(MANIFEST_FILE)(&format!(
            "manifest_version is {}, not {MANIFEST_VERSION}: written by another fx version",
            manifest["manifest_version"]
        )));
    }
    let digested = &manifest["digested"];
    let canonical = serde_json::to_string(digested).map_err(|e| run_err(MANIFEST_FILE)(&e))?;
    let mut v = Verification {
        report_digest: Digest256::of(canonical.as_bytes()).to_hex(),
        ..Verification::default()
    };
    // Only the form `scan` writes, each key once: serde_json keeps the last
    // of a repeated key, other readers the first, so a repeated key could
    // show them a manifest this check never saw (audit GA-04).
    let mut again = serde_json::to_string_pretty(&manifest).map_err(|e| run_err(MANIFEST_FILE)(&e))?;
    again.push('\n');
    if again != text {
        v.problems.push(format!(
            "{MANIFEST_FILE}: not in the form fx writes (a repeated key, or edited)"
        ));
    }
    for (what, value, want) in [
        (MANIFEST_FILE, &manifest, &MANIFEST_KEYS[..]),
        ("digested", digested, &DIGESTED_KEYS[..]),
    ] {
        let have: BTreeSet<&str> = value
            .as_object()
            .map(|o| o.keys().map(String::as_str).collect())
            .unwrap_or_default();
        if have != want.iter().copied().collect() {
            v.problems
                .push(format!("{what}: holds the keys {have:?}, not {want:?}"));
        }
    }
    if manifest["report_digest"].as_str() != Some(v.report_digest.as_str()) {
        v.problems.push(format!(
            "report digest: the manifest says {}, its contents give {}",
            manifest["report_digest"], v.report_digest
        ));
    }
    if let Some(want) = expect
        && !want.eq_ignore_ascii_case(&v.report_digest)
    {
        v.problems.push(format!(
            "report digest: expected {want}, the folder gives {}",
            v.report_digest
        ));
    }
    let listed = digested["outputs"].as_array().map_or(&[][..], Vec::as_slice);
    for name in OUTPUTS {
        let Some(entry) = listed.iter().find(|o| o["file"] == json!(name)) else {
            v.problems.push(format!("{name}: not listed in the manifest"));
            continue;
        };
        v.outputs = v.outputs.saturating_add(1);
        match hex_sha(&out.join(name)) {
            Ok((bytes, sha)) => {
                if entry["sha256"].as_str() != Some(sha.as_str()) || entry["bytes"] != json!(bytes) {
                    v.problems
                        .push(format!("{name}: changed since the scan (SHA-256 {sha}, {bytes} bytes)"));
                }
            }
            Err(e) => v.problems.push(format!("{name}: {e}")),
        }
    }
    if listed.len() != OUTPUTS.len() {
        v.problems.push(format!(
            "the manifest lists {} outputs, not {}",
            listed.len(),
            OUTPUTS.len()
        ));
    }
    Ok(v)
}

/// The result of a scan as one JSON document, for agents and CI
/// (`--format json`). No wall time, so the same scan gives the same text.
pub fn summary_json(s: &Scan, root: &Path, out: &Path, fail_on_non_compliant: bool) -> Value {
    let mut by_rule: BTreeMap<&str, [u64; 4]> = BTreeMap::new();
    let mut all = [0_u64; 4];
    for f in &s.assessment.findings {
        let i = match f.compliance {
            Compliance::NonCompliant => 0,
            Compliance::Interim => 1,
            Compliance::Compliant => 2,
            Compliance::NotApplicable => 3,
        };
        all[i] = all[i].saturating_add(1);
        let r = by_rule.entry(f.rule.as_str()).or_default();
        r[i] = r[i].saturating_add(1);
    }
    let counts =
        |c: &[u64; 4]| json!({ "non_compliant": c[0], "interim": c[1], "compliant": c[2], "not_applicable": c[3] });
    let prod = s.non_compliant_in_production();
    json!({
        "summary_version": 1,
        "target": root.display().to_string(),
        "output": out.display().to_string(),
        "as_of": s.as_of.as_str(),
        "report_digest": s.report_digest,
        "packs": s.packs.iter().map(PackInfo::json).collect::<Vec<_>>(),
        "files": {
            "planned": s.summary.planned,
            "read": s.summary.read,
            "not_read": s.summary.ledger.skipped,
            "read_in_part": s.summary.ledger.partial,
            "notices": s.summary.ledger.notices,
            "contract_violations": s.summary.ledger.contract_violations,
        },
        "facts": s.assessment.counts.facts,
        "unresolved_algorithms": s.assessment.counts.unresolved_algorithms,
        "findings": counts(&all),
        "rules": by_rule.iter().map(|(rule, c)| { let mut o = counts(c); o["rule"] = json!(rule); o }).collect::<Vec<_>>(),
        "policy": {
            "fail_on": if fail_on_non_compliant { "non-compliant" } else { "none" },
            "non_compliant_in_production": prod,
            "failed": fail_on_non_compliant && prod > 0,
        },
    })
}

/// `fx explain <id>`: the pack records a rule tests, or the record with
/// that clause id, as pretty JSON. The text is the pack's own (ADR-0005), so
/// nothing here is written by hand or by a model. `None` when no record
/// matches.
pub fn explain(id: &str) -> Result<Option<String>, CliError> {
    let packs = fx_packs::builtin().map_err(|e| run_err("packs")(&e))?;
    let records: Vec<&PackRecord> = packs
        .iter()
        .flat_map(Pack::records)
        .filter(|r| r.id.as_str() == id || r.tests.iter().any(|t| t.as_str() == id))
        .collect();
    if records.is_empty() {
        return Ok(None);
    }
    let mut text = serde_json::to_string_pretty(&records).map_err(|e| run_err("explain")(&e))?;
    text.push('\n');
    Ok(Some(text))
}

/// `fx schema`: the JSON Schema bundle every record follows (ADR-0007).
pub fn schema() -> &'static str {
    fx_core::schema::BUNDLE
}

#[cfg(all(test, unix))]
mod tests {
    use super::within;

    /// `within` compares identities, not spellings: a folder reached by
    /// another path (here through a link; on a case-insensitive mount, in
    /// another case) is the same folder.
    #[test]
    fn within_compares_identities_not_spellings() {
        let t = std::env::temp_dir().join(format!("fx-cli-within-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        std::fs::create_dir_all(t.join("root").join("sub")).expect("create");
        std::fs::create_dir_all(t.join("other")).expect("create");
        std::os::unix::fs::symlink(t.join("root"), t.join("alias")).expect("link");
        assert!(within(&t.join("alias").join("sub"), &t.join("root")));
        assert!(within(&t.join("root"), &t.join("root")));
        assert!(
            !within(&t.join("other"), &t.join("root")),
            "same device, another folder"
        );
        assert!(!within(&t, &t.join("root")), "a parent is not inside");
        let _ = std::fs::remove_dir_all(t);
    }
}
