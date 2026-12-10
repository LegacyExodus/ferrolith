//! Ferrolith's command line (QUEUE A-11, PLAN §10.1): `fx scan`, `fx explain`
//! and `fx schema`. This library holds what the `fx` binary does, so tests
//! call it without spawning a process.
//!
//! **`scan`** runs the engine end to end on one directory, the same path the
//! corpus assessment takes (A-32): intake, the pipeline with every shipped
//! extractor, `fx-assess` with the built-in packs, then the reports. It
//! writes, into an output folder outside the scanned tree:
//! - `facts.ndjson` and `skipped.ndjson` (the pipeline);
//! - `findings.ndjson` and `inventory.csv` (`fx-report`);
//! - `manifest.json`: the engine and pack versions, the pack digests, the
//!   extractors, the budgets, the counts, each output's size and SHA-256, and
//!   the **report digest**.
//!
//! **The report digest** (ADR-0003) is the SHA-256 of the manifest's
//! `digested` object, written as compact JSON with sorted keys. It covers
//! everything that decides the outputs and nothing that does not: the
//! `environment` object (thread count, operating system) sits outside it,
//! since resources change speed only (D9). The same inputs, engine and packs
//! give the same digest on any OS and thread count.

use fx_assess::{Assessment, assess};
use fx_core::{Compliance, Date, Digest256, Extractor, Fact, Limits, PathClass, sha256};
use fx_intake::{Config, plan};
use fx_packs::Pack;
use fx_pipeline::{FACTS_FILE, Options, SKIPPED_FILE, run};
use fx_report::{write_findings_ndjson, write_inventory_csv};
use serde_json::{Value, json};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

/// The engine's budgets: intake's 4 MiB file cap, as the corpus run uses.
pub const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

/// Findings written by `scan`.
pub const FINDINGS_FILE: &str = "findings.ndjson";
/// The inventory written by `scan`.
pub const INVENTORY_FILE: &str = "inventory.csv";
/// The manifest written by `scan`.
pub const MANIFEST_FILE: &str = "manifest.json";

/// Every extractor this build ships, in a fixed order.
pub fn extractors() -> Vec<&'static dyn Extractor> {
    fx_deps::EXTRACTORS
        .iter()
        .chain(fx_config::EXTRACTORS)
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

/// What a scan produced.
#[derive(Debug)]
pub struct Scan {
    /// The assessment: findings and counts.
    pub assessment: Assessment,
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
    /// The output folder is inside the scanned tree, or is a symbolic link.
    OutputFolder(String),
    /// Reading, running or writing failed.
    Run(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputFolder(m) => write!(f, "output folder: {m}"),
            Self::Run(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CliError {}

fn run_err(what: &str) -> impl Fn(&dyn fmt::Display) -> CliError + '_ {
    move |e| CliError::Run(format!("{what}: {e}"))
}

/// The output folder must not be a symbolic link and must lie outside the
/// scanned tree (ARCHITECTURE §2), so a scan never reads its own outputs.
/// Checked before anything is created; then the folder is created if missing.
fn check_output(root: &Path, out: &Path) -> Result<PathBuf, CliError> {
    let bad = |m: String| CliError::OutputFolder(m);
    if std::fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(bad(format!("{} is a symbolic link", out.display())));
    }
    let root = root
        .canonicalize()
        .map_err(|e| bad(format!("{}: {e}", root.display())))?;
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
    let mut resolved = existing
        .canonicalize()
        .map_err(|e| bad(format!("{}: {e}", existing.display())))?;
    resolved.extend(rest.iter().rev());
    if resolved.starts_with(&root) {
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

fn hex_sha(path: &Path) -> Result<(u64, String), CliError> {
    let bytes = std::fs::read(path).map_err(|e| run_err("read back")(&e))?;
    Ok((u64::try_from(bytes.len()).unwrap_or(u64::MAX), Digest256::from_bytes(sha256(&bytes)).to_hex()))
}

/// Scans `root` into `out` (see the crate docs).
pub fn scan(root: &Path, out: &Path, opts: &ScanOptions) -> Result<Scan, CliError> {
    let out = check_output(root, out)?;
    let packs = fx_packs::builtin().map_err(|e| run_err("packs")(&e))?;
    let extractors = extractors();
    let p = plan(root, &Config::default()).map_err(|e| run_err("intake")(&e))?;
    let summary =
        run(&p, &extractors, &Options::new(opts.threads, LIMITS), &out).map_err(|e| run_err("pipeline")(&e))?;
    let facts_path = out.join(FACTS_FILE);
    let assessment = assess(|| facts(&facts_path), &packs, &opts.as_of).map_err(|e| run_err("assess")(&e))?;
    let create = |name: &str| {
        File::create(out.join(name))
            .map(BufWriter::new)
            .map_err(|e| run_err(name)(&e))
    };
    write_findings_ndjson(create(FINDINGS_FILE)?, &assessment.findings).map_err(|e| run_err(FINDINGS_FILE)(&e))?;
    let inventory = write_inventory_csv(create(INVENTORY_FILE)?, facts(&facts_path), &assessment.findings)
        .map_err(|e| run_err(INVENTORY_FILE)(&e))?;

    let mut outputs = Vec::new();
    for name in [FACTS_FILE, SKIPPED_FILE, FINDINGS_FILE, INVENTORY_FILE] {
        let (bytes, sha) = hex_sha(&out.join(name))?;
        outputs.push(json!({ "file": name, "bytes": bytes, "sha256": sha }));
    }
    let c = &assessment.counts;
    let digested = json!({
        "engine": { "name": "ferrolith", "version": env!("CARGO_PKG_VERSION") },
        "as_of": opts.as_of.as_str(),
        "packs": packs.iter().map(pack_entry).collect::<Vec<_>>(),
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
            "unresolved_algorithms": c.unresolved_algorithms,
            "unknown_key_size": c.unknown_key_size,
            "generic_ids": c.generic_ids,
            "open_group_lists": c.open_group_lists,
        },
        "outputs": outputs,
    });
    // serde_json's map is a BTreeMap (no `preserve_order`), so keys are sorted.
    let canonical = serde_json::to_string(&digested).map_err(|e| run_err("manifest")(&e))?;
    let report_digest = Digest256::from_bytes(sha256(canonical.as_bytes())).to_hex();
    let manifest = json!({
        "manifest_version": 1,
        "digested": digested,
        "report_digest": report_digest,
        "environment": { "threads": opts.threads.get(), "os": std::env::consts::OS },
    });
    let mut text = serde_json::to_string_pretty(&manifest).map_err(|e| run_err("manifest")(&e))?;
    text.push('\n');
    std::fs::write(out.join(MANIFEST_FILE), text).map_err(|e| run_err(MANIFEST_FILE)(&e))?;
    Ok(Scan {
        assessment,
        report_digest,
    })
}

fn pack_entry(p: &Pack) -> Value {
    json!({ "id": p.id(), "version": p.version().as_str(), "digest": p.digest().to_hex(), "reviewed": p.is_reviewed() })
}

/// `fx explain <id>`: the pack records a rule tests, or the record with
/// that clause id, as pretty JSON. The text is the pack's own (ADR-0005), so
/// nothing here is written by hand or by a model. `None` when no record
/// matches.
pub fn explain(id: &str) -> Result<Option<String>, CliError> {
    let packs = fx_packs::builtin().map_err(|e| run_err("packs")(&e))?;
    let records: Vec<&fx_core::PackRecord> = packs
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
