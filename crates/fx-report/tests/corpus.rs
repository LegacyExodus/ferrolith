//! The first assessment on real repositories (QUEUE A-32). Not run in CI.
//!
//! For each repository folder under `FX_CORPUS_ROOT`, in byte order of the
//! names: intake, the pipeline with every merged extractor, `fx-assess` with
//! the built-in packs at the date `FX_AS_OF`, and both reports, written to
//! `FX_CORPUS_OUT/<repository>/`. Then `FX_CORPUS_OUT/summary.md` holds:
//!
//! - per rule, the facts in its scope, counted here from the facts by
//!   ADR-0009 §3's "Judges" column (not by `fx-assess`), and the findings by
//!   verdict;
//! - per rule, the findings by path class (production, vendored, test…),
//!   since only production findings gate (R5);
//! - the assessment's own counters (open group lists, unjoined uses…);
//! - every finding with its path class, for B-06's triage by hand;
//! - the SHA-256 of each repository's reports, so two runs can be compared.
//!
//! ```text
//! FX_CORPUS_ROOT=<corpus> FX_CORPUS_OUT=<empty folder> FX_AS_OF=2026-12-05 \
//!   cargo test -p fx-report --release --test corpus -- --ignored --nocapture
//! ```
//!
//! `FX_CORPUS_THREADS` sets the pipeline's threads (default: every core);
//! `FX_CORPUS_ONLY` runs one repository folder.

use fx_assess::{Counts, assess};
use fx_core::{
    Compliance, Confidence, CryptoUse, Date, Digest256, Extractor, Fact, Finding, FindingsDocument, Limits, ParamName,
    ParamValue, PathClass, Payload, RelPath, Role, RuleId, Setting, UsageContext, sha256,
};
use fx_intake::{Config, plan};
use fx_pipeline::{FACTS_FILE, Options, run};
use fx_report::{
    InventoryCounts, SarifRule, write_cbom, write_findings_json, write_findings_ndjson, write_inventory_csv,
    write_sarif,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

/// The pipeline's defaults: intake's 4 MiB file cap.
const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

/// The rules of ADR-0009 §3 that judge facts today, in the table's order.
const RULES: [&str; 9] = [
    "cnsa-alg-not-approved",
    "weak-groups-offered",
    "cert-alg-not-approved",
    "root-base-below-3k-p384",
    "trust-anchor-stale",
    "tls-version-below-1.3",
    "tls-pq-off",
    "hybrid-not-rfc10024",
    "alg-transition",
];

/// What each rule's denominator counts.
const UNITS: [&str; 9] = [
    "`crypto-use` facts",
    "`crypto-use` in `tls` or `ipsec`, key establishment",
    "`crypto-use` with `cert-sha256`, joined to its file's `certificate`",
    "subject keys of roots (CA and self-signed) in the same file",
    "CA `certificate` facts (OpenSSL `check_ca`, version 1 roots included)",
    "`protocol-setting`: `tls`, `versions`, `min-version` or `max-version`",
    "TLS group lists that name a group",
    "TLS key-establishment `crypto-use` of family `hybrid-kem`",
    "`crypto-use` facts",
];

type Read = Result<Fact, Box<dyn Error + Send + Sync>>;

/// The facts of one run, read strictly and checked one by one.
fn facts(path: &Path) -> impl Iterator<Item = Read> + use<> {
    let file = File::open(path).expect("open facts.ndjson");
    BufReader::new(file).lines().map(|line| -> Read {
        let fact: Fact = serde_json::from_str(&line?)?;
        fact.check()?;
        Ok(fact)
    })
}

fn param<'a>(u: &'a CryptoUse, name: &str) -> Option<&'a ParamValue> {
    u.params
        .get(&ParamName::new(name).expect("a parameter name"))
        .and_then(|r| r.value.as_ref())
}

fn text<'a>(u: &'a CryptoUse, name: &str) -> Option<&'a str> {
    match param(u, name) {
        Some(ParamValue::Text(t)) => Some(t.as_str()),
        Some(ParamValue::Int(_)) | None => None,
    }
}

/// A `crypto-use` whose algorithm is unresolved. No rule can judge it, since
/// an unresolved value matches no record (ADR-0009 §2), and `fx-assess`
/// counts it nowhere; so the summary lists each one (Q-E31: a reviewer sees
/// every one).
struct Unknown {
    file: RelPath,
    line: String,
    symbol: String,
    reason: String,
}

/// Facts in each rule's scope, by ADR-0009 §3's "Judges" column, counted
/// independently of `fx-assess` from the ADR's text; and the uses no rule
/// can judge.
fn scope(path: &Path) -> ([u64; 9], Vec<Unknown>) {
    let mut n = [0_u64; 9];
    let mut unknown = Vec::new();
    // (file, fingerprint) of every certificate, and of every CA and root.
    let mut certs: BTreeSet<(RelPath, String)> = BTreeSet::new();
    let mut roots: BTreeSet<(RelPath, String)> = BTreeSet::new();
    // Certificate uses: (file, fingerprint, is the subject key).
    let mut cert_uses: Vec<(RelPath, String, bool)> = Vec::new();
    // A TLS group list: the file and the span of the facts' first derivation
    // step (the directive), or the fact's own span without one.
    let mut lists: BTreeSet<(RelPath, u64, u64)> = BTreeSet::new();
    for fact in facts(path) {
        let fact = fact.expect("a valid fact");
        let context = fact.context.value;
        match &fact.payload {
            Payload::CryptoUse(u) => {
                n[0] += 1;
                n[8] += 1;
                if u.algorithm.value.is_none() {
                    let Confidence::Unresolved { reason, .. } = &u.algorithm.confidence else {
                        panic!("an unknown algorithm is unresolved (fx-core checks it)");
                    };
                    unknown.push(Unknown {
                        file: fact.file.clone(),
                        line: fact.span.lines.map(|l| l.start.line.to_string()).unwrap_or_default(),
                        symbol: u.symbol.as_ref().map(|s| s.as_str().to_owned()).unwrap_or_default(),
                        reason: reason.as_str().to_owned(),
                    });
                }
                let ke = u.role.value == Some(Role::KeyEstablishment);
                if ke && matches!(context, Some(UsageContext::Tls | UsageContext::Ipsec)) {
                    n[1] += 1;
                }
                if let Some(sha) = text(u, "cert-sha256") {
                    let subject = text(u, "cert-field") == Some("subject-public-key");
                    cert_uses.push((fact.file.clone(), sha.to_owned(), subject));
                }
                if ke
                    && context == Some(UsageContext::Tls)
                    && let Some(algorithm) = &u.algorithm.value
                {
                    let at = fact
                        .derivation
                        .first()
                        .and_then(|s| s.span.as_ref())
                        .unwrap_or(&fact.span);
                    lists.insert((fact.file.clone(), at.start, at.end));
                    if algorithm.info().family == "hybrid-kem" {
                        n[7] += 1;
                    }
                }
            }
            Payload::Certificate(c) => {
                let key = (fact.file.clone(), c.sha256.to_hex());
                // A 1.1 record has no self_signed: self-issued stands in.
                let self_signed = c.self_signed.unwrap_or(c.self_issued);
                // OpenSSL's check_ca without keyUsage: basicConstraints
                // decides; without it, a self-signed version 1 certificate.
                let ca = c
                    .basic_constraints
                    .map_or(c.version == Some(1) && self_signed, |b| b.ca);
                if ca {
                    n[4] += 1;
                    if self_signed {
                        roots.insert(key.clone());
                    }
                }
                certs.insert(key);
            }
            Payload::ProtocolSetting(s) => {
                let judged = match s.setting {
                    Setting::Versions | Setting::MinVersion | Setting::MaxVersion => true,
                    Setting::DisabledVersions | Setting::CipherSelector => false,
                };
                if s.protocol == UsageContext::Tls && judged {
                    n[5] += 1;
                }
            }
            Payload::Dependency(_) => {}
        }
    }
    for (file, sha, subject) in cert_uses {
        let key = (file, sha);
        if certs.contains(&key) {
            n[2] += 1;
            if subject && roots.contains(&key) {
                n[3] += 1;
            }
        }
    }
    n[6] = count(lists.iter());
    (n, unknown)
}

fn count<T>(items: impl Iterator<Item = T>) -> u64 {
    u64::try_from(items.count()).expect("fits")
}

/// A path class's column in "Findings by path class".
const fn class(c: PathClass) -> usize {
    match c {
        PathClass::Prod => 0,
        PathClass::Vendor => 1,
        PathClass::Generated => 2,
        PathClass::Test => 3,
        PathClass::Example => 4,
        PathClass::Docs => 5,
    }
}

const fn verdict(c: Compliance) -> usize {
    match c {
        Compliance::NonCompliant => 0,
        Compliance::Interim => 1,
        Compliance::Compliant => 2,
        Compliance::NotApplicable => 3,
    }
}

fn confidence(c: &Confidence) -> String {
    serde_json::to_value(c).expect("json")["state"]
        .as_str()
        .expect("a state")
        .to_owned()
}

fn hex(bytes: &[u8]) -> String {
    Digest256::from_bytes(sha256(bytes)).to_hex()
}

/// The assessment's own counters, summed over the repositories.
#[derive(Default)]
struct Counters {
    facts: u64,
    unknown_key_size: u64,
    generic_ids: u64,
    signature_sizes_at_issuer: u64,
    open_group_lists: u64,
    unjoined_certificate_uses: u64,
    tls_files_without_groups: u64,
    disabled_versions_not_judged: u64,
    unresolved_algorithms: u64,
    waiting: BTreeMap<String, &'static str>,
}

impl Counters {
    fn add(&mut self, c: &Counts) {
        self.facts += c.facts;
        self.unknown_key_size += c.unknown_key_size;
        self.generic_ids += c.generic_ids;
        self.signature_sizes_at_issuer += c.signature_sizes_at_issuer;
        self.open_group_lists += c.open_group_lists;
        self.unjoined_certificate_uses += c.unjoined_certificate_uses;
        self.tls_files_without_groups += c.tls_files_without_groups;
        self.disabled_versions_not_judged += c.disabled_versions_not_judged;
        self.unresolved_algorithms += c.unresolved_algorithms;
        for (rule, item) in &c.waiting {
            self.waiting.insert(rule.to_string(), item);
        }
    }
}

struct Repo {
    name: String,
    read: u64,
    skipped: u64,
    inventory: InventoryCounts,
    findings: Vec<Finding>,
    findings_sha: String,
    inventory_sha: String,
    unknown: Vec<Unknown>,
}

#[test]
#[ignore = "measurement; needs FX_CORPUS_ROOT, FX_CORPUS_OUT and FX_AS_OF"]
#[expect(
    clippy::disallowed_methods,
    reason = "a manual measurement reads where to run and on which date; the date is an explicit input, never a clock (R14)"
)]
fn assess_the_corpus() {
    let root = PathBuf::from(std::env::var_os("FX_CORPUS_ROOT").expect("set FX_CORPUS_ROOT"));
    let out = PathBuf::from(std::env::var_os("FX_CORPUS_OUT").expect("set FX_CORPUS_OUT"));
    let as_of_text = std::env::var("FX_AS_OF").expect("set FX_AS_OF, such as 2026-12-05");
    let as_of = Date::new(&as_of_text).expect("FX_AS_OF is a date");
    let only = std::env::var("FX_CORPUS_ONLY").ok();
    let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let threads: usize = std::env::var("FX_CORPUS_THREADS").map_or(cores, |t| t.parse().expect("a thread count"));
    let options = Options::new(NonZeroUsize::new(threads).expect("at least one thread"), LIMITS);

    let extractors: Vec<&dyn Extractor> = fx_deps::EXTRACTORS
        .iter()
        .chain(fx_config::EXTRACTORS)
        .chain(fx_x509::EXTRACTORS)
        .copied()
        .collect();
    let packs = fx_packs::builtin().expect("builtin packs");

    let mut names: Vec<String> = std::fs::read_dir(&root)
        .expect("read FX_CORPUS_ROOT")
        .map(|e| e.expect("an entry"))
        .filter(|e| e.file_type().expect("a type").is_dir())
        .map(|e| e.file_name().into_string().expect("a UTF-8 name"))
        .filter(|n| only.as_ref().is_none_or(|o| o == n))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no repository folders under FX_CORPUS_ROOT");

    let mut repos = Vec::new();
    let mut in_scope = [0_u64; 9];
    let mut counters = Counters::default();
    for name in names {
        let dir = out.join(&name);
        std::fs::create_dir_all(&dir).expect("create the output folder");
        let p = plan(&root.join(&name), &Config::default()).expect("plan");
        let summary = run(&p, &extractors, &options, &dir).expect("run");
        let facts_path = dir.join(FACTS_FILE);
        let a = assess(|| facts(&facts_path), &packs, &as_of).expect("assess");
        let findings_file = dir.join("findings.ndjson");
        let inventory_file = dir.join("inventory.csv");
        write_findings_ndjson(
            BufWriter::new(File::create(&findings_file).expect("create")),
            &a.findings,
        )
        .expect("findings.ndjson");
        let inventory = write_inventory_csv(
            BufWriter::new(File::create(&inventory_file).expect("create")),
            facts(&facts_path),
            &a.findings,
        )
        .expect("inventory.csv");
        let (judged, unknown) = scope(&facts_path);
        // ADR-0010: fx-assess's denominators equal this independent count.
        let engine: Vec<u64> = RULES
            .iter()
            .map(|r| a.counts.judged[&RuleId::new(*r).expect("a rule id")])
            .collect();
        assert_eq!(
            engine, judged,
            "{name}: fx-assess's judged counts differ from ADR-0009 §3"
        );
        // findings.json at corpus scale: written, then read back strictly.
        let doc_file = dir.join("findings.json");
        let head = a.document_head(&packs, &as_of).expect("head");
        write_findings_json(
            BufWriter::new(File::create(&doc_file).expect("create")),
            &head,
            &a.findings,
        )
        .expect("findings.json");
        let doc: FindingsDocument =
            serde_json::from_slice(&std::fs::read(&doc_file).expect("read back")).expect("strict read");
        assert_eq!(doc.check(), Ok(()), "{name}");
        assert_eq!(doc.findings, a.findings, "{name}");
        // A-09: the CBOM and SARIF; ferrolith-workbench/tools/oracle-a09.py
        // validates them against the official schemas and the facts.
        write_cbom(
            BufWriter::new(File::create(dir.join("cbom.cdx.json")).expect("create")),
            "corpus",
            facts(&facts_path),
        )
        .expect("cbom.cdx.json");
        let rules: Vec<SarifRule<'_>> = a
            .counts
            .judged
            .keys()
            .map(|r| SarifRule {
                id: r.as_str(),
                summary: fx_assess::rule_summary(r.as_str()).expect("a summary"),
            })
            .collect();
        let clauses: Vec<_> = packs.iter().flat_map(|p| p.records()).cloned().collect();
        write_sarif(
            BufWriter::new(File::create(dir.join("results.sarif")).expect("create")),
            "corpus",
            &rules,
            &clauses,
            &a.findings,
        )
        .expect("results.sarif");
        for (total, n) in in_scope.iter_mut().zip(judged) {
            *total += n;
        }
        counters.add(&a.counts);
        println!(
            "{name}\tread {}\tfacts {}\tfindings {}\tinventory rows {}",
            summary.read,
            summary.facts,
            a.findings.len(),
            inventory.rows()
        );
        repos.push(Repo {
            name,
            read: summary.read,
            skipped: summary.skipped,
            inventory,
            findings: a.findings,
            findings_sha: hex(&std::fs::read(&findings_file).expect("read back")),
            inventory_sha: hex(&std::fs::read(&inventory_file).expect("read back")),
            unknown,
        });
    }

    let text = report(&repos, &in_scope, &counters, &as_of_text, &packs, &extractors, threads);
    std::fs::write(out.join("summary.md"), &text).expect("write summary.md");
    println!("{text}");
}

#[expect(clippy::too_many_lines, reason = "one report, written top to bottom")]
fn report(
    repos: &[Repo],
    in_scope: &[u64; 9],
    counters: &Counters,
    as_of: &str,
    packs: &[fx_packs::Pack],
    extractors: &[&dyn Extractor],
    threads: usize,
) -> String {
    let mut s = String::new();
    let packs: Vec<String> = packs.iter().map(|p| format!("{} {}", p.id(), p.version())).collect();
    let ids: Vec<String> = extractors.iter().map(|e| e.id().to_string()).collect();
    writeln!(s, "# Corpus assessment (A-32)\n").expect("string");
    writeln!(
        s,
        "- `as_of`: {as_of}\n- Packs: {}\n- Extractors: {}\n- Threads: {threads}; file cap 4 MiB\n",
        packs.join(", "),
        ids.join(", ")
    )
    .expect("string");

    writeln!(s, "## Repositories\n").expect("string");
    writeln!(
        s,
        "| Repository | Files read | `crypto-use` | `certificate` | `protocol-setting` | `dependency` | Findings | Ledger records | `findings.ndjson` SHA-256 | `inventory.csv` SHA-256 |\n|---|---|---|---|---|---|---|---|---|---|"
    )
    .expect("string");
    let mut total = [0_u64; 7];
    for r in repos {
        let i = &r.inventory;
        let row = [
            r.read,
            i.crypto_uses,
            i.certificates,
            i.protocol_settings,
            i.dependencies,
            count(r.findings.iter()),
            r.skipped,
        ];
        for (t, v) in total.iter_mut().zip(row) {
            *t += v;
        }
        writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} | {} | `{}…` | `{}…` |",
            r.name,
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            row[6],
            &r.findings_sha[..16],
            &r.inventory_sha[..16]
        )
        .expect("string");
    }
    writeln!(
        s,
        "| **All {}** | {} | {} | {} | {} | {} | {} | {} | | |\n",
        repos.len(),
        total[0],
        total[1],
        total[2],
        total[3],
        total[4],
        total[5],
        total[6]
    )
    .expect("string");

    let mut by_rule: BTreeMap<String, [u64; 5]> = BTreeMap::new();
    for f in repos.iter().flat_map(|r| &r.findings) {
        let e = by_rule.entry(f.rule.to_string()).or_default();
        e[verdict(f.compliance)] += 1;
        e[4] += u64::from(f.confidence == Confidence::Proven);
    }
    writeln!(s, "## Rules\n").expect("string");
    writeln!(
        s,
        "| Rule | In scope (ADR-0009 §3) | Counted as | Non-compliant | Interim | Compliant | Not applicable | Of which proven |\n|---|---|---|---|---|---|---|---|"
    )
    .expect("string");
    for (i, rule) in RULES.iter().enumerate() {
        let v = by_rule.remove(*rule).unwrap_or_default();
        writeln!(
            s,
            "| `{rule}` | {} | {} | {} | {} | {} | {} | {} |",
            in_scope[i], UNITS[i], v[0], v[1], v[2], v[3], v[4]
        )
        .expect("string");
    }
    assert!(by_rule.is_empty(), "findings of rules outside the table: {by_rule:?}");
    for (rule, item) in &counters.waiting {
        writeln!(
            s,
            "| `{rule}` | | waiting on {item}, never skipped silently | | | | | |"
        )
        .expect("string");
    }

    // Where the findings are: production code gates (R5); the rest is reported.
    let mut by_class: BTreeMap<String, [u64; 6]> = BTreeMap::new();
    for f in repos.iter().flat_map(|r| &r.findings) {
        by_class.entry(f.rule.to_string()).or_default()[class(f.path_class)] += 1;
    }
    writeln!(s, "\n## Findings by path class\n").expect("string");
    writeln!(
        s,
        "| Rule | Production | Vendored | Generated | Test | Example | Docs |\n|---|---|---|---|---|---|---|"
    )
    .expect("string");
    let mut all = [0_u64; 6];
    for (rule, c) in &by_class {
        for (t, v) in all.iter_mut().zip(c) {
            *t += v;
        }
        writeln!(
            s,
            "| `{rule}` | {} | {} | {} | {} | {} | {} |",
            c[0], c[1], c[2], c[3], c[4], c[5]
        )
        .expect("string");
    }
    writeln!(
        s,
        "| **All** | {} | {} | {} | {} | {} | {} |",
        all[0], all[1], all[2], all[3], all[4], all[5]
    )
    .expect("string");

    writeln!(s, "\n## Assessment counters (`fx-assess`)\n").expect("string");
    writeln!(s, "| Counter | All repositories |\n|---|---|").expect("string");
    for (name, v) in [
        ("Facts read", counters.facts),
        ("Unknown key sizes a record bounds", counters.unknown_key_size),
        ("Generic ids a record lists", counters.generic_ids),
        (
            "Signature sizes judged at the issuer",
            counters.signature_sizes_at_issuer,
        ),
        ("Open group lists", counters.open_group_lists),
        ("Unjoined certificate uses", counters.unjoined_certificate_uses),
        ("TLS files without groups", counters.tls_files_without_groups),
        ("`disabled-versions` not judged", counters.disabled_versions_not_judged),
        ("Uses whose algorithm is unresolved", counters.unresolved_algorithms),
    ] {
        writeln!(s, "| {name} | {v} |").expect("string");
    }
    let unknown: Vec<(&str, &Unknown)> = repos
        .iter()
        .flat_map(|r| r.unknown.iter().map(|u| (r.name.as_str(), u)))
        .collect();
    // fx-assess counts them (A-34); this report lists them. The two must agree.
    assert_eq!(
        counters.unresolved_algorithms,
        u64::try_from(unknown.len()).expect("fits"),
        "fx-assess's unresolved count and the listed uses disagree"
    );
    writeln!(
        s,
        "\n{} `crypto-use` facts have an unresolved algorithm (`fx-assess` counts them, A-34). No rule judges them, since an unresolved value matches no record (ADR-0009 §2); each is listed below, never counted as compliant.",
        counters.unresolved_algorithms
    )
    .expect("string");
    writeln!(
        s,
        "\n`cnsa-alg-not-approved` judges every `crypto-use`, but the pack's Action 1 records name only DSA, ECDH and ECDSA off P-384 and P-521, EdDSA, DH below 3072 bits and pairing curves: symmetric ciphers and hashes match none of them."
    )
    .expect("string");

    writeln!(s, "\n## Uses no rule can judge (algorithm unresolved)\n").expect("string");
    writeln!(
        s,
        "| Repository | File | Line | Directive | Reason |\n|---|---|---|---|---|"
    )
    .expect("string");
    for (repo, u) in &unknown {
        writeln!(
            s,
            "| {repo} | `{}` | {} | `{}` | {} |",
            u.file, u.line, u.symbol, u.reason
        )
        .expect("string");
    }

    writeln!(s, "\n## Every finding, for B-06's triage\n").expect("string");
    writeln!(
        s,
        "| Repository | File | Line | Class | Rule | Verdict | Confidence | Score |\n|---|---|---|---|---|---|---|---|"
    )
    .expect("string");
    for r in repos {
        for f in &r.findings {
            let line = f.span.lines.map(|l| l.start.line.to_string()).unwrap_or_default();
            writeln!(
                s,
                "| {} | `{}` | {line} | {} | `{}` | {} | {} | {} |",
                r.name,
                f.file,
                f.path_class.as_str(),
                f.rule,
                f.compliance.as_str(),
                confidence(&f.confidence),
                f.score_permille
            )
            .expect("string");
        }
    }
    s
}
