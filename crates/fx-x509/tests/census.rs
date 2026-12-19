//! The certificate census's Rust half (QUEUE B-01a). Not run in CI.
//!
//! Set `FX_X509_ROOT` to a tree and `FX_X509_OUT` to a file outside it, then
//! run `cargo test -p fx-x509 --release --test census -- --ignored --nocapture`.
//! `FX_X509_DIRS`, a comma-separated list of the root's top-level folders,
//! reads only those (one corpus tier at a time); paths stay relative to the root.
//! It writes one line per certificate fact,
//! `path<TAB>sha256<TAB>not_after<TAB>ca<TAB>key<TAB>key-bits`, and one per
//! file the extractor stopped on, `path<TAB>STOPPED<TAB>reason`. An
//! independent reader (`ferrolith-workbench/tools/census-x509-b.mjs`, Node's
//! own X509Certificate) reads the same tree and compares.

use fx_core::Extractor;
use fx_core::{FactSink, FileInput, Limits, ParamValue, PathClass, Payload, RelPath};
use fx_x509::X509Cert;
use std::path::Path;

const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let path = e.path();
        if ft.is_dir() && e.file_name() != ".git" {
            walk(&path, root, out);
            continue;
        }
        if !ft.is_file() || e.metadata().map_or(true, |m| m.len() > LIMITS.max_bytes) {
            continue;
        }
        let Some(rel) = path
            .strip_prefix(root)
            .ok()
            .and_then(|p| p.to_str())
            .map(|p| p.replace('\\', "/"))
        else {
            continue;
        };
        let Ok(rel_path) = RelPath::new(&rel) else { continue };
        let Ok(raw) = std::fs::read(&path) else { continue };
        let file = if raw[..raw.len().min(8192)].contains(&0) {
            FileInput::binary(&rel_path, PathClass::Prod, &raw)
        } else {
            FileInput::text(&rel_path, PathClass::Prod, &raw)
        };
        for x in [&X509Cert].into_iter().filter(|x| x.accepts(&file)) {
            let mut sink = FactSink::new(&file);
            if let Err(e) = x.extract(&mut sink, &LIMITS) {
                out.push(format!("{rel}\tSTOPPED\t{e}"));
            }
            let facts = sink.finish().unwrap_or_default();
            for f in &facts {
                let Payload::Certificate(c) = &f.payload else { continue };
                let hex = c.sha256.to_hex();
                // The subject key of the same certificate.
                let key = facts.iter().find_map(|g| match &g.payload {
                    Payload::CryptoUse(u)
                        if u.params.iter().any(|(k, v)| {
                            k.as_str() == "cert-sha256"
                                && matches!(&v.value, Some(ParamValue::Text(t)) if t.as_str() == hex)
                        }) && u.params.iter().any(|(k, v)| {
                            k.as_str() == "cert-field"
                                && matches!(&v.value, Some(ParamValue::Text(t)) if t.as_str() == "subject-public-key")
                        }) =>
                    {
                        let alg = u.algorithm.value.as_ref().map_or("?", |a| a.as_str()).to_owned();
                        let bits = u.params.iter().find_map(|(k, v)| match (&v.value, k.as_str()) {
                            (Some(ParamValue::Int(n)), "key-bits") => Some(n.to_string()),
                            _ => None,
                        });
                        Some((alg, bits.unwrap_or_default()))
                    }
                    Payload::CryptoUse(_)
                    | Payload::Certificate(_)
                    | Payload::Dependency(_)
                    | Payload::ProtocolSetting(_) => None,
                });
                let (alg, bits) = key.unwrap_or_default();
                let ca = c.basic_constraints.is_some_and(|b| b.ca);
                // Schema 1.2 (A-49): the version and OpenSSL's likely-self-signed
                // test, last, so earlier readers of these lines are unchanged.
                let version = c.version.map_or_else(|| "?".to_owned(), |v| v.to_string());
                let self_signed = c.self_signed.map_or("?", |s| if s { "true" } else { "false" });
                out.push(format!(
                    "{rel}\t{hex}\t{}\t{ca}\t{alg}\t{bits}\t{version}\t{self_signed}",
                    c.not_after
                ));
            }
        }
    }
}

#[test]
#[ignore = "measurement; needs FX_X509_ROOT and FX_X509_OUT"]
#[expect(
    clippy::disallowed_methods,
    reason = "a manual measurement reads where to run; it never feeds an output (D6)"
)]
fn census() {
    let root = std::path::PathBuf::from(std::env::var_os("FX_X509_ROOT").expect("set FX_X509_ROOT"));
    let out_file = std::env::var_os("FX_X509_OUT").expect("set FX_X509_OUT");
    let mut out = Vec::new();
    match std::env::var("FX_X509_DIRS") {
        Ok(dirs) => dirs.split(',').for_each(|d| walk(&root.join(d), &root, &mut out)),
        Err(_) => walk(&root, &root, &mut out),
    }
    out.sort();
    std::fs::write(&out_file, out.join("\n") + "\n").expect("write the census");
    let stopped = out.iter().filter(|l| l.contains("\tSTOPPED\t")).count();
    println!("certificate facts {}, files stopped {stopped}", out.len() - stopped);
}
