//! The recall census's Rust half (QUEUE B-02a). Not run in CI.
//!
//! Set `FX_CONFIG_ROOT` to a tree (the corpus) and `FX_CONFIG_OUT` to a file
//! outside it, then run
//! `cargo test -p fx-config --release --test census -- --ignored --nocapture`.
//! It writes one line per fact, `path<TAB>line<TAB>directive`, sorted. An
//! independent reader (`ferrolith-workbench/tools/census-config-b.mjs`)
//! lists every TLS directive of the same tree; every directive it lists that
//! states an algorithm must have a fact here, and every fact here must be a
//! directive it lists.

use fx_config::EXTRACTORS;
use fx_core::{FactSink, FileInput, Limits, PathClass, Payload, RelPath};
use std::path::Path;

const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

fn walk(dir: &Path, root: &Path, out: &mut Vec<String>, accepted: &mut u64) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let path = e.path();
        if ft.is_dir() && e.file_name() != ".git" {
            walk(&path, root, out, accepted);
        } else if ft.is_file() && {
            // The names any extractor here accepts; other files are never read.
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.ends_with(".conf")
                || name.ends_with(".conf.in")
                || name == ".htaccess"
                || name.starts_with("nginx.conf")
                || name.ends_with(".cfg")
                || name.starts_with("haproxy.cfg")
                || name.ends_with(".cnf")
                || name.starts_with("openssl.cnf")
                || name.starts_with("sshd_config")
                || name.starts_with("ssh_config")
                || name == "config"
                || name.starts_with("swanctl.conf")
                || name.starts_with("ipsec.conf")
                || name == "java.security"
                || name.ends_with(".java.security")
                || name.starts_with("java.security.")
                || name.ends_with(".properties")
                || name.ends_with(".yml")
                || name.ends_with(".yaml")
        } {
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
            let is_text = fx_intake::is_text(&raw);
            let file = if is_text {
                FileInput::text(&rel_path, PathClass::Prod, &raw)
            } else {
                FileInput::binary(&rel_path, PathClass::Prod, &raw)
            };
            for x in EXTRACTORS.iter().filter(|x| x.accepts(&file)) {
                *accepted += 1;
                let mut sink = FactSink::new(&file);
                if let Err(e) = x.extract(&mut sink, &LIMITS) {
                    out.push(format!("{rel}\t0\tSTOPPED {e}"));
                }
                for f in sink.finish().unwrap_or_default() {
                    let directive = match &f.payload {
                        Payload::CryptoUse(c) => c.symbol.as_ref().map_or("?", |s| s.as_str()),
                        Payload::ProtocolSetting(s) => s.symbol.as_str(),
                        Payload::Dependency(_) | Payload::Certificate(_) => "?",
                    };
                    let line = f
                        .derivation
                        .first()
                        .and_then(|s| s.span.as_ref())
                        .and_then(|s| s.lines)
                        .map_or(0, |l| l.start.line);
                    out.push(format!("{rel}\t{line}\t{directive}"));
                }
            }
        }
    }
}

#[test]
#[ignore = "measurement; needs FX_CONFIG_ROOT and FX_CONFIG_OUT"]
#[expect(
    clippy::disallowed_methods,
    reason = "a manual measurement reads where to run; it never feeds an output (D6)"
)]
fn census() {
    let root = std::path::PathBuf::from(std::env::var_os("FX_CONFIG_ROOT").expect("set FX_CONFIG_ROOT"));
    let out_file = std::env::var_os("FX_CONFIG_OUT").expect("set FX_CONFIG_OUT");
    let mut out = Vec::new();
    let mut accepted = 0;
    walk(&root, &root, &mut out, &mut accepted);
    out.sort();
    out.dedup();
    std::fs::write(&out_file, out.join("\n") + "\n").expect("write the census");
    println!("files accepted {accepted}, directive lines with facts {}", out.len());
}
