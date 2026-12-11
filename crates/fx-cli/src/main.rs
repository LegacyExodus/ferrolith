//! `fx`: Ferrolith's command line. See the `fx_cli` crate docs.
//!
//! Exit codes: 0 done; 1 an error, usage errors included; 2 the policy
//! failed (`--fail-on non-compliant` and a non-compliant finding in a
//! production path). clap's own usage exit code, 2, is remapped to 1 so that
//! 2 always means the policy.

use anstream::{eprint, print, println};
use clap::{Parser, Subcommand, ValueEnum};
use fx_cli::{
    CliError, Progress, ScanOptions, explain, packs, rules, scan_with_progress, schema, summary_json, ui, verify,
};
use fx_core::Date;
use std::io::IsTerminal as _;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const ABOUT: &str = "Post-quantum cryptography assessment. Finds the cryptography in a code tree, \
judges it against requirement packs, and writes evidence that reproduces byte for byte.";

const AFTER: &str = "\
Examples:
  fx scan . --out ../fx-report --as-of 2026-12-11
  fx scan . --out ../fx-report --as-of 2026-12-11 --fail-on non-compliant --format json
  fx verify ../fx-report --expect <report digest>
  fx explain tls-pq-off

Exit codes: 0 done, 1 error, 2 policy failed (--fail-on non-compliant).";

#[derive(Debug, Parser)]
#[command(name = "fx", bin_name = "fx", version, about = ABOUT, after_help = AFTER, styles = ui::help_styles())]
struct Cli {
    /// When to use colour. NO_COLOR is honoured.
    #[arg(long, value_enum, default_value_t = Colour::Auto, global = true, value_name = "WHEN")]
    color: Colour,
    /// The form of the result on stdout: for people, or one JSON document for agents and CI.
    #[arg(long, value_enum, default_value_t = Format::Human, global = true)]
    format: Format,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Colour {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    Human,
    Json,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a directory and write facts, findings, an inventory and a manifest.
    Scan {
        /// The directory to scan. Only read; nothing in it is run.
        dir: PathBuf,
        /// Where the outputs go: outside the scanned tree; never over an earlier scan.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// The day the packs' dates are judged on (YYYY-MM-DD). Never the clock.
        #[arg(long, value_name = "DATE", value_parser = parse_date)]
        as_of: Date,
        /// Worker threads, 1 to 1024 [default: every core]. Outputs are the same for any count.
        #[arg(long, value_name = "N", value_parser = parse_threads)]
        threads: Option<NonZeroUsize>,
        /// Exit 2 when a non-compliant finding is in production code.
        #[arg(long, value_enum, default_value_t = FailOn::None, value_name = "WHEN")]
        fail_on: FailOn,
        /// Print only the report digest; no progress or status lines.
        #[arg(long, short)]
        quiet: bool,
    },
    /// Check that a scan's output folder is intact: every output against the manifest.
    Verify {
        /// The output folder of a scan.
        out: PathBuf,
        /// The report digest recorded when the scan ran; the folder must give it.
        #[arg(long, value_name = "DIGEST")]
        expect: Option<String>,
    },
    /// Print the pack records a rule tests, or one clause, as JSON.
    Explain {
        /// A rule id such as tls-pq-off, or a clause id such as nsa-pp-26-4956/a2-tls13.
        id: String,
    },
    /// List the rules and the pack clauses each one tests.
    Rules,
    /// List the built-in requirement packs, with versions and digests.
    Packs,
    /// Print the JSON Schema of every output record.
    Schema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum FailOn {
    NonCompliant,
    None,
}

/// 1 to 1,024: a typo such as 100000 must not start that many threads.
fn parse_threads(s: &str) -> Result<NonZeroUsize, String> {
    // Digits only: `usize::from_str` also takes a leading `+` (GA-35).
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse::<usize>().ok())
        .flatten()
        .filter(|n| (1..=1024).contains(n))
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| format!("{s:?}: a whole number from 1 to 1024"))
}

fn parse_date(s: &str) -> Result<Date, String> {
    Date::new(s).map_err(|_| format!("{s:?} is not a date in the form YYYY-MM-DD"))
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and version go to stdout with 0; usage errors exit 1, not clap's 2.
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match cli.color {
        Colour::Auto => anstream::ColorChoice::Auto,
        Colour::Always => anstream::ColorChoice::Always,
        Colour::Never => anstream::ColorChoice::Never,
    }
    .write_global();
    let format = cli.format;
    match run(cli.command, format) {
        Ok(code) => code,
        Err((e, hint)) => {
            if format == Format::Json {
                // stdout holds one JSON document, the error included (GA-30).
                let doc = serde_json::json!({
                    "error": { "kind": e.kind(), "message": e.to_string(), "help": hint }
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                eprint!("{}", ui::error(&e.to_string(), hint));
            }
            ExitCode::from(1)
        }
    }
}

type Failed = (CliError, Option<&'static str>);

fn json(v: &serde_json::Value) -> Result<(), Failed> {
    let text = serde_json::to_string_pretty(v).map_err(|e| (CliError::Run(e.to_string()), None))?;
    println!("{text}");
    Ok(())
}

fn run(command: Command, format: Format) -> Result<ExitCode, Failed> {
    let human = format == Format::Human;
    match command {
        Command::Schema => {
            print!("{}", schema());
            Ok(ExitCode::SUCCESS)
        }
        Command::Packs => {
            let packs = packs().map_err(|e| (e, None))?;
            if human {
                print!("{}", ui::packs_table(&packs));
            } else {
                let list = packs
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "id": p.id, "version": p.version, "records": p.records,
                            "reviewed": p.reviewed, "digest": p.digest,
                        })
                    })
                    .collect();
                json(&serde_json::Value::Array(list))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules => {
            let rules = rules().map_err(|e| (e, None))?;
            if human {
                print!("{}", ui::rules_table(&rules));
            } else {
                let list = rules
                    .iter()
                    .map(|r| serde_json::json!({ "rule": r.rule, "implemented": r.implemented, "waiting_on": r.waiting_on, "clauses": r.clauses }))
                    .collect();
                json(&serde_json::Value::Array(list))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain { id } => match explain(&id).map_err(|e| (e, None))? {
            Some(text) => {
                print!("{text}");
                Ok(ExitCode::SUCCESS)
            }
            None => Err((
                CliError::Run(format!("no pack clause is, or is tested by, {id:?}")),
                Some("`fx rules` lists the rules and their clauses"),
            )),
        },
        Command::Verify { out, expect } => {
            let v = verify(&out, expect.as_deref()).map_err(|e| (e, None))?;
            let ok = v.problems.is_empty();
            if !human {
                json(&serde_json::json!({
                    "verified": ok,
                    "outputs": v.outputs,
                    "report_digest": v.report_digest,
                    "problems": v.problems,
                }))?;
            } else if ok {
                print!("{}", ui::verify_report(&v, &out));
            } else {
                eprint!("{}", ui::verify_report(&v, &out));
            }
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        Command::Scan {
            dir,
            out,
            as_of,
            threads,
            fail_on,
            quiet,
        } => {
            let cores = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
            let opts = ScanOptions {
                threads: threads.unwrap_or(cores),
                as_of,
            };
            let started = start();
            let live = !quiet && std::io::stderr().is_terminal();
            let progress = Progress::default();
            let s =
                with_progress(live, &progress, || scan_with_progress(&dir, &out, &opts, &progress)).map_err(|e| {
                    let hint = match &e {
                        CliError::InputFolder(_) => Some("name an existing folder to scan"),
                        CliError::OutputFolder(_) => Some("choose a folder outside the scanned tree"),
                        CliError::Exists(_) => Some("outputs are never overwritten; choose a new --out folder"),
                        CliError::Run(_) => None,
                    };
                    (e, hint)
                })?;
            let fail = fail_on == FailOn::NonCompliant;
            let prod = s.non_compliant_in_production();
            if !quiet {
                eprint!("{}", ui::status("Scanned", &ui::shown(&dir.display().to_string())));
                eprint!("{}", ui::scan_status(&s, elapsed_ms(started)));
            }
            if !human {
                json(&summary_json(&s, &dir, &out, fail))?;
            } else if quiet {
                println!("{}", s.report_digest);
            } else {
                print!("{}", ui::scan_report(&s, &out));
            }
            if fail && prod > 0 {
                if !quiet {
                    let message = format!(
                        "policy failed: {} non-compliant findings in production code",
                        ui::grouped(prod)
                    );
                    eprint!("{}", ui::error(&message, None));
                }
                return Ok(ExitCode::from(2));
            }
            if fail && !quiet {
                eprint!(
                    "{}",
                    ui::status("Passed", "policy: no non-compliant finding in production code")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Runs `work`; when `live`, a second thread redraws one progress line on
/// stderr until `work` returns or panics, then blanks it.
fn with_progress<T>(live: bool, progress: &Progress, work: impl FnOnce() -> T) -> T {
    /// Ends the progress thread however `work` ends. Without it, a panic in
    /// the scan would leave `scope` waiting on that thread for ever.
    struct Finish<'a>(&'a AtomicBool);
    impl Drop for Finish<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let finished = AtomicBool::new(false);
    std::thread::scope(|s| {
        if live {
            s.spawn(|| {
                while !finished.load(Ordering::Relaxed) {
                    let total = progress.planned.load(Ordering::Relaxed);
                    if total > 0 {
                        eprint!("{}", ui::progress(progress.done.load(Ordering::Relaxed), total));
                    }
                    std::thread::sleep(Duration::from_millis(80));
                }
                eprint!("{}", ui::clear_progress());
            });
        }
        let _finish = Finish(&finished);
        work()
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "display only: how long a scan took; never in an output (D4)"
)]
fn start() -> std::time::Instant {
    std::time::Instant::now()
}

fn elapsed_ms(started: std::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{Cli, Colour, Command, FailOn, Format, Progress, with_progress};
    use clap::{CommandFactory, Parser};

    fn parse(s: &str) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("fx").chain(s.split_whitespace()))
    }

    #[test]
    fn a_panic_in_the_scan_ends_the_progress_line() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let progress = Progress::default();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_progress::<()>(true, &progress, || panic!("a scan that fails"))
            }));
            let _ = tx.send(r.is_err());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(30)),
            Ok(true),
            "the panic reaches the caller; the progress thread does not hang"
        );
    }

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_arguments() {
        let cli = parse(
            "scan repo --out o --as-of 2026-12-11 --threads 4 --fail-on non-compliant --color never --format json",
        )
        .expect("valid");
        assert_eq!((cli.color, cli.format), (Colour::Never, Format::Json));
        let Command::Scan {
            threads,
            fail_on,
            quiet,
            ..
        } = cli.command
        else {
            panic!("a scan");
        };
        assert_eq!(
            (threads.map(std::num::NonZeroUsize::get), fail_on, quiet),
            (Some(4), FailOn::NonCompliant, false)
        );
        for bad in [
            "scan repo --out o",
            "scan repo --as-of 2026-12-11",
            "scan a b --out o --as-of 2026-12-11",
            "scan a --out o --as-of 2026-12-11 --threads 0",
            "scan a --out o --as-of 2026-12-11 --threads 1025",
            "scan a --out o --as-of 2026-13-40",
            "scan a --out o --as-of 2026-12-11 --fail-on maybe",
            "scan a --out o --as-of 2026-12-11 --format yaml",
            "verify",
            "explain",
            "schema extra",
            "lint",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
