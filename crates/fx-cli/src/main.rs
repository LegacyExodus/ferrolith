//! `fx`: Ferrolith's command line. See the `fx_cli` crate docs.
//!
//! Exit codes: 0 done; 1 an error, usage errors included; 2 the policy
//! failed (`--fail-on non-compliant` and a non-compliant finding in a
//! production path). clap's own usage exit code, 2, is remapped to 1 so that
//! 2 always means the policy.

use anstream::{eprint, print, println};
use clap::{Parser, Subcommand, ValueEnum};
use fx_cli::{CliError, ScanOptions, explain, packs, scan, schema, ui};
use fx_core::Date;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;

const ABOUT: &str = "Post-quantum cryptography assessment: finds the cryptography in a code tree, \
judges it against requirement packs (NSA CNSA 2.0, NIST IR 8547), and writes evidence that \
reproduces byte for byte.";

const AFTER: &str = "Exit codes: 0 done · 1 error · 2 policy failed (--fail-on non-compliant)\n\
Colour follows the terminal; NO_COLOR or --color never turns it off.";

#[derive(Debug, Parser)]
#[command(name = "fx", bin_name = "fx", version, about = ABOUT, after_help = AFTER, styles = ui::help_styles())]
struct Cli {
    /// When to colour the output.
    #[arg(long, value_enum, default_value_t = Colour::Auto, global = true)]
    color: Colour,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Colour {
    /// When stdout is a terminal and NO_COLOR is unset.
    Auto,
    /// Always, even into a pipe.
    Always,
    /// Never.
    Never,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a directory: facts, findings, inventory and a manifest with the report digest.
    Scan {
        /// The directory to scan. Read only; nothing in it is ever run.
        dir: PathBuf,
        /// Where the outputs go: outside the scanned tree, and never over an earlier scan.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// The day the packs' dates are judged on, YYYY-MM-DD. Never the clock, so a scan
        /// gives the same digest on any day.
        #[arg(long, value_name = "DATE", value_parser = parse_date)]
        as_of: Date,
        /// Worker threads [default: every core]. Speed only: outputs are the same for any count.
        #[arg(long, value_name = "N", value_parser = parse_threads)]
        threads: Option<NonZeroUsize>,
        /// Exit 2 when a non-compliant finding is in production code.
        #[arg(long, value_enum, default_value_t = FailOn::None, value_name = "WHEN")]
        fail_on: FailOn,
        /// Print only the report digest.
        #[arg(long, short)]
        quiet: bool,
    },
    /// Print the pack records a rule tests, or one clause by its id, as JSON.
    Explain {
        /// A rule id (such as tls-pq-off) or a clause id (pack/clause).
        id: String,
    },
    /// List the built-in requirement packs with their versions and digests.
    Packs,
    /// Print the JSON Schema bundle every output record follows.
    Schema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum FailOn {
    /// Any non-compliant finding in production code.
    NonCompliant,
    /// Never fail on findings.
    None,
}

/// 1 to 1,024: a typo such as 100000 must not start that many threads.
fn parse_threads(s: &str) -> Result<NonZeroUsize, String> {
    s.parse::<usize>()
        .ok()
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
    match run(cli.command) {
        Ok(code) => code,
        Err((e, hint)) => {
            eprint!("{}", ui::error(&e.to_string(), hint));
            ExitCode::from(1)
        }
    }
}

type Failed = (CliError, Option<&'static str>);

#[expect(
    clippy::disallowed_methods,
    reason = "display only: the panel shows how long a scan took; never in an output (D4)"
)]
fn start() -> std::time::Instant {
    std::time::Instant::now()
}

fn elapsed_ms(started: std::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn run(command: Command) -> Result<ExitCode, Failed> {
    match command {
        Command::Schema => {
            print!("{}", schema());
            Ok(ExitCode::SUCCESS)
        }
        Command::Packs => {
            print!("{}", ui::packs_table(&packs().map_err(|e| (e, None))?));
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain { id } => match explain(&id).map_err(|e| (e, None))? {
            Some(text) => {
                print!("{text}");
                Ok(ExitCode::SUCCESS)
            }
            None => Err((
                CliError::Run(format!("no pack record is, or is tested by, {id:?}")),
                Some("`fx packs` lists the packs; rule ids look like tls-pq-off, clause ids like <pack>/<clause>"),
            )),
        },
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
            let s = scan(&dir, &out, &opts).map_err(|e| {
                let hint = match &e {
                    CliError::OutputFolder(_) => Some("pick a folder outside the scanned tree"),
                    CliError::Exists(_) => Some("outputs are never overwritten: pass a new --out folder"),
                    CliError::Run(_) => None,
                };
                (e, hint)
            })?;
            let failed = fail_on == FailOn::NonCompliant && s.non_compliant_in_production() > 0;
            if quiet {
                println!("{}", s.report_digest);
            } else {
                let gate = (fail_on == FailOn::NonCompliant).then_some(failed);
                print!("{}", ui::scan_panel(&s, &dir, &out, gate, Some(elapsed_ms(started))));
            }
            Ok(if failed { ExitCode::from(2) } else { ExitCode::SUCCESS })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, Colour, Command, FailOn};
    use clap::{CommandFactory, Parser};

    fn parse(s: &str) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("fx").chain(s.split_whitespace()))
    }

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_arguments() {
        let cli = parse("scan repo --out o --as-of 2026-12-11 --threads 4 --fail-on non-compliant --color never")
            .expect("valid");
        assert_eq!(cli.color, Colour::Never);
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
            "explain",
            "schema extra",
            "lint",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
