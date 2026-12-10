//! `fx`: Ferrolith's command line. See the `fx_cli` crate docs.
//!
//! Exit codes: 0 done; 1 a usage or run error; 2 the policy failed
//! (`--fail-on non-compliant` and at least one non-compliant finding in a
//! production path).

use fx_cli::{CliError, ScanOptions, explain, scan, schema};
use fx_core::Date;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
fx: post-quantum cryptography assessment (Ferrolith)

Usage:
  fx scan <dir> --out <dir> --as-of <YYYY-MM-DD> [--threads <n>] [--fail-on non-compliant|none]
  fx explain <rule-id | clause-id>
  fx schema
  fx --version

scan     writes facts.ndjson, skipped.ndjson, findings.ndjson, inventory.csv and
         manifest.json (with the report digest) into --out, outside <dir>.
explain  prints the pack records a rule tests, or one clause, as JSON.
schema   prints the JSON Schema bundle of every record.

Exit codes: 0 done, 1 error, 2 policy failed (--fail-on non-compliant and a
non-compliant finding in production code).";

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Scan {
        dir: PathBuf,
        out: PathBuf,
        as_of: String,
        threads: Option<NonZeroUsize>,
        fail_on_non_compliant: bool,
    },
    Explain(String),
    Schema,
    Version,
    Help,
}

fn parse(args: &[String]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    match first.as_str() {
        "scan" => parse_scan(rest),
        "explain" => match rest {
            [id] => Ok(Command::Explain(id.clone())),
            _ => Err("fx explain takes one id".into()),
        },
        "schema" if rest.is_empty() => Ok(Command::Schema),
        "--version" | "-V" if rest.is_empty() => Ok(Command::Version),
        "--help" | "-h" | "help" => Ok(Command::Help),
        other => Err(format!("unknown command or extra arguments: {other}")),
    }
}

fn parse_scan(args: &[String]) -> Result<Command, String> {
    let (mut dir, mut out, mut as_of, mut threads, mut fail) = (None, None, None, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--as-of" => as_of = Some(value("--as-of")?),
            "--threads" => {
                let v = value("--threads")?;
                threads = Some(
                    v.parse::<NonZeroUsize>()
                        .map_err(|_| format!("--threads {v}: a whole number above 0"))?,
                );
            }
            "--fail-on" => {
                fail = match value("--fail-on")?.as_str() {
                    "non-compliant" => true,
                    "none" => false,
                    v => return Err(format!("--fail-on {v}: non-compliant or none")),
                };
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            path if dir.is_none() => dir = Some(PathBuf::from(path)),
            extra => return Err(format!("one directory only; extra argument {extra}")),
        }
    }
    Ok(Command::Scan {
        dir: dir.ok_or("fx scan needs a directory")?,
        out: out.ok_or("fx scan needs --out <dir>")?,
        as_of: as_of.ok_or("fx scan needs --as-of <YYYY-MM-DD>: the day the packs' dates are judged on")?,
        threads,
        fail_on_non_compliant: fail,
    })
}

#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI owns stdout and stderr"
)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("fx: {e}\n\n{USAGE}");
            return ExitCode::from(1);
        }
    };
    let result: Result<ExitCode, CliError> = match command {
        Command::Help => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Version => {
            println!("fx {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Schema => {
            print!("{}", schema());
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain(id) => explain(&id).map(|text| match text {
            Some(t) => {
                print!("{t}");
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("fx: no pack record is or tests {id}");
                ExitCode::from(1)
            }
        }),
        Command::Scan {
            dir,
            out,
            as_of,
            threads,
            fail_on_non_compliant,
        } => {
            let Ok(as_of) = Date::new(&as_of) else {
                eprintln!("fx: --as-of {as_of}: a date, YYYY-MM-DD");
                return ExitCode::from(1);
            };
            let cores = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
            let opts = ScanOptions {
                threads: threads.unwrap_or(cores),
                as_of,
            };
            scan(&dir, &out, &opts).map(|s| {
                let c = &s.assessment.counts;
                println!("facts        {}", c.facts);
                println!("findings     {}", s.assessment.findings.len());
                println!(
                    "unresolved   {} uses whose algorithm no rule can judge",
                    c.unresolved_algorithms
                );
                println!("non-compliant in production code: {}", s.non_compliant_in_production());
                println!("report digest {}", s.report_digest);
                println!("outputs in   {}", out.display());
                if fail_on_non_compliant && s.non_compliant_in_production() > 0 {
                    ExitCode::from(2)
                } else {
                    ExitCode::SUCCESS
                }
            })
        }
    };
    result.unwrap_or_else(|e| {
        eprintln!("fx: {e}");
        ExitCode::from(1)
    })
}

#[cfg(test)]
mod tests {
    use super::{Command, parse};
    use std::num::NonZeroUsize;
    use std::path::PathBuf;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn scan_arguments() {
        assert_eq!(
            parse(&args(
                "scan repo --out o --as-of 2026-12-11 --threads 4 --fail-on non-compliant"
            )),
            Ok(Command::Scan {
                dir: PathBuf::from("repo"),
                out: PathBuf::from("o"),
                as_of: "2026-12-11".into(),
                threads: NonZeroUsize::new(4),
                fail_on_non_compliant: true,
            })
        );
        assert!(
            parse(&args("scan repo --out o")).is_err(),
            "--as-of is required, never the clock"
        );
        assert!(
            parse(&args("scan repo --as-of 2026-12-11")).is_err(),
            "--out is required"
        );
        assert!(
            parse(&args("scan a b --out o --as-of 2026-12-11")).is_err(),
            "one directory"
        );
        assert!(parse(&args("scan a --out o --as-of 2026-12-11 --threads 0")).is_err());
        assert!(parse(&args("scan a --out o --as-of 2026-12-11 --fail-on maybe")).is_err());
        assert!(parse(&args("scan a --out o --as-of 2026-12-11 --colour")).is_err());
    }

    #[test]
    fn other_commands() {
        assert_eq!(parse(&args("schema")), Ok(Command::Schema));
        assert_eq!(
            parse(&args("explain tls-pq-off")),
            Ok(Command::Explain("tls-pq-off".into()))
        );
        assert_eq!(parse(&[]), Ok(Command::Help));
        assert!(parse(&args("explain")).is_err());
        assert!(parse(&args("schema extra")).is_err());
        assert!(parse(&args("lint")).is_err());
    }
}
