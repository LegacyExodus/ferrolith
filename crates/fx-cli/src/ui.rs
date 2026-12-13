//! What `fx` shows a person.
//!
//! Conventions, the same as Cargo's: progress and status lines go to
//! stderr, as a right-aligned verb and a message; the result goes to stdout,
//! so `fx scan … > summary.txt` keeps only the result. Colour comes from the
//! terminal's own 16-colour palette, so it follows the user's theme, light or
//! dark, and it marks meaning only: red is non-compliant or an error, yellow
//! interim, green compliant or done. Numbers are plain; zeros are dimmed.
//!
//! Every function returns a `String`; the binary writes it through
//! `anstream`, which strips the styles for pipes, `NO_COLOR` and
//! `--color never`. Nothing here reaches an output file, so no style can
//! touch a digest, and layout uses integers only (D7).

use crate::{PackInfo, RuleInfo, Scan, Verification};
use anstyle::{AnsiColor, Effects, Style};
use fx_core::{Compliance, PathClass, RuleId};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

const fn fg(c: AnsiColor) -> Style {
    Style::new().fg_color(Some(anstyle::Color::Ansi(c)))
}
const VERB: Style = fg(AnsiColor::Green).effects(Effects::BOLD);
const BAD: Style = fg(AnsiColor::Red).effects(Effects::BOLD);
const WARN: Style = fg(AnsiColor::Yellow).effects(Effects::BOLD);
const GOOD: Style = fg(AnsiColor::Green);
const LITERAL: Style = fg(AnsiColor::Cyan).effects(Effects::BOLD);
const PLACEHOLDER: Style = fg(AnsiColor::Cyan);
const HEAD: Style = Style::new().effects(Effects::BOLD);
const DIM: Style = Style::new().effects(Effects::DIMMED);

/// Places listed under "Non-compliant in production code".
const PLACES: usize = 10;

/// A file and, when the fact has one, a line.
type Place<'a> = (&'a str, Option<u64>);

fn paint(style: Style, text: impl std::fmt::Display) -> String {
    format!("{style}{text}{style:#}")
}

/// A count, coloured only when it is not zero.
fn tally(style: Style, n: u64, width: usize) -> String {
    let text = format!("{:>width$}", grouped(n));
    if n == 0 { paint(DIM, text) } else { paint(style, text) }
}

/// Text from outside the binary (file names from the scanned tree, paths,
/// error messages) made safe for a terminal: control characters (C0, DEL,
/// C1), bidirectional overrides, isolates and marks, and the line and
/// paragraph separators are written as `\u{..}`. A hostile file name can
/// then neither send escape sequences (retitle the window, hide lines, write
/// the clipboard) nor reorder or break what is shown (Trojan Source).
pub fn shown(text: &str) -> Cow<'_, str> {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{2028}' | '\u{2029}'
            )
    };
    if !text.chars().any(unsafe_char) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if unsafe_char(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

fn path(p: &Path) -> String {
    shown(&p.display().to_string()).into_owned()
}

/// Milliseconds as seconds with two decimals, in integers: `2715` is `2.71s`.
pub fn seconds(ms: u64) -> String {
    format!("{}.{:02}s", ms / 1000, (ms % 1000) / 10)
}

/// `1234567` as `1,234,567`.
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A status line for stderr: the verb right-aligned in 12 columns, as Cargo.
pub fn status(verb: &str, message: &str) -> String {
    format!("{} {message}\n", paint(VERB, format!("{verb:>12}")))
}

/// The progress line, redrawn in place on stderr while a scan runs.
pub fn progress(done: u64, total: u64) -> String {
    format!(
        "\r{} {} of {} files",
        paint(VERB, format!("{:>12}", "Scanning")),
        grouped(done),
        grouped(total)
    )
}

/// Blanks the progress line.
pub fn clear_progress() -> String {
    format!("\r{}\r", " ".repeat(60))
}

/// "1 file", "2 files".
fn files(n: u64) -> String {
    format!("{} {}", grouped(n), if n == 1 { "file" } else { "files" })
}

/// A warning for stderr.
pub fn warning(message: &str) -> String {
    format!("{} {}\n", paint(WARN, "warning:"), shown(message))
}

/// An error for stderr, with an optional hint.
pub fn error(message: &str, hint: Option<&str>) -> String {
    let mut o = format!("{} {}\n", paint(BAD, "error:"), shown(message));
    if let Some(h) = hint {
        let _ = writeln!(o, "  {} {h}", paint(LITERAL, "help:"));
    }
    o
}

/// Findings of one rule, or of all, by verdict.
#[derive(Default)]
struct Tally {
    bad: u64,
    warn: u64,
    good: u64,
    na: u64,
}

impl Tally {
    fn add(&mut self, c: Compliance) {
        let slot = match c {
            Compliance::NonCompliant => &mut self.bad,
            Compliance::Interim => &mut self.warn,
            Compliance::Compliant => &mut self.good,
            Compliance::NotApplicable => &mut self.na,
        };
        *slot = slot.saturating_add(1);
    }
    fn total(&self) -> u64 {
        self.bad
            .saturating_add(self.warn)
            .saturating_add(self.good)
            .saturating_add(self.na)
    }
}

/// Every verdict of a tally, in words; not-applicable only when there is one
/// (audit GA-30: it was counted and never shown).
fn verdicts(t: &Tally) -> String {
    let mut s = format!(
        "{} non-compliant, {} interim, {} compliant",
        tally(BAD, t.bad, 0),
        tally(WARN, t.warn, 0),
        tally(GOOD, t.good, 0)
    );
    if t.na > 0 {
        let _ = write!(s, ", {} not applicable", tally(DIM, t.na, 0));
    }
    s
}

/// The status lines `fx scan` prints to stderr when it is done.
pub fn scan_status(scan: &Scan, elapsed_ms: u64) -> String {
    let s = &scan.summary;
    let mut read = format!("{} files in {}", grouped(s.read), seconds(elapsed_ms));
    if elapsed_ms >= 1000 {
        let _ = write!(read, " ({} files/s)", grouped(s.read.saturating_mul(1000) / elapsed_ms));
    }
    let packs: Vec<String> = scan
        .packs
        .iter()
        .map(|p| {
            format!(
                "{} {}{}",
                p.id,
                p.version,
                if p.reviewed { "" } else { " (unreviewed)" }
            )
        })
        .collect();
    let mut o = status("Read", &read);
    let l = &s.ledger;
    let mut listed = Vec::new();
    if l.skipped > 0 {
        listed.push(format!("{} not read", files(l.skipped)));
    }
    if l.partial > 0 {
        listed.push(format!("{} read in part", grouped(l.partial)));
    }
    if l.notices > 0 {
        listed.push(format!("{} with a notice", grouped(l.notices)));
    }
    if !listed.is_empty() {
        o.push_str(&status("Listed", &format!("in skipped.ndjson: {}", listed.join(", "))));
    }
    if l.contract_violations > 0 {
        o.push_str(&warning(&format!(
            "{} stopped an extractor that broke its contract: an engine bug, listed as contract-violation in skipped.ndjson",
            files(l.contract_violations)
        )));
    }
    o.push_str(&status(
        "Assessed",
        &format!(
            "{} facts against {}, as of {}",
            grouped(scan.assessment.counts.facts),
            packs.join(", "),
            scan.as_of.as_str()
        ),
    ));
    o
}

/// The result `fx scan` prints to stdout.
pub fn scan_report(scan: &Scan, out: &Path) -> String {
    let a = &scan.assessment;
    let mut all = Tally::default();
    let mut by_rule: BTreeMap<&RuleId, Tally> = BTreeMap::new();
    for f in &a.findings {
        all.add(f.compliance);
        by_rule.entry(&f.rule).or_default().add(f.compliance);
    }
    let mut o = String::from("\n");
    if all.total() == 0 {
        let _ = writeln!(o, "{}  none", paint(HEAD, "Findings"));
    } else {
        let _ = writeln!(o, "{}  {}", paint(HEAD, "Findings"), verdicts(&all));
        let width = by_rule.keys().map(|r| r.as_str().len()).max().unwrap_or(0).max(4);
        let _ = writeln!(
            o,
            "\n  {}",
            paint(
                DIM,
                format!(
                    "{:<width$}  {:>13}  {:>7}  {:>9}",
                    "Rule", "Non-compliant", "Interim", "Compliant"
                )
            )
        );
        for (rule, t) in &by_rule {
            let _ = writeln!(
                o,
                "  {:<width$}  {}  {}  {}",
                rule.as_str(),
                tally(BAD, t.bad, 13),
                tally(WARN, t.warn, 7),
                tally(GOOD, t.good, 9)
            );
        }
    }

    // Production findings by place: one line per file and line with its rules
    // sorted; places ordered by their highest score, then path and line.
    let mut places: BTreeMap<Place<'_>, (u32, Vec<&str>)> = BTreeMap::new();
    let mut prod = 0_u64;
    for f in &a.findings {
        if f.compliance == Compliance::NonCompliant && f.path_class == PathClass::Prod {
            prod = prod.saturating_add(1);
            let line = f.span.lines.as_ref().map(|l| l.start.line);
            let e = places.entry((f.file.as_str(), line)).or_insert((0, Vec::new()));
            e.0 = e.0.max(f.score_permille);
            if !e.1.contains(&f.rule.as_str()) {
                e.1.push(f.rule.as_str());
            }
        }
    }
    if prod > 0 {
        let mut list: Vec<_> = places.into_iter().collect();
        list.sort_by(|((pa, la), (sa, _)), ((pb, lb), (sb, _))| {
            sb.cmp(sa).then_with(|| pa.cmp(pb)).then_with(|| la.cmp(lb))
        });
        let _ = writeln!(
            o,
            "\n{}  {} findings at {} places",
            paint(HEAD, "Non-compliant in production code"),
            paint(BAD, grouped(prod)),
            grouped(u64::try_from(list.len()).unwrap_or(u64::MAX))
        );
        // A fact without a line span (a DER file) is shown by its path alone.
        let place = |(file, line): &Place<'_>| match line {
            Some(n) => format!("{}:{n}", shown(file)),
            None => shown(file).into_owned(),
        };
        let first: Vec<_> = list.iter().take(PLACES).collect();
        let width = first.iter().map(|(k, _)| place(k).chars().count()).max().unwrap_or(0);
        for (k, (_, rules)) in &first {
            let mut rules = rules.clone();
            rules.sort_unstable();
            let _ = writeln!(o, "  {:<width$}  {}", place(k), paint(DIM, rules.join(", ")));
        }
        if list.len() > PLACES {
            let _ = writeln!(
                o,
                "  {}",
                paint(
                    DIM,
                    format!("and {} more places in findings.ndjson", list.len() - PLACES)
                )
            );
        }
    }

    let _ = writeln!(o);
    if a.counts.unresolved_algorithms > 0 {
        let _ = writeln!(
            o,
            "{}  {} crypto uses whose algorithm could not be named; no rule judges them",
            paint(HEAD, "Unresolved"),
            paint(WARN, grouped(a.counts.unresolved_algorithms))
        );
    }
    let _ = writeln!(o, "{}  {}", paint(HEAD, "Report    "), scan.report_digest);
    let _ = writeln!(o, "{}  {}", paint(HEAD, "Output    "), path(out));
    o
}

/// `fx packs`.
pub fn packs_table(packs: &[PackInfo]) -> String {
    let id = packs.iter().map(|p| p.id.len()).max().unwrap_or(0).max(4);
    let version = packs.iter().map(|p| p.version.len()).max().unwrap_or(0).max(7);
    let mut o = format!(
        "{}\n",
        paint(
            DIM,
            format!(
                "{:<id$}  {:<version$}  {:>7}  {:<10}  SHA-256",
                "Pack", "Version", "Records", "Review"
            )
        )
    );
    for p in packs {
        let review = if p.reviewed {
            paint(GOOD, format!("{:<10}", "reviewed"))
        } else {
            paint(WARN, format!("{:<10}", "unreviewed"))
        };
        let _ = writeln!(
            o,
            "{:<id$}  {:<version$}  {:>7}  {review}  {}",
            p.id,
            p.version,
            grouped(p.records),
            p.digest
        );
    }
    o
}

/// `fx rules`: every rule the packs name, and whether this build runs it.
pub fn rules_table(rules: &[RuleInfo]) -> String {
    let w = rules.iter().map(|r| r.rule.len()).max().unwrap_or(0).max(4);
    let mut o = format!(
        "{}\n",
        paint(DIM, format!("{:<w$}  {:<14}  Clauses it tests", "Rule", "Status"))
    );
    for r in rules {
        let status = match (&r.implemented, &r.waiting_on) {
            (true, _) => paint(GOOD, format!("{:<14}", "runs")),
            (false, Some(item)) => paint(WARN, format!("{:<14}", format!("waits on {item}"))),
            (false, None) => paint(WARN, format!("{:<14}", "not built")),
        };
        let _ = writeln!(o, "{:<w$}  {status}  {}", r.rule, r.clauses.join(", "));
    }
    o
}

/// `fx verify`: one status line, or one error line per mismatch.
pub fn verify_report(v: &Verification, out: &Path) -> String {
    if v.problems.is_empty() {
        status(
            "Verified",
            &format!("{} outputs and report {} in {}", v.outputs, v.report_digest, path(out)),
        )
    } else {
        v.problems.iter().map(|p| error(p, None)).collect()
    }
}

/// The styles of `fx --help`: Cargo's.
pub fn help_styles() -> clap::builder::Styles {
    clap::builder::Styles::styled()
        .header(VERB)
        .usage(VERB)
        .literal(LITERAL)
        .placeholder(PLACEHOLDER)
        .error(BAD)
        .valid(LITERAL)
        .invalid(WARN)
}

#[cfg(test)]
mod tests {
    use super::{Tally, grouped, seconds, shown, status, verdicts};
    use fx_core::Compliance;

    #[test]
    fn numbers_and_times() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(grouped(u64::MAX), "18,446,744,073,709,551,615");
        assert_eq!(seconds(2715), "2.71s");
        assert_eq!(seconds(5), "0.00s");
        assert_eq!(seconds(60_090), "60.09s");
    }

    #[test]
    fn every_verdict_is_shown() {
        let mut t = Tally::default();
        for c in [
            Compliance::NonCompliant,
            Compliance::Interim,
            Compliance::Interim,
            Compliance::Compliant,
        ] {
            t.add(c);
        }
        let plain = |t: &Tally| anstream::adapter::strip_str(&verdicts(t)).to_string();
        assert_eq!(plain(&t), "1 non-compliant, 2 interim, 1 compliant");
        t.add(Compliance::NotApplicable);
        assert_eq!(plain(&t), "1 non-compliant, 2 interim, 1 compliant, 1 not applicable");
    }

    #[test]
    fn status_verbs_are_right_aligned() {
        let plain = anstream::adapter::strip_str(&status("Read", "x")).to_string();
        assert_eq!(plain, "        Read x\n");
    }

    #[test]
    fn untrusted_text_cannot_drive_the_terminal() {
        assert_eq!(shown("src/café/日本.pem"), "src/café/日本.pem");
        assert_eq!(shown("a\u{1b}]0;pwned\u{7}b"), "a\\u{1b}]0;pwned\\u{7}b");
        assert_eq!(shown("x\u{1b}[2Ky"), "x\\u{1b}[2Ky");
        assert_eq!(shown("\u{9b}31m"), "\\u{9b}31m", "C1 CSI");
        assert_eq!(shown("evil\u{202e}gpj.exe"), "evil\\u{202e}gpj.exe", "Trojan Source");
        assert_eq!(shown("tab\there\n"), "tab\\u{9}here\\u{a}");
        // Marks and separators (GA-30): each reorders or breaks a line.
        for c in [
            '\u{200e}', '\u{200f}', '\u{061c}', '\u{2028}', '\u{2029}', '\u{2066}', '\u{2069}', '\u{202a}',
        ] {
            assert_eq!(
                shown(&format!("a{c}b")),
                format!("a\\u{{{:x}}}b", u32::from(c)),
                "{c:?}"
            );
        }
        // Their neighbours are left alone.
        for c in ['\u{200d}', '\u{2027}', '\u{202f}', '\u{2065}', '\u{206a}', '\u{061b}'] {
            assert_eq!(shown(&format!("a{c}b")), format!("a{c}b"), "{c:?}");
        }
    }
}
