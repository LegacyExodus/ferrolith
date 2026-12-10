//! What `fx` shows a person: the scan panel and the pack table.
//!
//! Every function returns a `String` with ANSI styles; the binary writes it
//! through `anstream`, which strips the styles when stdout is not a terminal,
//! `NO_COLOR` is set or `--color never` was given. Nothing here reaches an
//! output file, so colour never touches a digest. Layout is fixed width and
//! uses integers only (D7): the same scan always draws the same panel.

use crate::{PackInfo, Scan};
use anstyle::{Color, RgbColor, Style};
use fx_core::{Compliance, PathClass, RuleId};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// Ferrolith's palette: copper for the brand, teal for the quantum-safe
/// side, and one colour per verdict.
pub mod palette {
    use super::{Color, RgbColor, Style};
    const fn rgb(r: u8, g: u8, b: u8) -> Style {
        Style::new().fg_color(Some(Color::Rgb(RgbColor(r, g, b))))
    }
    /// The brand: oxidised copper.
    pub const COPPER: Style = rgb(214, 132, 76).bold();
    /// Section rules and the lattice mark.
    pub const TEAL: Style = rgb(72, 199, 186);
    /// Non-compliant.
    pub const BAD: Style = rgb(239, 96, 86).bold();
    /// Interim: a dated milestone will make it non-compliant.
    pub const WARN: Style = rgb(244, 185, 66);
    /// Compliant.
    pub const GOOD: Style = rgb(110, 196, 120);
    /// Labels and secondary text.
    pub const DIM: Style = rgb(138, 144, 153);
    /// Numbers and names.
    pub const STRONG: Style = Style::new().bold();
}
use palette::{BAD, COPPER, DIM, GOOD, STRONG, TEAL, WARN};

/// Width of the panel's rules, in columns.
const WIDTH: usize = 64;
/// Cells in a bar.
const BAR: u64 = 20;
/// Production findings listed by name.
const TOP: usize = 5;

fn paint(style: Style, text: impl std::fmt::Display) -> String {
    format!("{style}{text}{style:#}")
}

/// Text from outside the binary (file names from the scanned tree, paths,
/// error messages) made safe for a terminal: control characters (C0, DEL,
/// C1) and bidirectional overrides are written as `\u{..}`. A hostile file
/// name can then neither send escape sequences (retitle the window, hide
/// lines, write the clipboard) nor reorder what is shown (Trojan Source).
pub fn shown(text: &str) -> Cow<'_, str> {
    let unsafe_char = |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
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

/// Milliseconds as seconds with two decimals, in integers: `2715` is `2.71 s`.
pub fn seconds(ms: u64) -> String {
    format!("{}.{:02} s", ms / 1000, (ms % 1000) / 10)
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

/// The one-line header: the lattice mark, the name and the version.
pub fn header(subtitle: &str) -> String {
    format!(
        "\n  {} {} {}  {}\n",
        paint(TEAL, "◆◇"),
        paint(COPPER, "ferrolith"),
        paint(DIM, env!("CARGO_PKG_VERSION")),
        paint(DIM, subtitle)
    )
}

fn rule(out: &mut String, title: &str) {
    let fill = WIDTH.saturating_sub(title.chars().count() + 4);
    let _ = writeln!(
        out,
        "\n  {} {} {}",
        paint(TEAL, "──"),
        paint(STRONG, title),
        paint(TEAL, "─".repeat(fill))
    );
}

fn row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "  {}  {value}", paint(DIM, format!("{label:<10}")));
}

/// Integer cells for `part` of `whole`, rounded to nearest, never more than
/// `BAR`. In `u128`, so no count can overflow the product.
fn cells(part: u64, whole: u64) -> u64 {
    if whole == 0 {
        return 0;
    }
    let n = (u128::from(part) * u128::from(BAR) + u128::from(whole / 2)) / u128::from(whole);
    u64::try_from(n).unwrap_or(BAR).min(BAR)
}

/// A stacked bar: non-compliant, then interim, then compliant, then empty.
fn bar(tally: &Tally) -> String {
    let whole = tally.total();
    let bad = cells(tally.bad, whole);
    let warn = cells(tally.bad.saturating_add(tally.warn), whole).saturating_sub(bad);
    let good = cells(tally.bad.saturating_add(tally.warn).saturating_add(tally.good), whole)
        .saturating_sub(bad.saturating_add(warn));
    let rest = BAR.saturating_sub(bad.saturating_add(warn).saturating_add(good));
    let repeat = |c: &str, n: u64| c.repeat(usize::try_from(n).unwrap_or(0));
    format!(
        "{}{}{}{}",
        paint(BAD, repeat("█", bad)),
        paint(WARN, repeat("█", warn)),
        paint(GOOD, repeat("█", good)),
        paint(DIM, repeat("░", rest))
    )
}

/// Findings of one rule, by verdict.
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
    fn words(&self) -> String {
        format!(
            "{} non-compliant · {} interim · {} compliant",
            paint(BAD, grouped(self.bad)),
            paint(WARN, grouped(self.warn)),
            paint(GOOD, grouped(self.good))
        )
    }
}

/// The panel `fx scan` prints.
/// `elapsed_ms` is shown, never stored: wall time is not an output (D4).
pub fn scan_panel(scan: &Scan, root: &Path, out: &Path, gate: Option<bool>, elapsed_ms: Option<u64>) -> String {
    let a = &scan.assessment;
    let s = &scan.summary;
    let mut o = header("post-quantum readiness scan");
    o.push('\n');
    row(&mut o, "target", &shown(&root.display().to_string()));
    row(&mut o, "as of", scan.as_of.as_str());
    let packs: Vec<String> = scan.packs.iter().map(pack_words).collect();
    row(&mut o, "packs", &packs.join(&paint(DIM, " · ")));

    rule(&mut o, "inventory");
    let mut all = Tally::default();
    let mut by_rule: BTreeMap<&RuleId, Tally> = BTreeMap::new();
    for f in &a.findings {
        all.add(f.compliance);
        by_rule.entry(&f.rule).or_default().add(f.compliance);
    }
    row(
        &mut o,
        "files",
        &format!(
            "{} read of {}   {} skipped {}",
            paint(STRONG, grouped(s.read)),
            grouped(s.planned),
            grouped(s.skipped),
            paint(DIM, "(skipped.ndjson)")
        ),
    );
    // Throughput only from one second on: below that, start-up time dominates.
    if let Some(ms) = elapsed_ms {
        let per_second = s.read.saturating_mul(1000) / ms.max(1);
        row(
            &mut o,
            "time",
            &if ms >= 1000 {
                format!(
                    "{}  {}",
                    paint(STRONG, seconds(ms)),
                    paint(DIM, format!("{} files a second", grouped(per_second)))
                )
            } else {
                paint(STRONG, seconds(ms))
            },
        );
    }
    row(&mut o, "facts", &paint(STRONG, grouped(a.counts.facts)));
    row(
        &mut o,
        "findings",
        &format!(
            "{}  {}  {}",
            paint(STRONG, grouped(all.total())),
            bar(&all),
            all.words()
        ),
    );
    row(
        &mut o,
        "unresolved",
        &format!(
            "{}  {}",
            paint(STRONG, grouped(a.counts.unresolved_algorithms)),
            paint(DIM, "crypto uses whose algorithm no rule can judge")
        ),
    );

    if !by_rule.is_empty() {
        rule(&mut o, "rules");
        let name_width = by_rule.keys().map(|r| r.as_str().len()).max().unwrap_or(0);
        for (rule_id, t) in &by_rule {
            let _ = writeln!(
                o,
                "  {:<name_width$}  {}  {} {}",
                rule_id.as_str(),
                bar(t),
                paint(if t.bad > 0 { BAD } else { STRONG }, format!("{:>5}", grouped(t.bad))),
                paint(DIM, format!("of {} non-compliant", grouped(t.total())))
            );
        }
    }

    let mut prod: Vec<&fx_core::Finding> = a
        .findings
        .iter()
        .filter(|f| f.compliance == Compliance::NonCompliant && f.path_class == PathClass::Prod)
        .collect();
    if !prod.is_empty() {
        // Highest score first; then file, place and rule, so ties draw the same way.
        prod.sort_by(|x, y| {
            y.score_permille
                .cmp(&x.score_permille)
                .then_with(|| x.file.cmp(&y.file))
                .then_with(|| x.span.start.cmp(&y.span.start))
                .then_with(|| x.rule.cmp(&y.rule))
        });
        rule(&mut o, "top non-compliant in production code");
        for f in prod.iter().take(TOP) {
            let line = f.span.lines.as_ref().map_or(0, |l| l.start.line);
            let _ = writeln!(
                o,
                "  {} {}{}  {}  {}",
                paint(BAD, "✗"),
                shown(f.file.as_str()),
                paint(DIM, format!(":{line}")),
                f.rule.as_str(),
                paint(DIM, format!("score {}", f.score_permille))
            );
        }
        if prod.len() > TOP {
            let _ = writeln!(
                o,
                "  {}",
                paint(
                    DIM,
                    format!("… {} more in findings.ndjson", grouped(count(prod.len() - TOP)))
                )
            );
        }
    }

    rule(&mut o, "result");
    match gate {
        Some(true) => {
            let _ = writeln!(
                o,
                "  {} {}  {}",
                paint(BAD, "✗ policy failed"),
                paint(
                    STRONG,
                    format!(
                        "{} non-compliant in production code",
                        grouped(scan.non_compliant_in_production())
                    )
                ),
                paint(DIM, "exit 2")
            );
        }
        Some(false) => {
            let _ = writeln!(
                o,
                "  {}  {}",
                paint(GOOD, "✓ policy passed"),
                paint(DIM, "no non-compliant finding in production code")
            );
        }
        None => {}
    }
    row(&mut o, "digest", &paint(TEAL, &scan.report_digest));
    row(&mut o, "outputs", &shown(&out.display().to_string()));
    o
}

fn pack_words(p: &PackInfo) -> String {
    let review = if p.reviewed {
        paint(GOOD, "reviewed")
    } else {
        paint(WARN, "not reviewed")
    };
    format!("{} {} {review}", paint(STRONG, &p.id), paint(DIM, &p.version))
}

/// The table `fx packs` prints.
pub fn packs_table(packs: &[PackInfo]) -> String {
    let mut o = header("built-in requirement packs");
    rule(&mut o, "packs");
    let id_width = packs.iter().map(|p| p.id.len()).max().unwrap_or(0);
    for p in packs {
        let _ = writeln!(
            o,
            "  {}  {}  {:>4} {}  {}",
            paint(STRONG, format!("{:<id_width$}", p.id)),
            paint(DIM, format!("{:<12}", p.version)),
            grouped(p.records),
            paint(DIM, "records"),
            if p.reviewed {
                paint(GOOD, "reviewed")
            } else {
                paint(WARN, "not reviewed")
            }
        );
        let _ = writeln!(
            o,
            "  {}  {}",
            " ".repeat(id_width),
            paint(DIM, format!("sha256 {}", p.digest))
        );
    }
    o
}

/// An error, with an optional hint.
pub fn error(message: &str, hint: Option<&str>) -> String {
    let mut o = format!("{} {}\n", paint(BAD, "error:"), shown(message));
    if let Some(h) = hint {
        let _ = writeln!(o, "  {} {h}", paint(TEAL, "hint:"));
    }
    o
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The styles of `fx --help`, in the same palette.
pub fn help_styles() -> clap::builder::Styles {
    clap::builder::Styles::styled()
        .header(COPPER)
        .usage(COPPER)
        .literal(TEAL.bold())
        .placeholder(DIM)
        .error(BAD)
        .valid(GOOD)
        .invalid(WARN)
}

#[cfg(test)]
mod tests {
    use super::{Tally, bar, cells, grouped, seconds, shown};

    #[test]
    fn numbers_are_grouped() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(grouped(u64::MAX), "18,446,744,073,709,551,615");
        assert_eq!(seconds(2715), "2.71 s");
        assert_eq!(seconds(5), "0.00 s");
        assert_eq!(seconds(60_090), "60.09 s");
    }

    #[test]
    fn untrusted_text_cannot_drive_the_terminal() {
        assert_eq!(shown("src/café/日本.pem"), "src/café/日本.pem");
        assert_eq!(shown("a\u{1b}]0;pwned\u{7}b"), "a\\u{1b}]0;pwned\\u{7}b");
        assert_eq!(shown("x\u{1b}[2Ky"), "x\\u{1b}[2Ky");
        assert_eq!(shown("\u{9b}31m"), "\\u{9b}31m", "C1 CSI");
        assert_eq!(shown("evil\u{202e}gpj.exe"), "evil\\u{202e}gpj.exe", "Trojan Source");
        assert_eq!(shown("tab\there\n"), "tab\\u{9}here\\u{a}");
    }

    #[test]
    fn bars_always_have_twenty_cells() {
        assert_eq!(cells(0, 0), 0);
        assert_eq!(cells(1, 3), 7);
        assert_eq!(cells(3, 3), 20);
        assert_eq!(cells(u64::MAX, u64::MAX), 20);
        assert_eq!(cells(u64::MAX / 2, u64::MAX), 10, "no overflow in the product");
        for (bad, warn, good, na) in [
            (0, 0, 0, 0),
            (1, 1, 1, 0),
            (1, 0, 0, 999),
            (7, 3, 0, 1),
            (u64::MAX / 4, 1, 2, 3),
        ] {
            let plain = anstream::adapter::strip_str(&bar(&Tally { bad, warn, good, na })).to_string();
            assert_eq!(plain.chars().count(), 20, "{bad} {warn} {good} {na}: {plain}");
        }
        // One non-compliant finding of many still shows, rounded to nearest.
        let plain = anstream::adapter::strip_str(&bar(&Tally {
            bad: 1,
            warn: 0,
            good: 39,
            na: 0,
        }))
        .to_string();
        assert!(plain.starts_with('█') && !plain.contains('░'), "{plain}");
    }
}
