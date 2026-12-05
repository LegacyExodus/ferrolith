// Checks README.md's "What works today" against the workspace (A-33): every
// crate in Cargo.toml's `members` has exactly one row, and that row says it is
// on `main`. A PR that adds a crate must say what the crate does and whether
// it has run on real repositories. Run from the repo root:
//   node .github/scripts/docs-check.mjs
// Exits 1 and prints one line per problem. Dependency-free on purpose.
import fs from "fs";

const problems = [];

const cargo = fs.readFileSync("Cargo.toml", "utf8");
const list = cargo.match(/^members\s*=\s*\[([^\]]*)\]/m);
if (!list) problems.push("Cargo.toml: no workspace `members` list");
const crates = list ? [...list[1].matchAll(/"crates\/([^"]+)"/g)].map((m) => m[1]) : [];
if (list && crates.length === 0) problems.push("Cargo.toml: `members` names no crate under crates/");

const readme = fs.readFileSync("README.md", "utf8");
const section = readme.split(/^## /m).find((s) => s.startsWith("What works today\n"));
if (!section) {
  problems.push('README.md: no "## What works today" section');
} else {
  if (!/^Last updated \d{4}-\d{2}-\d{2}\./m.test(section)) {
    problems.push('README.md: "What works today" has no "Last updated YYYY-MM-DD." line');
  }
  // An escaped pipe (`\|`) is text inside a cell, not a column break.
  const rows = section
    .split("\n")
    .filter((l) => l.startsWith("|"))
    .map((l) => l.split(/(?<!\\)\|/).slice(1, -1).map((c) => c.trim()));
  const header = rows[0] ?? [];
  const crate = header.indexOf("Crate");
  const onMain = header.indexOf("On `main`");
  if (crate < 0 || onMain < 0) {
    problems.push('README.md: the "What works today" table needs the columns "Crate" and "On `main`"');
  } else {
    const body = rows.slice(2);
    for (const [i, r] of body.entries()) {
      if (r.length !== header.length) problems.push(`README.md: "What works today" row ${i + 1} has ${r.length} cells, the header ${header.length}`);
    }
    for (const c of crates) {
      const mine = body.filter((r) => r[crate] === `\`${c}\``);
      if (mine.length !== 1) {
        problems.push(`README.md: crate ${c} has ${mine.length} rows in "What works today"; it needs exactly one`);
      } else if (!/^Yes\b/.test(mine[0][onMain])) {
        problems.push(`README.md: crate ${c} is in the workspace, but its "On \`main\`" cell says ${JSON.stringify(mine[0][onMain])}, not "Yes"`);
      }
    }
  }
}

for (const p of problems) console.log(p);
console.log(`${crates.length} workspace crates checked against README.md: ${problems.length} problem(s)`);
process.exit(problems.length ? 1 : 0);
