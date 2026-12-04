// Checks docs/QUEUE.md against itself and docs/QUESTIONS.md (audit AB-05):
// a merge must update every row that depended on it. Run from the repo root:
//   node .github/scripts/queue-check.mjs
// Exits 1 and prints one line per problem. Dependency-free on purpose.
import fs from "fs";

const ITEM = /\b(?:W0-\d+[a-z]?|AB-(?:\d+|R)|A-\d+[a-z]?|B-\d+[a-z]?)\b/g;
const QUESTION = /\bQ-[A-Z]+\d+\b/g;
const STATUS = /^(ready|claimed|blocked: .+|in review #\d+|done #\d+)$/;

const problems = [];

/** Rows of every markdown table whose header has the given columns. A row
 * whose cell count differs from its header is a problem: a stray `|` shifts
 * every later cell, and the status read would be the wrong one. */
function tables(file, columns) {
  const text = fs.readFileSync(file, "utf8");
  const rows = [];
  let header = null;
  for (const [n, line] of text.split("\n").entries()) {
    if (!line.startsWith("|")) {
      header = null;
      continue;
    }
    // An escaped pipe (`\|`) is text inside a cell, not a column break.
    const cells = line.split(/(?<!\\)\|/).slice(1, -1).map((c) => c.trim());
    if (cells[0] === "Id") {
      header = columns.every((c) => cells.includes(c)) ? cells : null;
      continue;
    }
    if (header && !/^-+$/.test(cells[0])) {
      const names = header;
      if (cells.length !== names.length) {
        problems.push(`${file}:${n + 1}: ${cells[0]}: ${cells.length} cells, but the table has ${names.length} columns`);
      }
      rows.push({ line: n + 1, cell: (name) => cells[names.indexOf(name)] ?? "", id: cells[0] });
    }
  }
  return rows;
}

const queue = tables("docs/QUEUE.md", ["Needs", "Status"]);
const questions = tables("docs/QUESTIONS.md", ["Status"]);
const say = (row, what) => problems.push(`docs/QUEUE.md:${row.line}: ${row.id}: ${what}`);

const status = new Map();
for (const row of queue) {
  if (status.has(row.id)) say(row, "the id appears twice");
  status.set(row.id, row.cell("Status"));
}
const decided = new Map(questions.map((q) => [q.id, /^\*\*decided/i.test(q.cell("Status"))]));
const done = (id) => /^done #\d+$/.test(status.get(id) ?? "");
const open = (id) => (status.has(id) ? !done(id) : decided.has(id) ? !decided.get(id) : undefined);
const describe = (id) => (status.has(id) ? status.get(id) : decided.get(id) ? "decided" : "open");

for (const row of queue) {
  const s = row.cell("Status");
  if (!STATUS.test(s)) {
    say(row, `status ${JSON.stringify(s)} is not one of: ready, claimed, blocked: <ids>, in review #N, done #N`);
    continue;
  }
  const needs = [...new Set([...(row.cell("Needs").match(ITEM) ?? []), ...(row.cell("Needs").match(QUESTION) ?? [])])];
  for (const id of needs) {
    if (open(id) === undefined) say(row, `needs ${id}, which is neither a queue row nor a question`);
  }
  const waiting = needs.filter((id) => open(id) === true);
  if (s === "ready" && waiting.length > 0) {
    say(row, `is ready, but needs ${waiting.map((id) => `${id} (${describe(id)})`).join(", ")}`);
  }
  if (s.startsWith("blocked: ")) {
    const blockers = s.slice("blocked: ".length).split(",").map((b) => b.trim());
    for (const b of blockers) {
      const o = open(b);
      if (o === undefined) say(row, `is blocked on ${b}, which is neither a queue row nor a question`);
      else if (!o) say(row, `is blocked on ${b}, which is ${describe(b)}`);
    }
    for (const id of waiting) {
      if (!blockers.includes(id)) say(row, `needs ${id} (${describe(id)}), but its status does not name it`);
    }
  }
}

if (queue.length === 0) problems.push("docs/QUEUE.md: no queue table found");
for (const p of problems) console.log(p);
console.log(`${queue.length} queue rows, ${questions.length} questions checked: ${problems.length} problem(s)`);
process.exit(problems.length === 0 ? 0 : 1);
