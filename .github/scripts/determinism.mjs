// The determinism matrix (A-07, HARNESS, ADR-0003). Dependency-free on purpose.
//
//   node .github/scripts/determinism.mjs run <fx binary> <result.json>
//     Scans this repository's tracked files (every probe is among them) four
//     ways and fails unless all four give the same bytes:
//       one thread; eight threads; every core with another time zone, locale and
//       working folder (D2, D6, D8); every text file rewritten with CRLF (D5).
//     Writes the SHA-256 of each output for `compare`.
//   node .github/scripts/determinism.mjs compare <folder> <name>...
//     Fails unless the folder holds exactly the named results, all equal.
//
// Compared: every output file whole, and manifest.json without its
// `environment` block, the one place a run may describe its machine (D6).
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const AS_OF = "2026-12-11";
const sha = (b) => createHash("sha256").update(b).digest("hex");
const die = (m) => {
  console.error(`determinism: ${m}`);
  process.exit(1);
};

/** Output name -> SHA-256 of what must not change between runs. */
function digests(out) {
  const d = {};
  for (const f of fs.readdirSync(out).sort()) {
    let bytes = fs.readFileSync(path.join(out, f));
    if (f === "manifest.json") {
      // Cut out of the text, not parsed: every other byte is compared.
      const parts = bytes.toString("latin1").split(/^  "environment": \{\n(?:    .*\n)*  \},?\n/m);
      if (parts.length !== 2 || !parts.join("").includes('"digested": {')) die("manifest.json: no `environment` block where it is cut out, or no `digested`");
      bytes = Buffer.from(parts.join(""), "latin1");
    }
    d[f] = sha(bytes);
  }
  return d;
}

/** Prints each output that differs; true when none does. */
function same(a, b, left, right) {
  const names = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
  const bad = names.filter((n) => a[n] !== b[n]);
  for (const n of bad) console.error(`DIFFERENT ${n}: ${left} ${a[n] ?? "absent"}, ${right} ${b[n] ?? "absent"}`);
  return bad.length === 0;
}

function run(fx, result) {
  fx = path.resolve(fx);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fx-determinism-"));
  const lf = path.join(tmp, "lf");
  const crlf = path.join(tmp, "crlf");
  // `i/lf`: git holds the file as text with LF. Binary files and the probes
  // that pin their own line endings (`-text`) stay as they are.
  const files = execFileSync("git", ["ls-files", "--eol", "-z"], { encoding: "utf8", maxBuffer: 1 << 26 })
    .split("\0")
    .filter(Boolean)
    .map((l) => ({ text: /^i\/lf\s/.test(l) && !/\sattr\/-text/.test(l), name: l.slice(l.indexOf("\t") + 1) }));
  let rewritten = 0;
  for (const { text, name } of files) {
    if (!fs.lstatSync(name).isFile()) continue;
    // Windows checkouts hold LF too (.gitattributes), so this is the same tree everywhere.
    const bytes = fs.readFileSync(name);
    for (const root of [lf, crlf]) fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(lf, name), bytes);
    const wide = text ? Buffer.from(bytes.toString("latin1").replace(/\r?\n/g, "\r\n"), "latin1") : bytes;
    if (wide.length !== bytes.length) rewritten += 1;
    fs.writeFileSync(path.join(crlf, name), wide);
  }
  if (rewritten === 0) die("no text file was rewritten with CRLF, so D5 was not tested");

  const scan = (name, tree, extra, opts = {}) => {
    const out = path.join(tmp, `out-${name}`);
    const r = spawnSync(fx, ["scan", tree, "--out", out, "--as-of", AS_OF, "--quiet", ...extra], { encoding: "utf8", ...opts });
    if (r.status !== 0) die(`${name}: fx exited ${r.status ?? r.signal ?? r.error}\n${r.stderr}`);
    return { out, d: digests(out) };
  };
  const base = scan("one-thread", lf, ["--threads", "1"]);
  const lines = (f) => fs.readFileSync(path.join(base.out, f), "utf8").split("\n").filter(Boolean).length;
  const [facts, findings] = [lines("facts.ndjson"), lines("findings.ndjson")];
  if (facts === 0 || findings === 0) die(`nothing to compare: ${facts} facts, ${findings} findings`);

  const elsewhere = { cwd: tmp, env: { ...process.env, TZ: "Pacific/Kiritimati", LANG: "tr_TR.UTF-8", LC_ALL: "tr_TR.UTF-8" } };
  const others = [
    ["eight-threads", scan("eight-threads", lf, ["--threads", "8"])],
    ["elsewhere", scan("elsewhere", lf, [], elsewhere)],
    ["crlf", scan("crlf", crlf, [])],
  ];
  const ok = others.map(([name, r]) => same(base.d, r.d, "one-thread", name)).every(Boolean);
  fs.rmSync(tmp, { recursive: true, force: true });
  if (!ok) die("the same input gave different bytes");
  fs.writeFileSync(result, `${JSON.stringify({ platform: `${process.platform}-${process.arch}`, files: files.length, rewritten, facts, findings, outputs: base.d }, null, 2)}\n`);
  console.log(`${process.platform}-${process.arch}: ${files.length} files (${rewritten} rewritten with CRLF), ${facts} facts, ${findings} findings; 4 runs, ${Object.keys(base.d).length} outputs, all equal`);
}

function compare(dir, names) {
  const found = fs.readdirSync(dir).sort();
  const want = names.map((n) => `${n}.json`).sort();
  if (want.length < 2 || JSON.stringify(found) !== JSON.stringify(want)) die(`expected ${want.join(", ")}; found ${found.join(", ") || "nothing"}`);
  const all = want.map((f) => ({ f, r: JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")) }));
  const [first, ...rest] = all;
  if (!rest.map((x) => same(first.r.outputs, x.r.outputs, first.f, x.f)).every(Boolean)) die("platforms gave different bytes");
  console.log(`${all.map((x) => x.r.platform).join(", ")}: ${Object.keys(first.r.outputs).length} outputs, all equal`);
}

const [mode, a, ...more] = process.argv.slice(2);
if (mode === "run" && a && more.length === 1) run(a, more[0]);
else if (mode === "compare" && a && more.length > 0) compare(a, more);
else die("usage: determinism.mjs run <fx> <result.json> | compare <folder> <name>...");
