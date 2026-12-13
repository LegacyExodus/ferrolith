// Keeps personal data out of a public repository: fails on any tracked text
// file that holds an address at a personal webmail domain, or a Windows user
// folder that names a real account. Contributors are credited with GitHub's
// no-reply form (`ID+login@users.noreply.github.com`) instead. Run from the
// repo root:
//   node .github/scripts/public-check.mjs
// Exits 1 and prints one line per hit. Dependency-free on purpose.
import { execFileSync } from "child_process";
import fs from "fs";

const MAIL = /[A-Za-z0-9._%+-]+@(?:gmail|googlemail|yahoo|ymail|hotmail|outlook|live|msn|icloud|me|aol|proton|protonmail|gmx|yandex|zoho)\.[a-z.]{2,6}\b/i;
// Test fixtures use made-up account names; any other name is someone's machine.
const FIXTURES = new Set(["test", "user", "me", "example", "name", "username", "runneradmin", "default", "public"]);
const USER_DIR = /\b[A-Za-z]:[\\/]+Users[\\/]+([^\\/\s"'`<>|*?]+)/g;
// A Windows 8.3 short folder name inside a path: up to six capitals or
// digits, a tilde and a digit, with a path separator on both sides. Git's
// revision syntax (a branch name, a tilde, a number) has no separators.
const SHORT_NAME = /[\\/][A-Z0-9]{1,6}~\d(?=[\\/])/;

const files = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
const hits = [];
for (const file of files) {
  let bytes;
  try {
    bytes = fs.readFileSync(file);
  } catch {
    continue; // listed but deleted in the working tree
  }
  if (bytes.includes(0)) continue; // binary
  const lines = bytes.toString("utf8").split("\n");
  for (const [i, line] of lines.entries()) {
    const where = `${file}:${i + 1}`;
    const mail = line.match(MAIL);
    if (mail) hits.push(`${where}: personal e-mail address ${mail[0]}`);
    for (const m of line.matchAll(USER_DIR)) {
      if (!FIXTURES.has(m[1].toLowerCase())) hits.push(`${where}: a real user folder (${m[0]})`);
    }
    const short = line.match(SHORT_NAME);
    if (short) hits.push(`${where}: an 8.3 short path (${short[0]})`);
  }
}
for (const h of hits) console.log(h);
console.log(`${files.length} tracked files checked: ${hits.length} problem(s)`);
process.exit(hits.length ? 1 : 0);
