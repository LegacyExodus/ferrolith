// Encoding census over corpus checkouts: the evidence behind Q-E6 and Q-E12.
// A measurement helper for people, never part of the engine. Needs Node 18+.
//
//   node corpus/census.mjs <checkout> ...   one JSON line per checkout, then totals
//   node corpus/census.mjs --self-test      plants one file of each kind and checks the counts
//
// Paths come from the git index (`git ls-files -s -z`), as raw bytes, so a name
// is measured as committed, whatever the local file system makes of it. The first
// 8 KiB of each tracked regular file is read, the same window intake uses for its
// binary rule. Counts:
//   files             index entries
//   submodules        gitlinks (mode 160000): fetch.sh does not fetch them
//   symlinks          mode 120000: not read (intake lists links, D15; on Windows
//                     git may check them out as small text files)
//   paths_not_utf8    tracked paths whose bytes are not valid UTF-8 (Q-E6)
//   utf32_bom         starts with FF FE 00 00 or 00 00 FE FF
//   utf16_bom         starts with FF FE or FE FF (and is not UTF-32)
//   utf16_bom_not_text  of those, files whose rest is not strict UTF-16 (an
//                     unpaired surrogate or an odd length) or holds U+0000: binary
//                     data that happens to start with a mark (Q-E12). The whole
//                     file is read for this check
//   utf8_bom          starts with EF BB BF
//   nul_8k            a NUL byte in the first 8 KiB: intake's binary rule
//   utf16_like_nobom  no byte order mark, but the first 512 bytes look like UTF-16
//                     text: at least 90% of one byte lane is NUL and at least 90% of
//                     the other is printable ASCII, tab, CR or LF (Q-E12)
// Samples of the last two kinds are printed so a person can look at them.
import { execFileSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readFileSync, readSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";

const KEYS = ["files", "submodules", "symlinks", "paths_not_utf8", "unreadable", "utf32_bom", "utf16_bom", "utf16_bom_not_text", "utf8_bom", "nul_8k", "utf16_like_nobom"];

// Whether the bytes after a UTF-16 mark are strict UTF-16 text: the fatal decoder
// rejects an unpaired surrogate and an odd trailing byte; U+0000 is rejected here.
function utf16Text(file, bigEndian) {
  const rest = file.subarray(2);
  let text;
  try { text = new TextDecoder(bigEndian ? "utf-16be" : "utf-16le", { fatal: true, ignoreBOM: true }).decode(rest); } catch { return false; }
  return !text.includes("\u0000");
}
const utf8 = new TextDecoder("utf-8", { fatal: true });
const printable = (b) => b === 9 || b === 10 || b === 13 || (b >= 0x20 && b < 0x7f);

function utf16Like(b, n) {
  const len = Math.min(n, 512) & ~1;
  if (len < 16) return false;
  let zeroEven = 0, zeroOdd = 0, printEven = 0, printOdd = 0;
  for (let i = 0; i < len; i += 2) {
    if (b[i] === 0) zeroEven++; else if (printable(b[i])) printEven++;
    if (b[i + 1] === 0) zeroOdd++; else if (printable(b[i + 1])) printOdd++;
  }
  const pairs = len / 2;
  const le = zeroOdd >= 0.9 * pairs && printEven >= 0.9 * pairs; // 'a' 00 'b' 00
  const be = zeroEven >= 0.9 * pairs && printOdd >= 0.9 * pairs; // 00 'a' 00 'b'
  return le || be;
}

function census(repo) {
  const raw = execFileSync("git", ["-C", repo, "ls-files", "-s", "-z"], { maxBuffer: 1 << 30 });
  const c = { repo, ...Object.fromEntries(KEYS.map((k) => [k, 0])), ext_utf16_bom: {}, samples_utf16_bom: [], samples_utf16_bom_not_text: [], samples_utf16_like_nobom: [], samples_paths_not_utf8: [], samples_unreadable: [] };
  const buf = Buffer.alloc(8192);
  let start = 0;
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] !== 0) continue;
    const entry = raw.subarray(start, i); // "<mode> <object> <stage>\t<path>"
    start = i + 1;
    if (entry.length === 0) continue;
    const tab = entry.indexOf(9);
    const mode = entry.subarray(0, 6).toString("latin1");
    const name = entry.subarray(tab + 1);
    c.files++;
    if (mode === "160000") { c.submodules++; continue; }
    if (mode === "120000") { c.symlinks++; continue; }
    let path;
    try { path = utf8.decode(name); } catch {
      c.paths_not_utf8++;
      if (c.samples_paths_not_utf8.length < 8) c.samples_paths_not_utf8.push(name.toString("hex"));
      continue;
    }
    let fd, n = 0;
    try { fd = openSync(join(repo, path), "r"); n = readSync(fd, buf, 0, 8192, 0); } catch {
      c.unreadable++;
      if (c.samples_unreadable.length < 8) c.samples_unreadable.push(path);
      continue;
    } finally { if (fd !== undefined) closeSync(fd); }
    const b = buf;
    if (n >= 4 && ((b[0] === 0xff && b[1] === 0xfe && b[2] === 0 && b[3] === 0) || (b[0] === 0 && b[1] === 0 && b[2] === 0xfe && b[3] === 0xff))) { c.utf32_bom++; continue; }
    if (n >= 2 && ((b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff))) {
      c.utf16_bom++;
      const ext = extname(path).toLowerCase() || "(none)";
      c.ext_utf16_bom[ext] = (c.ext_utf16_bom[ext] || 0) + 1;
      if (c.samples_utf16_bom.length < 8) c.samples_utf16_bom.push(path);
      if (!utf16Text(readFileSync(join(repo, path)), b[0] === 0xfe)) {
        c.utf16_bom_not_text++;
        if (c.samples_utf16_bom_not_text.length < 8) c.samples_utf16_bom_not_text.push(path);
      }
      continue;
    }
    if (n >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) c.utf8_bom++;
    if (b.subarray(0, n).includes(0)) {
      c.nul_8k++;
      if (utf16Like(b, n)) {
        c.utf16_like_nobom++;
        if (c.samples_utf16_like_nobom.length < 8) c.samples_utf16_like_nobom.push(path);
      }
    }
  }
  return c;
}

function run(repos) {
  const totals = { repos: 0, ...Object.fromEntries(KEYS.map((k) => [k, 0])) };
  for (const repo of repos) {
    const c = census(repo);
    totals.repos++;
    for (const k of KEYS) totals[k] += c[k];
    console.log(JSON.stringify(c));
  }
  console.log(JSON.stringify({ totals }));
  return totals;
}

function selfTest() {
  const dir = mkdtempSync(join(tmpdir(), "ferrolith-census-"));
  try {
    const text = "Keys: RSA-2048 and AES-256-GCM.\r\nSecond line of text.\r\n".repeat(8);
    const le = Buffer.from(text, "utf16le");
    const be = Buffer.from(le);
    for (let i = 0; i < be.length; i += 2) [be[i], be[i + 1]] = [be[i + 1], be[i]];
    const noise = Buffer.alloc(4096);
    for (let i = 0; i < noise.length; i++) noise[i] = (i * 7919) & 0xff;
    writeFileSync(join(dir, "bom-le.ps1"), Buffer.concat([Buffer.from([0xff, 0xfe]), le]));
    writeFileSync(join(dir, "bom-be.txt"), Buffer.concat([Buffer.from([0xfe, 0xff]), be]));
    writeFileSync(join(dir, "nobom-le.reg"), le);
    writeFileSync(join(dir, "nobom-be.reg"), be);
    writeFileSync(join(dir, "utf32.txt"), Buffer.from([0xff, 0xfe, 0, 0, 0x41, 0, 0, 0]));
    writeFileSync(join(dir, "utf8-bom.json"), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("{}\n")]));
    writeFileSync(join(dir, "noise.bin"), noise);
    writeFileSync(join(dir, "plain.txt"), text);
    // NUL bytes late in the file: inside the 8 KiB window counts, past it does not.
    const late = (at) => { const b = Buffer.alloc(at + 64, 0x61); b[at] = 0; return b; };
    writeFileSync(join(dir, "nul-at-5000.dat"), late(5000));
    writeFileSync(join(dir, "nul-at-9000.dat"), late(9000));
    // A UTF-16 mark on bytes that are not UTF-16 text: an unpaired surrogate (as in
    // the corpus's problem.pcm), a U+0000 and an odd length.
    writeFileSync(join(dir, "audio.pcm"), Buffer.from([0xfe, 0xff, 0xd8, 0x00, 0x00, 0x41, 0x00, 0x42]));
    writeFileSync(join(dir, "nul-unit.txt"), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from("ab\u0000cd", "utf16le")]));
    writeFileSync(join(dir, "odd.txt"), Buffer.from([0xff, 0xfe, 0x41, 0x00, 0x42]));
    execFileSync("git", ["-C", dir, "init", "-q"]);
    execFileSync("git", ["-C", dir, "add", "-A"]);
    // A tracked name that is not UTF-8 (0xE9 alone is Latin-1 e-acute), added to the
    // index directly so the test does not depend on the file system accepting it.
    const blob = execFileSync("git", ["-C", dir, "hash-object", "-w", "plain.txt"]).toString().trim();
    execFileSync("git", ["-C", dir, "update-index", "--add", "--index-info"], { input: Buffer.concat([Buffer.from(`100644 ${blob}\t`), Buffer.from([0x63, 0x61, 0x66, 0xe9]), Buffer.from("\n")]) });
    // A symlink and a submodule, added to the index the same way, and a tracked
    // file missing from disk: counted on their own, never read.
    const target = execFileSync("git", ["-C", dir, "hash-object", "-w", "--stdin"], { input: "plain.txt" }).toString().trim();
    execFileSync("git", ["-C", dir, "update-index", "--add", "--index-info"], { input: `120000 ${target}\tlink.txt\n160000 ${"1".repeat(40)}\tsub\n` });
    writeFileSync(join(dir, "gone.txt"), text);
    execFileSync("git", ["-C", dir, "add", "gone.txt"]);
    rmSync(join(dir, "gone.txt"));
    const got = census(dir);
    const want = { files: 17, submodules: 1, symlinks: 1, paths_not_utf8: 1, unreadable: 1, utf32_bom: 1, utf16_bom: 5, utf16_bom_not_text: 3, utf8_bom: 1, nul_8k: 4, utf16_like_nobom: 2 };
    let failed = 0;
    for (const [k, v] of Object.entries(want)) {
      const ok = got[k] === v;
      if (!ok) failed++;
      console.log(`${ok ? "pass" : "FAIL"}  ${k} = ${got[k]} (want ${v})`);
    }
    console.log(failed ? `${failed} checks failed` : "self-test passed");
    return failed === 0;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const args = process.argv.slice(2);
if (args[0] === "--self-test") process.exit(selfTest() ? 0 : 1);
if (args.length === 0) { console.error("usage: node corpus/census.mjs <checkout> ... | --self-test"); process.exit(2); }
run(args);
