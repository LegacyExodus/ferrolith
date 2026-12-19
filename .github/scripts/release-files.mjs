// The files that ship beside the `fx` binary (A-18). Dependency-free on purpose.
//
//   node .github/scripts/release-files.mjs <target triple> <output folder>
//
// Writes, for exactly the crates linked into `fx` on that target:
//   THIRD-PARTY-NOTICES.txt  every licence and notice file they carry
//   sbom.cdx.json            a CycloneDX 1.7 SBOM: versions, licences,
//                            Cargo.lock checksums and who depends on whom
// and copies LICENSE and the Rust standard library's COPYRIGHT-library.html.
// Same commit and target, same bytes: no time and no random serial number.
// Fails when a crate carries no licence text and release/licences/ has none.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const [target, out] = process.argv.slice(2);
if (!target || !out) {
  console.error("usage: release-files.mjs <target triple> <output folder>");
  process.exit(1);
}
const die = (m) => {
  console.error(`release-files: ${m}`);
  process.exit(1);
};
const run = (cmd, args) => execFileSync(cmd, args, { encoding: "utf8", maxBuffer: 1 << 28 });
const byText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// Crates that publish no licence file. The text is upstream's LICENSE at the
// tag of the version in Cargo.lock; a new version must be checked again.
const KEPT = [
  { name: /^oxc_/, version: "0.162.0", file: "oxc.txt" },
  { name: /^tree-sitter-java$/, version: "0.23.5", file: "tree-sitter-java.txt" },
  { name: /^tree-sitter-typescript$/, version: "0.23.2", file: "tree-sitter-typescript.txt" },
];

// What the linker gets: normal dependencies, without procedural macros.
const tree = run("cargo", ["tree", "--locked", "-p", "fx-cli", "--target", target, "-e", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}"]);
const linked = new Set(
  tree
    .split("\n")
    .filter(Boolean)
    .map((l) => l.match(/^(\S+) v(\S+)/) ?? die(`cargo tree: ${l}`))
    .map((m) => `${m[1]}@${m[2]}`),
);
const meta = JSON.parse(run("cargo", ["metadata", "--locked", "--format-version", "1", "--filter-platform", target]));
const key = (p) => `${p.name}@${p.version}`;
const packages = meta.packages.filter((p) => linked.has(key(p))).sort((a, b) => byText(key(a), key(b)));
if (packages.length !== linked.size) die(`${linked.size} crates linked, ${packages.length} found in cargo metadata`);
const engine = packages.find((p) => p.name === "fx-cli") ?? die("fx-cli is not in the tree");
const third = packages.filter((p) => p.source);

/** Licence and notice files, in sub-folders too: vendored C code has its own. */
function licenceFiles(dir, at = "") {
  const found = [];
  for (const e of fs.readdirSync(path.join(dir, at), { withFileTypes: true })) {
    const rel = at ? `${at}/${e.name}` : e.name;
    if (e.isDirectory()) {
      if (!/^(tests?|benches|examples|fuzz|target|\.git)$/i.test(e.name)) found.push(...licenceFiles(dir, rel));
    } else if (/^(licen[cs]es?|copying|copyright|notice|unlicense)([-_.].*)?$/i.test(e.name) && !/\.(rs|c|h|js)$/i.test(e.name)) {
      found.push(rel);
    }
  }
  return found.sort(byText);
}

// One entry per text: most crates carry the same Apache-2.0 file.
const texts = new Map();
const note = (who, file, text) => {
  const t = text.replace(/\r\n/g, "\n").trim();
  if (!t) die(`${who}: ${file} is empty`);
  if (!texts.has(t)) texts.set(t, []);
  texts.get(t).push(`${who} (${file})`);
};
for (const p of third) {
  const dir = path.dirname(p.manifest_path);
  const files = licenceFiles(dir);
  for (const f of files) note(`${p.name} ${p.version}`, f, fs.readFileSync(path.join(dir, f), "utf8"));
  // A NOTICE or a COPYRIGHT file alone is not a licence.
  if (files.some((f) => !f.includes("/") && /^(licen[cs]es?|copying|unlicense)([-_.]|$)/i.test(f))) continue;
  const kept = KEPT.find((k) => k.name.test(p.name)) ?? die(`${key(p)} (${p.license}) carries no licence text; add it to release/licences/`);
  if (kept.version !== p.version) die(`${key(p)}: release/licences/${kept.file} was checked at ${kept.version}`);
  note(`${p.name} ${p.version}`, `upstream LICENSE`, fs.readFileSync(`release/licences/${kept.file}`, "utf8"));
}
if (target.endsWith("-musl")) note("musl libc", "COPYRIGHT", fs.readFileSync("release/licences/musl.txt", "utf8"));

const rule = "=".repeat(78);
const notices = [
  `Ferrolith's fx ${engine.version} for ${target} contains the third-party software below.`,
  "The Rust standard library it also contains is covered by COPYRIGHT-library.html.",
  "",
  ...third.map((p) => `${p.name} ${p.version}: ${p.license}${p.repository ? `, ${p.repository}` : ""}`),
  ...[...texts].flatMap(([t, who]) => ["", rule, ...who, rule, "", t]),
  "",
].join("\n");

const purl = (p) => `pkg:cargo/${p.name}@${p.version}`;
const lock = new Map([...fs.readFileSync("Cargo.lock", "utf8").matchAll(/name = "([^"]+)"\r?\nversion = "([^"]+)"\r?\nsource = "[^"]+"\r?\nchecksum = "([0-9a-f]{64})"/g)].map((m) => [`${m[1]}@${m[2]}`, m[3]]));
const component = (p, type) => ({
  type,
  "bom-ref": purl(p),
  name: p.name,
  version: p.version,
  ...(p.source ? { hashes: [{ alg: "SHA-256", content: lock.get(key(p)) ?? die(`${key(p)}: no checksum in Cargo.lock`) }] } : {}),
  // The old `A/B` form means OR.
  licenses: [{ expression: (p.license ?? die(`${key(p)}: no licence`)).replace(/\s*\/\s*/g, " OR ") }],
  purl: purl(p),
  ...(p.repository ? { externalReferences: [{ type: "vcs", url: p.repository }] } : {}),
});
const byId = new Map(packages.map((p) => [p.id, p]));
const sbom = {
  $schema: "http://cyclonedx.org/schema/bom-1.7.schema.json",
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  version: 1,
  metadata: {
    component: { ...component(engine, "application"), name: "fx" },
    properties: [
      { name: "ferrolith:target", value: target },
      { name: "ferrolith:scope", value: "crates linked into the binary; build tools, procedural macros and the Rust standard library are not listed" },
    ],
  },
  components: packages.filter((p) => p !== engine).map((p) => component(p, "library")),
  dependencies: packages.map((p) => {
    const node = meta.resolve.nodes.find((n) => n.id === p.id);
    const on = node.deps.filter((d) => byId.has(d.pkg) && d.dep_kinds.some((k) => k.kind === null)).map((d) => purl(byId.get(d.pkg)));
    return { ref: purl(p), dependsOn: [...new Set(on)].sort(byText) };
  }),
};

const std = path.join(run("rustc", ["--print", "sysroot"]).trim(), "share", "doc", "rust", "COPYRIGHT-library.html");
if (!fs.existsSync(std)) die(`the toolchain has no ${std}`);
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, "THIRD-PARTY-NOTICES.txt"), notices);
fs.writeFileSync(path.join(out, "sbom.cdx.json"), `${JSON.stringify(sbom, null, 2)}\n`);
fs.copyFileSync(std, path.join(out, "COPYRIGHT-library.html"));
fs.copyFileSync("LICENSE", path.join(out, "LICENSE"));
console.log(`${target}: ${third.length} third-party crates, ${packages.length - third.length} of our own, ${texts.size} licence texts`);
