// Independent check of the ADR-0007 id recipe, written from the ADR, not from the Rust code.
// Run: node crates/fx-core/tests/golden/check-ids.js  (prints the values determinism.rs pins).
const crypto = require('crypto');
const sha = (b) => crypto.createHash('sha256').update(b).digest();
function field(tag, bytes) {
  const h = Buffer.alloc(10); h.writeUInt16BE(tag, 0); h.writeBigUInt64BE(BigInt(bytes.length), 2);
  return Buffer.concat([h, bytes]);
}
const s = (x) => Buffer.from(x, 'utf8');
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const text = "import crypto from 'node:crypto';\nconst s = crypto.createSign('RSA-SHA256');\n";
const call = "crypto.createSign('RSA-SHA256')";
const at = Buffer.from(text).indexOf(call);
const digest = sha(Buffer.from(text).subarray(at, at + Buffer.byteLength(call)));
const params = [
  Buffer.concat([field(1, s('key-bits')), field(2, u64(3072))]),
  Buffer.concat([field(1, s('padding')), field(3, s('pkcs1'))]),
];
const identity = Buffer.concat([
  field(1, s('rsa')), field(2, s('digital-signature')),
  ...params.map((p) => field(3, p)),
  field(4, s('node:crypto')), field(5, s('createSign')),
]);
const pre = Buffer.concat([field(1, s('crypto-use')), field(2, s('src/auth/jwt.ts')), field(3, digest), field(4, identity), field(5, u32(0))]);
const id = (domain, p) => sha(Buffer.concat([s(domain), Buffer.from([0]), p])).subarray(0, 16);
const factId = id('ferrolith/fact-id/v1', pre);
const findingId = id('ferrolith/finding-id/v1', Buffer.concat([field(1, s('cnsa2.signature.ml-dsa')), field(2, factId)]));
console.log(`NODE span=${digest.toString('hex')} fact=${factId.toString('hex')} finding=${findingId.toString('hex')}`);
