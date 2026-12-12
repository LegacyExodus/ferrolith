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

// The certificate kind (schema 1.1, Q-E8), from ADR-0007's field list.
const pem = '# root\n-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n';
const block = '-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----';
const certDigest = sha(Buffer.from(block));
if (Buffer.from(pem).indexOf(block) !== 7) throw new Error('the block starts at byte 7');
const byte = (b) => Buffer.from([b ? 1 : 0]);
const certIdentity = Buffer.concat([
  field(1, sha(s('ferrolith/golden-certificate'))),
  field(2, s('pem')),
  field(3, s('2024-02-29T00:00:00Z')),
  field(4, s('2049-12-31T23:59:59Z')),
  field(5, Buffer.concat([field(1, byte(true)), field(2, u32(1))])),
  field(6, byte(true)), field(7, byte(false)), field(8, byte(true)),
]);
const certPre = Buffer.concat([field(1, s('certificate')), field(2, s('certs/root.pem')), field(3, certDigest), field(4, certIdentity), field(5, u32(0))]);
console.log(`NODE cert-span=${certDigest.toString('hex')} cert-fact=${id('ferrolith/fact-id/v1', certPre).toString('hex')}`);

// Schema 1.2 (GA-14, GA-24): a version 1 root, the same certificate with no
// basic constraints and no MTC authority, and with 9 version (one byte) and
// 10 self_signed (one byte, 0 or 1). The 1.1 record above omits both.
const v1Identity = Buffer.concat([
  field(1, sha(s('ferrolith/golden-certificate'))),
  field(2, s('pem')),
  field(3, s('2024-02-29T00:00:00Z')),
  field(4, s('2049-12-31T23:59:59Z')),
  field(6, byte(true)), field(7, byte(false)), field(8, byte(false)),
  field(9, Buffer.from([1])), field(10, byte(true)),
]);
const v1Pre = Buffer.concat([field(1, s('certificate')), field(2, s('certs/root.pem')), field(3, certDigest), field(4, v1Identity), field(5, u32(0))]);
console.log(`NODE v1-root-fact=${id('ferrolith/fact-id/v1', v1Pre).toString('hex')}`);

// The protocol-setting kind (schema 1.1, Q-E30), from ADR-0007's field list.
const conf = 'server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n';
const directive = 'ssl_protocols TLSv1 TLSv1.2;';
if (Buffer.from(conf).indexOf(directive) !== 13) throw new Error('the directive starts at byte 13');
const confDigest = sha(Buffer.from(directive));
const settingIdentity = Buffer.concat([
  field(1, s('tls')), field(2, s('versions')),
  field(3, s('tls1.0')), field(3, s('tls1.2')),
  field(5, s('ssl_protocols')),
]);
const settingPre = Buffer.concat([field(1, s('protocol-setting')), field(2, s('deploy/nginx.conf')), field(3, confDigest), field(4, settingIdentity), field(5, u32(0))]);
console.log(`NODE setting-fact=${id('ferrolith/fact-id/v1', settingPre).toString('hex')}`);
