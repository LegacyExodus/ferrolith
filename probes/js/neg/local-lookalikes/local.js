const crypto = { createHash(x) { return x; } };
crypto.createHash("md5");
const subtle = { sign(a, b) { return a; } };
subtle.sign("HMAC", k);
const createHash = (x) => x;
createHash("sha1");
