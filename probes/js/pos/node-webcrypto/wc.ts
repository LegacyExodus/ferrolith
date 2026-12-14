import crypto = require("crypto");
const { webcrypto } = await import("node:crypto");
crypto.createHash("sha3-256" as string);
await webcrypto.subtle.encrypt({ name: "AES-CTR", counter, length: 128 }, key, data);
