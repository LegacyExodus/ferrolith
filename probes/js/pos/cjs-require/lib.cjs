const crypto = require("crypto");
const { pbkdf2Sync, createDecipheriv: dec } = require("node:crypto");
crypto.createHash("sha256").update(x).digest("hex");
pbkdf2Sync(password, salt, 100000, 32, "sha512");
dec("des-ede3-cbc", key, iv);
if (!ok) return;
crypto.publicEncrypt(key, data);
