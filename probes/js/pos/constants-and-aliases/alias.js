import crypto from "node:crypto";
const ALG = "sha1";
const h = crypto.createHash;
const k = crypto;
h(ALG);
k.createCipheriv(CIPHER, key, iv);
let mode = "aes-128-ecb";
mode = pick();
crypto.createCipheriv(mode, key, null);
