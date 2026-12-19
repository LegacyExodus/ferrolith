const crypto = require("crypto");
function make(alg, n) {
  crypto.createHash(alg);
  crypto.createCipheriv(`aes-${n}-gcm`, k, iv);
  crypto.createHash("whirlpool");
  crypto.sign(null, data, key);
  crypto.createSign("sha256");
  crypto.diffieHellman({ privateKey, publicKey });
}
