const crypto = process.getBuiltinModule("node:crypto");
crypto.createCipheriv("des3", key, iv);
crypto.createCipheriv("rc2-40", key, iv);
crypto.createCipheriv("des3-wrap", key, iv);
crypto.createSign("RSA-SHA256");
await crypto.subtle.digest("cSHAKE128", data);
await crypto.subtle.encapsulateKey({ name: "ML-KEM-768" }, pub, { name: "AES-GCM" }, false, ["encrypt"]);
await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-512", length: 512 }, false, ["sign"]);
await crypto.subtle.sign({ name: "HMAC", length: 512 }, key, data);
