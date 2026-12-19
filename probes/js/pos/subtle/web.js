await crypto.subtle.digest("SHA-1", data);
const { subtle } = globalThis.crypto;
await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256" }, true, ["encrypt"]);
await subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt"]);
await subtle.sign({ name: "ECDSA", hash: { name: "SHA-384" } }, key, data);
await subtle.deriveKey({ name: "PBKDF2", salt, iterations: 1e5, hash: "SHA-256" }, base, { name: "AES-CBC", length: 256 }, false, ["encrypt"]);
await window.crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-521" }, false, ["deriveBits"]);
