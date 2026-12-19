const { subtle } = globalThis.crypto;
const params = { name: "HMAC", hash: "SHA-256" };
await subtle.sign(params, key, a);
await subtle.sign(params, key, b);
