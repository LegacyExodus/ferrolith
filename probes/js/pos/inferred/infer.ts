export function digest(c: any, data: string) {
  return c.createHash("md5").update(data).digest("hex");
}
export class Box {
  run() { return this.subtle.encrypt({ name: "RSA-OAEP" }, this.key, this.data); }
}
argon2Sync("argon2id", params);
crypto.generateKeyPairSync("x25519");
