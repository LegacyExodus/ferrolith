const { generateKeyPairSync, generateKeyPair, createECDH, getDiffieHellman, createDiffieHellman } = require("crypto");
generateKeyPairSync("rsa", { modulusLength: 2048 });
generateKeyPairSync("ec", { namedCurve: "prime256v1" });
generateKeyPair("ed25519", {}, done);
createECDH("secp256k1");
getDiffieHellman("modp14");
createDiffieHellman(1024);
generateKeyPairSync("dsa", { modulusLength: bits });
