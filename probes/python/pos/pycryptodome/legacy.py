from Crypto.Cipher import AES, ARC4, CAST, DES3, PKCS1_OAEP
from Crypto.Hash import HMAC, SHA256, SHA512
from Crypto.Protocol.KDF import HKDF, PBKDF2
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import DSS, pkcs1_15
from Cryptodome.Cipher import AES as AESX
import Crypto.Hash.MD5

AES.new(key, AES.MODE_CBC, iv)
AESX.new(key, mode=AESX.MODE_GCM)
AES.new(key)
AES.new(key, *rest)
DES3.new(key, how)
CAST.new(key, CAST.MODE_ECB)
ARC4.new(key)
PKCS1_OAEP.new(rsa)
PKCS1_OAEP.new(rsa, SHA256)
Crypto.Hash.MD5.new(b"")
SHA512.new(b"")
SHA512.new(truncate="256")
HMAC.new(key, digestmod=SHA256)
HMAC.new(key)
PBKDF2(pw, salt)
PBKDF2(pw, salt, hmac_hash_module=SHA512)
HKDF(m, 32, salt, SHA256)
RSA.generate(1024)
ECC.generate(curve="p256")
ECC.generate(curve="NIST P-384")
ECC.generate(curve="Ed25519")
DSS.new(key, "fips-186-3")
pkcs1_15.new(key)
