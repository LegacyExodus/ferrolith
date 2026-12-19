import hmac

from Crypto.Hash import HMAC, SHA256
from Crypto.Protocol.KDF import PBKDF2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV

NOTHING = None

AESSIV.generate_key(256)
AESSIV.generate_key(bit_length=384)
AESSIV.generate_key(512)
AESSIV.generate_key(128)
AESGCM.generate_key(256)

PBKDF2(b"p", b"s", 32, 1000, lambda p, s: HMAC.new(p, s, SHA256).digest())
PBKDF2(b"p", b"s", prf=lambda p, s: hmac.digest(p, s, "sha512"))
PBKDF2(b"p", b"s", 32, 1000, None)
PBKDF2(b"p", b"s", prf=NOTHING)
PBKDF2(b"p", b"s", prf=None, hmac_hash_module=SHA256)
PBKDF2(b"p", b"s", hmac_hash_module=NOTHING)
