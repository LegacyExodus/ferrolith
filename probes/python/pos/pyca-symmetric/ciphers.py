from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import cmac, hashes, hmac, keywrap
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4, TripleDES

Cipher(algorithms.AES(key), modes.CBC(iv))
Cipher(algorithm=algorithms.AES256(key), mode=modes.GCM(iv, tag))
Cipher(TripleDES(key), modes.ECB())
Cipher(ARC4(key), mode=None)
Cipher(algorithms.Camellia(key), modes.OFB(iv))


def split(key, iv, how):
    aes = algorithms.AES(key)
    mode = modes.CTR(iv)
    Cipher(aes, mode)
    Cipher(how(key), modes.CTR(iv))
    Cipher(algorithms.AES(key), how)
    return algorithms.ChaCha20(key, iv)


AESGCM(key).encrypt(n, d, None)
AESGCM.generate_key(bit_length=128)
AESGCM.generate_key(bits)
ChaCha20Poly1305(key)
Fernet(key)
hashes.Hash(hashes.SHA256())
hashes.Hash(hashes.SM3())
hmac.HMAC(key, hashes.SHA512())
cmac.CMAC(algorithms.AES(key))
HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=b"")
PBKDF2HMAC(hashes.SHA1(), 32, salt, 1000)
Scrypt(salt=s, length=32, n=2, r=8, p=1)
keywrap.aes_key_wrap(kek, key)
keywrap.aes_key_unwrap_with_padding(kek, key)
Suite(KEM.MLKEM768, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
Suite(kem=KEM.MLKEM768_X25519, kdf=how, aead=AEAD.CHACHA20_POLY1305)
X963KDF(hashes.SHA256(), 32, None)
