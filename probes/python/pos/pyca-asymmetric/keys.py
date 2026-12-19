from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

BITS = 3072

rsa.generate_private_key(65537, 2048)
rsa.generate_private_key(public_exponent=3, key_size=BITS)
rsa.generate_private_key(65537, int(size))
dsa.generate_private_key(0x400)
dh.generate_parameters(generator=2, key_size=2_048)
ec.generate_private_key(ec.SECP256R1())
ec.derive_private_key(7, ec.SECP256K1())
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECT283K1(), raw)
ec.generate_private_key(curve())
key.sign(data, ec.ECDSA(hashes.SHA256()))
key.exchange(ec.ECDH(), peer)
key.sign(d, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA384())
key.encrypt(d, padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA1(), None))
key.verify(s, d, padding.PKCS1v15(), hashes.MD5())
Ed25519PrivateKey.generate()
X25519PrivateKey.generate()
X25519PublicKey.from_public_bytes(raw)
MLKEM768PrivateKey.generate()
MLDSA65PrivateKey.from_seed_bytes(seed)
