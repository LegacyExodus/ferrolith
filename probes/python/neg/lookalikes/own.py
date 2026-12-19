import os.path as hashlib
from .hashlib import sha256
from myapp.hashlib import md5
from . import hmac
from cryptography import x509
from cryptography.hazmat.primitives import hashes as h
from cryptography.hazmat.primitives import serialization

hashlib.md5(b"")
sha256(b"")
md5(b"")
hmac.new(k, m, "md5")
x509.load_pem_x509_certificate(data)
h.Hash(a)
h.HashAlgorithm()
serialization.load_pem_private_key(data, None)
self.hashlib.md5()
