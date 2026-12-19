import hashlib
from hashlib import sha512

HASHES = {"old": hashlib.md5, "new": sha512}
sign(data, hashfunc=hashlib.sha1)
hasher = hashlib.sha256
hasher(b"")
kept = hashlib.sha384
if hasher is hashlib.sha224:
    pass
NAMES = {hashlib.sha512: "long"}


def f(h: hashlib.sha3_256, g=hashlib.sha3_224):
    return hashlib.sha3_384 if h else None
