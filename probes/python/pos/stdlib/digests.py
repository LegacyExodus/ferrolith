import hashlib, hmac
import hashlib as hl
from hashlib import sha256, blake2b as b2
from hmac import new as mac

hashlib.md5(b"")
hashlib.sha1()
hl.sha224()
sha256(b"x").hexdigest()
hashlib.sha384()
hashlib.sha512()
hashlib.sha3_256()
hashlib.shake_128()
hashlib.blake2s()
b2(b"", key=K)
hashlib.new("sha512_256")
hashlib.new(name="MD4")
hashlib.new("whirlpool")
hashlib.file_digest(f, "sha1")
hashlib.file_digest(f, hashlib.sha256)
getattr(hashlib, "md5")()
hmac.new(k, m, hashlib.sha256)
mac(k, digestmod="sha1")
hmac.new(k, m)
hmac.digest(k, m, "SHA384")
hmac.HMAC(k, None, hashlib.new("md5"))
hashlib.pbkdf2_hmac("sha256", p, s, 1)
hashlib.scrypt(p, salt=s, n=2, r=8, p=1)
hmac.compare_digest(a, b)
