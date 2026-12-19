import hashlib
from settings import ALGORITHM
import settings

A = "sha256"
B = A
FIRST = SECOND = "md5"

hashlib.new(A)
hashlib.new(B)
hashlib.new(FIRST)
hashlib.new(("sha1"))
hashlib.new(r'sha384')
hashlib.new("""md5""")
hashlib.new(ALGORITHM)
hashlib.new(settings.ALGORITHM)
hashlib.new(self.algorithm)
hashlib.new(f"sha{n}")
hashlib.new("sha" "256")
hashlib.new("sha\x31")
hashlib.new("sha" + size)
hashlib.new(**options)
hashlib.new(undefined)
hashlib.new(5)
