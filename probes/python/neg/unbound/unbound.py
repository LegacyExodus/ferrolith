hashlib.md5(b"")
sha256(b"")


def f(hmac):
    import hashlib_extra
    return hmac.new(k, m, "md5")
