package p

import (
	"crypto"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	s3 "crypto/sha3"
	"crypto/sha512"
)

func digests(b, key []byte) {
	md5.New()
	_ = sha1.Sum(b)
	_ = sha256.Sum256(b)
	(sha256.New224()).Reset()
	sha512.New()
	sha512.Sum384(b)
	sha512.New512_256()
	s3.New256()
	s3.SumSHAKE128(b, 32)
	s3.NewCSHAKE128(nil, b)
	crypto.SHA1.New()

	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	hmac.Equal(mac.Sum(nil), b)
	hmac.New(crypto.SHA384.New, key)
	hmac.New(func() hash.Hash { return md5.New() }, key)
	hmac.New(rc4.NewCipher(key), key)
	hkdf.Key(sha512.New, b, nil, "info", 32)
	hkdf.Expand[*s3.SHA3](s3.New512, b, "info", 32)
	pbkdf2.Key(sha1.New, "password", b, 4096, 32)
}
