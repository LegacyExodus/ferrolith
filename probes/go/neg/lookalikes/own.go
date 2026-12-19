package p

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"

	"example.com/crypto/md5"
	sha1 "example.com/sha1"
	rsa "golang.org/x/crypto/ssh"
)

func own(h struct{ sha256 hasher }) {
	md5.New()
	sha1.New()
	rsa.GenerateKey(nil, 2048)
	h.sha256.New()
	rand.Read(nil)
	subtle.ConstantTimeCompare(nil, nil)
	x509.ParseCertificate(nil)
	md5
}

type md5 struct{}
