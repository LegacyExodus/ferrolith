package p

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

const bits = 3072

func keys(pub *rsa.PublicKey, b []byte, c elliptic.Curve) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa.GenerateMultiPrimeKey(rand.Reader, 3, bits)
	rsa.SignPKCS1v15(nil, priv, crypto.SHA256, b)
	rsa.VerifyPSS(pub, crypto.SHA512, b, b, &rsa.PSSOptions{Hash: crypto.SHA384})
	rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, b, nil)
	rsa.DecryptPKCS1v15(nil, priv, b)
	opts := &rsa.OAEPOptions{Hash: crypto.SHA1}
	rsa.EncryptOAEPWithOptions(nil, pub, b, opts)
	priv.Sign(nil, b, &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256})
	priv.Decrypt(nil, b, &rsa.OAEPOptions{})

	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	ecdsa.GenerateKey(c, rand.Reader)
	curve := elliptic.P521()
	ecdsa.GenerateKey(curve, rand.Reader)
	ecdsa.VerifyASN1(nil, b, b)
	_ = ecdsa.PublicKey{Curve: elliptic.P384(), X: nil}
	_ = ecdsa.PublicKey{}
	elliptic.Unmarshal(elliptic.P256(), b)
	elliptic.GenerateKey(elliptic.P384(), rand.Reader)
	if c == elliptic.P256() {
		return
	}
	switch c {
	case elliptic.P224(), elliptic.P384():
	}

	ecdh.X25519().GenerateKey(rand.Reader)
	ecdh.P521()
	ed25519.Sign(ed25519.NewKeyFromSeed(b), b)
	dsa.GenerateParameters(nil, rand.Reader, dsa.L2048N256)
}
