package p

import (
	"crypto"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
)

var table = map[crypto.Hash]string{crypto.SHA512: "long"}
var maker = map[string]any{"old": md5.New}

func passed(signer crypto.Signer, h crypto.Hash, b []byte) func() hash.Hash {
	signer.Sign(nil, b, crypto.SHA256)
	_ = x509.Certificate{
		SignatureAlgorithm: x509.SHA1WithRSA,
	}
	list(x509.ECDSAWithSHA384, x509.SHA512WithRSAPSS)
	alg := x509.PureEd25519
	list(x509.MD2WithRSA, x509.MLDSA65)
	switch {
	case h == crypto.SHA1, alg == x509.SHA256WithRSA:
	}
	switch h {
	case crypto.MD5:
	}
	crypto.SHA224.Size()
	list(x509.UnknownSignatureAlgorithm, crypto.Hash(0), x509.NewCertPool)
	return sha256.New224
}
