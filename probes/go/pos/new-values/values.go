package values

import (
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"hash"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
)

type pair struct{ a, b int }

func forms(p *int, cond bool) {
	_ = new([]byte("abc"))
	_ = new(func(int) (hash.Hash, error) { return md5.New(), nil })
	_ = new(func() map[string]int { return nil })
	_ = new(struct{ A int }{1})
	_ = new(*p + 1)
	_ = new(map[string]struct{}{})
	_ = new((<-chan int)(nil))
	_ = new([2]pair{})
	// Types, as before Go 1.26.
	_ = new([]struct{ A []int })
	_ = new(map[string][]pair)
	_ = new(func(int) (chan<- int, error))
	_ = new(*pair)
	_ = new(interface{ M() })
	sha256.New()
}

func options(key *rsa.PrivateKey, digest, secret []byte) {
	rsa.DecryptOAEP(sha256.New(), nil, key, digest, nil)
	rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, new(rsa.PSSOptions{SaltLength: 32}))
	key.Decrypt(nil, digest, new(rsa.OAEPOptions{Hash: crypto.SHA384}))
}

func blake(key []byte) {
	blake2b.New256(nil)
	blake2b.New256([]byte{})
	blake2b.New256([]byte(nil))
	blake2b.New512([]byte("a key"))
	blake2b.New512([]byte{1, 2})
	blake2b.New384(key)
	var none []byte = nil
	blake2b.New256(none)
	blake2s.New256(make([]byte, 32))
}

func old(c *x509.Certificate) {
	c.CheckSignature(x509.MD2WithRSA, nil, nil)
	c.CheckSignature(x509.MD5WithRSA, nil, nil)
}
