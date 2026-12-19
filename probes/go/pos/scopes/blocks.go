package p

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
)

func shadows(key []byte, sha256 hasher) {
	sha256.New()
	hmac := hmac.New(nil, key)
	hmac.New(nil, key)
}

func blocks(key []byte) (hmac int) {
	{
		sha256 := other{}
		sha256.New()
	}
	sha256.New()
	if rsa := key; len(rsa) > 0 {
		rsa.GenerateKey(nil, 1)
	} else {
		rsa.GenerateKey(nil, 2)
	}
	rsa.GenerateKey(nil, 1536)
	for _, sha256 := range key {
		sha256.New()
	}
	for rsa := range key {
		rsa.GenerateKey(nil, 1)
	}
	switch rsa := any(key).(type) {
	case int:
		rsa.GenerateKey(nil, 3)
	}
	select {
	case sha256 := <-ch:
		sha256.New()
	default:
		sha256.New()
	}
	hmac.New(nil, key)
	func(rsa *thing) { rsa.GenerateKey(nil, 4) }(nil)
	type sha256 struct{}
	sha256.New(sha256{})
	return
}

func (rsa *thing) method(size int) {
	rsa.GenerateKey(nil, size)
}

func sizes(n int) {
	rsa.GenerateKey(nil, size)
	size := 1024
	rsa.GenerateKey(nil, size)
	if n > 0 {
		size := 512
		rsa.GenerateKey(nil, size)
	} else {
		size := 512
		size, n := 768, 1
		rsa.GenerateKey(nil, size)
		_ = n
	}
	written := 1024
	func() { written = 2048 }()
	rsa.GenerateKey(nil, written)
	counted := 1024
	counted++
	rsa.GenerateKey(nil, counted)
	flagged := 1024
	parse(&flagged)
	rsa.GenerateKey(nil, flagged)
	ranged := 1024
	for ranged = range 3 {
	}
	rsa.GenerateKey(nil, ranged)
	added := 1024
	added += 1024
	rsa.GenerateKey(nil, added)
	var empty int
	empty += 1024
	rsa.GenerateKey(nil, empty)
	rsa.GenerateKey(nil, loose)
}

func repeated() {
	const (
		x = "a"
		sha256
	)
	sha256.New()
}

func result() (rsa thing) {
	rsa.GenerateKey(nil, 1)
	return
}

func generic[rsa any](x rsa) {
	rsa.GenerateKey(nil, 1)
}

const size = 4096

var loose = 1536
