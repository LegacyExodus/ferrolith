package p

import (
	"crypto/rsa"
	"crypto/sha256"

	"example.com/config"
)

const (
	a, b = 2048, 0x1000
	c
	d = b
)

var shared = sha256.New224

func sizes(args []any) {
	rsa.GenerateKey(nil, 0b100000000000)
	rsa.GenerateKey(nil, 0o4000)
	rsa.GenerateKey(nil, 04000)
	rsa.GenerateKey(nil, 3_072)
	rsa.GenerateKey(nil, (d))
	rsa.GenerateKey(nil, a)
	rsa.GenerateKey(nil, c)
	rsa.GenerateKey(nil, elsewhere)
	rsa.GenerateKey(nil, config.Bits)
	rsa.GenerateKey(nil, 2*1024)
	rsa.GenerateKey(nil, 99999999999999999999)
	rsa.GenerateKey(args...)
	rsa.GenerateKey(both())
	rsa.GenerateKey(nil, /* bits */ 1024)
	n, m := 2048, 1024
	rsa.GenerateKey(nil, m)
	_, e := pair()
	rsa.GenerateKey(nil, e)
	make := sha256.New
	make()
	shared()
	var double = 1024
	var double = 2048
	rsa.GenerateKey(nil, double)
	hashes[0]()
	_ = n
}
