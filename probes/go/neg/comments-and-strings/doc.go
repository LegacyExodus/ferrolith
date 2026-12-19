// Package p is no "crypto/md5" user: md5.New()
package p

import (
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha256"
)

// md5.New()
var s = "md5.New()"
var raw = `sha256.New()`
var _ [md5.Size]byte
var key *rsa.PrivateKey

const n = sha256.BlockSize

func is(k any) bool {
	_, ok := k.(*rsa.PublicKey)
	return ok && len(s) == md5.Size
}
