package p

import (
	. "crypto/aes"
	. "crypto/cipher"
	. "crypto/tls"
	_ "crypto/md5"
	sha "crypto/sha256"
	. "fmt"
)

func dot(key []byte) {
	block, _ := NewCipher(key)
	NewGCM(block)
	Println(Config{MinVersion: VersionTLS11})
	sha.Sum256(key)
	md5.New()
	sha256.New()
	type Config struct{ MinVersion uint16 }
	_ = Config{MinVersion: VersionTLS10}
}
