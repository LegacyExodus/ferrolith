package p

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
)

func seal(key, iv []byte, given cipher.Block) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	cipher.NewCTR(block, iv)
	cipher.NewCBCEncrypter(block, iv)
	old, _ := des.NewTripleDESCipher(key)
	cipher.NewCBCDecrypter(old, iv)
	cipher.NewOFB(given, iv)
	stream, _ := rc4.NewCipher(key)
	stream.XORKeyStream(iv, iv)
	return cipher.NewGCMWithNonceSize(block, 16)
}

func alone(key, b []byte) {
	block, _ := des.NewCipher(key)
	block.Encrypt(b, b)
}

func late(key, iv []byte, small bool) {
	var block cipher.Block
	block, _ = aes.NewCipher(key)
	cipher.NewCFBEncrypter(block, iv)

	var again cipher.Block
	again, err := aes.NewCipher(key)
	cipher.NewGCM(again)
	var twice cipher.Block
	twice, err = aes.NewCipher(key)
	twice, err = des.NewCipher(key)
	cipher.NewGCM(twice)

	other, _ := aes.NewCipher(key)
	if small {
		other, _ = des.NewCipher(key)
	}
	cipher.NewGCM(other)
	cipher.NewGCM(mine(key))
}
