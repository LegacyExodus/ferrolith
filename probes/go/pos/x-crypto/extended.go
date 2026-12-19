package p

import (
	"crypto/aes"
	"crypto/sha256"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/nacl/auth"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/ripemd160"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
	"golang.org/x/crypto/twofish"
	"golang.org/x/crypto/xts"
)

func more(p, salt, key []byte, f func([]byte) (cipher.Block, error)) {
	pbkdf2.Key(p, salt, 4096, 32, sha256.New)
	hkdf.New(sha3.New256, p, salt, nil)
	scrypt.Key(p, salt, 32768, 8, 1, 32)
	bcrypt.GenerateFromPassword(p, 12)
	argon2.Key(p, salt, 3, 32, 4, 32)
	argon2.IDKey(p, salt, 1, 64, 4, 32)
	blake2b.New256(nil)
	blake2b.New(32, key)
	blake2s.New128(key)
	md4.New()
	ripemd160.New()
	sha3.NewLegacyKeccak256()
	chacha20poly1305.New(key)
	chacha20poly1305.NewX(key)
	curve25519.X25519(p, curve25519.Basepoint)
	secretbox.Seal(nil, p, nil, nil)
	box.Seal(nil, p, nil, nil, nil)
	auth.Sum(p, nil)
	twofish.NewCipher(key)
	xts.NewCipher(aes.NewCipher, key)
	xts.NewCipher(f, key)
}
