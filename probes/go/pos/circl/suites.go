package p

import (
	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/schemes"
	"github.com/cloudflare/circl/sign/dilithium/mode2"
	"github.com/cloudflare/circl/sign/dilithium/mode2/internal"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	signs "github.com/cloudflare/circl/sign/schemes"
	"github.com/cloudflare/circl/sign/slhdsa"
)

func circl(b []byte, id slhdsa.ID, name string) {
	mlkem1024.GenerateKeyPair(nil)
	kyber768.Scheme()
	hybrid.X25519MLKEM768()
	mldsa44.Verify(nil, b, nil, b)
	slhdsa.GenerateKey(nil, slhdsa.SHAKE_192f)
	slhdsa.GenerateKey(nil, id)
	ed448.Sign(nil, b, "")
	mode2.SignTo(nil, b, b)
	internal.SignTo(nil, b, b)
	x448.Shared(nil, nil, nil)
	schemes.ByName("ML-KEM-512")
	signs.ByName(`Ed25519-Dilithium2`)
	signs.ByName(name)
	hpke.NewSuite(
		hpke.KEM_X25519_HKDF_SHA256,
		hpke.KDF_HKDF_SHA256,
		hpke.AEAD_AES256GCM,
	)
	hpke.NewSuite(hpke.KEM_XWING, parts...)
	hpke.NewSuite(parts())
}
