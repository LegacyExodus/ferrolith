package p

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
)

func pq(seed []byte, given mldsa.Parameters, curve ecdh.Curve) {
	mlkem.GenerateKey768()
	mlkem.NewEncapsulationKey1024(seed)
	mldsa.GenerateKey(mldsa.MLDSA65())
	set := mldsa.MLDSA87()
	mldsa.NewPrivateKey(set, seed)
	mldsa.GenerateKey(given)
	mldsa.Verify(nil, seed, seed, nil)
	use(mldsa.MLDSA44())

	kem := hpke.DHKEM(ecdh.X25519())
	hpke.DHKEM(curve)
	hpke.MLKEM768()
	hpke.MLKEM768X25519()
	hpke.NewSender(nil, hpke.HKDFSHA384(), hpke.AES128GCM(), nil)
	hpke.ExportOnly()
	_ = kem
}
