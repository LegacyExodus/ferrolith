package p

import "crypto/tls"

var preferred = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.CurveP256,
}

func server(min uint16) *tls.Config {
	c := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveID(4587),
		},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_RC4_128_SHA,
		},
	}
	c.CipherSuites = []uint16{tls.TLS_AES_128_GCM_SHA256, 0x1302}
	c.MinVersion = tls.VersionSSL30
	c.MaxVersion = min
	_ = Options{MinVersion: tls.VersionTLS10}
	_ = tls.Config{CipherSuites: []uint16{tls.TLS_AES_256_GCM_SHA384, 0x1303}}
	_ = []uint16{tls.VersionTLS12, 1}
	_ = []uint16{1, 2}
	if min < tls.VersionTLS12 {
		return nil
	}
	return c
}
