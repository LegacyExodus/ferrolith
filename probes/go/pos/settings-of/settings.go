package settings

import "crypto/tls"

// Its fields may reach a tls.Config, or not.
type Options struct {
	CurvePreferences []tls.CurveID
	CipherSuites     []uint16
	MinVersion       uint16
}

var ours = Options{
	CurvePreferences: []tls.CurveID{tls.X25519},
	CipherSuites:     []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
	MinVersion:       tls.VersionTLS10,
}

var theirs = &tls.Config{
	CurvePreferences: []tls.CurveID{tls.CurveP256},
	CipherSuites:     []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	MinVersion:       tls.VersionTLS12,
}

var made = new(tls.Config{
	CurvePreferences: []tls.CurveID{tls.CurveP384},
})

var groups = []tls.CurveID{tls.CurveP521}
