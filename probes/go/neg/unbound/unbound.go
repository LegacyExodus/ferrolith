package p

import "crypto/tls"

func f() {
	md5.New()
	New()
	_ = Config{MinVersion: 771}
	_ = tls.Config{InsecureSkipVerify: true, MinVersion: 771}
}
