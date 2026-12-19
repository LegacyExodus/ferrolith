package p

import (
	"crypto/md5"
	"crypto/sha256"
)

func pointers(n int) {
	use(new(true), new("a"), new([]byte), new(map[string]int), new(n+1), new([]string{"b"}), new([]struct{}), new(*T), new(func() int), new(struct { a int }))
	use(new(sha256.Sum256(nil)))
	md5.New()
	if x := new(f(new(1), new(*T))); x != nil {
		md5.Sum(nil)
	}
}
