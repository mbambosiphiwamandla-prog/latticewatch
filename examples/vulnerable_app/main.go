// Synthetic Go sample with intentionally outdated cryptography (demo fixture).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
)

func demo() {
	// planted: RSA and ECDSA key generation (LW-GO-001, LW-GO-002)
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// planted: MD5 (LW-GO-003)
	_ = md5.New()
}
