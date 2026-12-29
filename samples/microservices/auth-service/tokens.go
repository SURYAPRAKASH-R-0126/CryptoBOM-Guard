package auth

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func LegacyTokenSetup(key []byte) error {
	_ = md5.New()
	_ = sha1.New()
	_, _ = rc4.NewCipher(key)
	_, err := rsa.GenerateKey(rand.Reader, 1024)
	_ = tls.Config{MinVersion: tls.VersionTLS10}
	return err
}
