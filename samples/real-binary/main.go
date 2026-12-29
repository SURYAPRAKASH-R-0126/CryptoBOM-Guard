package main

import (
	"crypto/aes"
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"fmt"
)

// Intentionally uses legacy/quantum-vulnerable stdlib crypto so CryptoBOM-Guard
// can scan a REAL compiled Linux ELF binary (not just a synthetic byte fixture).
func main() {
	h1 := md5.Sum([]byte("demo"))
	h2 := sha1.Sum([]byte("demo"))
	block, _ := des.NewCipher([]byte("12345678"))
	aesBlock, _ := aes.NewCipher([]byte("0123456789abcdef"))
	stream, _ := rc4.NewCipher([]byte("secretkey"))
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	fmt.Println(len(h1), len(h2), block != nil, aesBlock != nil, stream != nil, key != nil)
}
