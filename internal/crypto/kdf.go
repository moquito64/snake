package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"io"

	"golang.org/x/crypto/hkdf"
)

func DeriveKeyFromPrivateKeyMaterial(privateKey ed25519.PrivateKey, salt []byte) ([]byte, error) {
	return hkdfKey(privateKey, "snake-local-store", salt)
}

func DeriveKeyFromToken(token string) ([]byte, error) {
	sum := sha256.Sum256([]byte(token))
	return hkdfKey(sum[:], "snake-token-wrap", nil)
}

func RandomKey() ([]byte, error) {
	key := make([]byte, KeySize)
	_, err := io.ReadFull(rand.Reader, key)
	return key, err
}

func hkdfKey(ikm []byte, info string, salt []byte) ([]byte, error) {
	key := make([]byte, KeySize)
	reader := hkdf.New(sha256.New, ikm, salt, []byte(info))
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, err
	}
	return key, nil
}
