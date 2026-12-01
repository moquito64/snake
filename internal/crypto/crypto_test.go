package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := Encrypt(key, []byte("top-secret"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := Decrypt(key, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "top-secret" {
		t.Fatalf("unexpected plaintext %q", plaintext)
	}
}

func TestDeriveKeyFromPrivateKeyMaterialDeterministic(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	first, err := DeriveKeyFromPrivateKeyMaterial(privateKey, salt)
	if err != nil {
		t.Fatal(err)
	}
	second, err := DeriveKeyFromPrivateKeyMaterial(privateKey, salt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("expected deterministic key derivation with same salt")
	}
	// Different salt must produce a different key.
	otherSalt, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	third, err := DeriveKeyFromPrivateKeyMaterial(privateKey, otherSalt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, third) {
		t.Fatal("expected different keys for different salts")
	}
}
