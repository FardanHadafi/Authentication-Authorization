package shared

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestSecretCipher_EncryptDecrypt(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	cipher, err := NewSecretCipher(key)
	if err != nil {
		t.Fatalf("failed to create cipher: %v", err)
	}

	secret := "JBSWY3DPEHPK3PXP"
	enc1, err := cipher.Encrypt(secret)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	enc2, err := cipher.Encrypt(secret)
	if err != nil {
		t.Fatalf("second encrypt failed: %v", err)
	}

	if !strings.HasPrefix(enc1, "enc:v1:") {
		t.Fatalf("expected enc:v1: prefix, got %s", enc1)
	}
	if enc1 == enc2 {
		t.Fatalf("expected unique ciphertexts due to random nonces")
	}
	if strings.Contains(enc1, secret) {
		t.Fatalf("ciphertext must not contain plaintext secret")
	}

	dec, err := cipher.Decrypt(enc1)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if dec != secret {
		t.Fatalf("expected %q, got %q", secret, dec)
	}

	// Tampered ciphertext must fail authentication tag check
	tampered := enc1[:len(enc1)-2] + "AA"
	if _, err := cipher.Decrypt(tampered); err == nil {
		t.Fatalf("expected tampered ciphertext to fail decryption")
	}

	// Unprefixed plaintext must be rejected
	if _, err := cipher.Decrypt(secret); err == nil {
		t.Fatalf("expected raw plaintext without enc:v1: prefix to be rejected")
	}

	// Different key must fail
	otherKey := make([]byte, 32)
	otherKey[0] = key[0] ^ 0xFF
	otherCipher, _ := NewSecretCipher(otherKey)
	if _, err := otherCipher.Decrypt(enc1); err == nil {
		t.Fatalf("expected decryption with wrong key to fail")
	}
}

func TestDeriveEncryptionKey(t *testing.T) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)

	hexKey, err := DeriveEncryptionKey(hex.EncodeToString(raw))
	if err != nil || len(hexKey) != 32 {
		t.Fatalf("expected 32-byte key from hex, got len=%d err=%v", len(hexKey), err)
	}

	b64Key, err := DeriveEncryptionKey(base64.StdEncoding.EncodeToString(raw))
	if err != nil || len(b64Key) != 32 {
		t.Fatalf("expected 32-byte key from base64, got len=%d err=%v", len(b64Key), err)
	}

	passKey, err := DeriveEncryptionKey("a-very-strong-production-passphrase-at-least-32-chars!")
	if err != nil || len(passKey) != 32 {
		t.Fatalf("expected 32-byte key from passphrase, got len=%d err=%v", len(passKey), err)
	}

	if _, err := DeriveEncryptionKey("too-short"); err == nil {
		t.Fatalf("expected short key to be rejected")
	}
	if _, err := DeriveEncryptionKey(""); err == nil {
		t.Fatalf("expected empty key to be rejected")
	}
}

func TestHashOpaqueToken(t *testing.T) {
	h1 := HashOpaqueToken("my-secret-token")
	h2 := HashOpaqueToken("  my-secret-token  ")
	h3 := HashOpaqueToken("different-token")

	if len(h1) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d", len(h1))
	}
	if h1 != h2 {
		t.Fatalf("expected whitespace-trimmed tokens to hash identically")
	}
	if h1 == h3 {
		t.Fatalf("expected distinct tokens to produce distinct hashes")
	}
}
