package shared

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const encryptedSecretPrefix = "enc:v1:"

// SecretCipher provides AES-256-GCM authenticated encryption for sensitive secrets at rest
// (such as TOTP MFA secrets stored in PostgreSQL and Redis).
type SecretCipher struct {
	aead cipher.AEAD
}

// DeriveEncryptionKey turns a hex-encoded 32-byte key, base64-encoded 32-byte key,
// or high-entropy passphrase (>=32 chars) into a 32-byte AES-256 key.
func DeriveEncryptionKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("encryption key cannot be empty")
	}

	// 1. 64-char hex string -> 32 raw bytes
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}

	// 2. Standard base64 encoding of 32 bytes
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}

	// 3. Raw passphrase of at least 32 bytes -> domain-separated SHA-256
	if len(raw) < 32 {
		return nil, errors.New("encryption key must be a 32-byte hex/base64 key or at least 32 characters")
	}
	sum := sha256.Sum256([]byte("auth-api:secret-cipher:v1:" + raw))
	return sum[:], nil
}

// DeriveDevFallbackKey derives a deterministic AES-256 key from JWT_SECRET for local development
// when MFA_ENCRYPTION_KEY is not explicitly provided.
func DeriveDevFallbackKey(jwtSecret string) []byte {
	sum := sha256.Sum256([]byte("auth-api:mfa-dev-fallback:v1:" + jwtSecret))
	return sum[:]
}

// NewSecretCipher creates an AES-256-GCM cipher from a 32-byte key.
func NewSecretCipher(key []byte) (*SecretCipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secret cipher requires a 32-byte key, got %d bytes", len(key))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm aead: %w", err)
	}

	return &SecretCipher{aead: aead}, nil
}

// Encrypt encrypts plaintext using AES-256-GCM with a fresh random 96-bit nonce.
func (c *SecretCipher) Encrypt(plaintext string) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("secret cipher is not initialized")
	}

	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return encryptedSecretPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt verifies the authentication tag and decrypts an "enc:v1:" ciphertext.
func (c *SecretCipher) Decrypt(ciphertext string) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("secret cipher is not initialized")
	}

	if !strings.HasPrefix(ciphertext, encryptedSecretPrefix) {
		return "", errors.New("ciphertext missing expected encryption prefix")
	}

	encoded := strings.TrimPrefix(ciphertext, encryptedSecretPrefix)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}

	nonceSize := c.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("ciphertext too short")
	}

	nonce, payload := raw[:nonceSize], raw[nonceSize:]
	plaintext, err := c.aead.Open(nil, nonce, payload, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext: %w", err)
	}

	return string(plaintext), nil
}

// HashOpaqueToken computes the lowercase SHA-256 hex digest of an opaque token
// so Redis only stores hashed lookup keys instead of raw bearer/reset/refresh secrets.
func HashOpaqueToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}
