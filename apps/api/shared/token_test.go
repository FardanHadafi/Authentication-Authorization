package shared

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestJWTManager_GenerateAndValidate(t *testing.T) {
	secret := []byte("super-secret-signing-key-with-at-least-32-bytes!")
	tm := NewTokenManager(secret, 15*time.Minute, "auth-api")

	userID := uuid.New()
	tokenStr, expiresAt, err := tm.GenerateAccessToken(userID, "alice@example.com", "admin", 3)
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}
	if tokenStr == "" {
		t.Fatalf("expected non-empty token string")
	}
	if time.Until(expiresAt) < 14*time.Minute {
		t.Fatalf("unexpected expiresAt: %v", expiresAt)
	}

	claims, err := tm.ValidateAccessToken(tokenStr)
	if err != nil {
		t.Fatalf("expected valid token, got err: %v", err)
	}
	if claims.UserID != userID || claims.Email != "alice@example.com" || claims.Role != "admin" || claims.TokenVersion != 3 {
		t.Fatalf("claims mismatch: %+v", claims)
	}
	if claims.ID == "" {
		t.Fatalf("expected non-empty JTI")
	}

	// Wrong secret must fail
	otherTM := NewTokenManager([]byte("different-signing-key-with-at-least-32-bytes!!"), 15*time.Minute, "auth-api")
	if _, err := otherTM.ValidateAccessToken(tokenStr); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken with wrong secret, got %v", err)
	}

	// Expired token must return ErrExpiredToken
	expiredTM := NewTokenManager(secret, -1*time.Minute, "auth-api")
	expiredToken, _, err := expiredTM.GenerateAccessToken(userID, "alice@example.com", "member", 1)
	if err != nil {
		t.Fatalf("failed to generate expired token: %v", err)
	}
	if _, err := tm.ValidateAccessToken(expiredToken); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}

	// Algorithm confusion ("none") must fail
	unsignedToken := jwt.NewWithClaims(jwt.SigningMethodNone, JWTClaims{
		UserID: userID,
		Email:  "evil@example.com",
		Role:   "admin",
	})
	noneStr, _ := unsignedToken.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if _, err := tm.ValidateAccessToken(noneStr); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected alg=none token to fail with ErrInvalidToken, got %v", err)
	}

	// Refresh tokens must be 64 hex chars and unique
	r1, err := tm.GenerateRefreshToken()
	if err != nil || len(r1) != 64 {
		t.Fatalf("expected 64-char refresh token, got len=%d err=%v", len(r1), err)
	}
	r2, err := tm.GenerateRefreshToken()
	if err != nil || r1 == r2 {
		t.Fatalf("expected unique refresh tokens")
	}
}
