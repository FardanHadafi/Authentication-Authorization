package shared

import (
	"testing"
	"time"
)

func TestConfig_Validate(t *testing.T) {
	validDev := Config{
		AppEnv:              "development",
		DBURL:               "postgres://user:pass@localhost:5432/db",
		DBQueryTimeout:      5 * time.Second,
		RedisAddr:           "localhost:6379",
		JWTSecret:           "0123456789abcdef0123456789abcdef",
		SMTPFrom:            "noreply@example.com",
		MaxRequestBodyBytes: 1024 * 1024,
	}

	if err := validDev.Validate(); err != nil {
		t.Fatalf("expected valid dev config, got %v", err)
	}

	// Short JWT_SECRET rejected
	shortJWT := validDev
	shortJWT.JWTSecret = "short"
	if err := shortJWT.Validate(); err == nil {
		t.Fatalf("expected short JWT_SECRET to fail validation")
	}

	// Invalid SMTP_FROM rejected
	badFrom := validDev
	badFrom.SMTPFrom = "not-an-email"
	if err := badFrom.Validate(); err == nil {
		t.Fatalf("expected invalid SMTP_FROM to fail validation")
	}

	// Production requires MFA_ENCRYPTION_KEY
	prodNoMFAKey := validDev
	prodNoMFAKey.AppEnv = "production"
	if err := prodNoMFAKey.Validate(); err == nil {
		t.Fatalf("expected production without MFA_ENCRYPTION_KEY to fail validation")
	}

	// Production with valid MFA_ENCRYPTION_KEY passes
	prodValid := prodNoMFAKey
	prodValid.MFAEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := prodValid.Validate(); err != nil {
		t.Fatalf("expected valid production config to pass, got %v", err)
	}
	if prodValid.EffectiveSMTPTLSPolicy() != "mandatory" {
		t.Fatalf("expected mandatory SMTP TLS in production, got %s", prodValid.EffectiveSMTPTLSPolicy())
	}
	if prodValid.EffectiveTraceSampleRatio() != 0.1 {
		t.Fatalf("expected 0.1 trace sample ratio in production, got %v", prodValid.EffectiveTraceSampleRatio())
	}
	if !prodValid.EffectiveCSRFEnforceDoubleSubmit() {
		t.Fatalf("expected CSRF double submit enforced by default in production")
	}

	// RedisOptions parses rediss:// TLS URL with password
	tlsCfg := validDev
	tlsCfg.RedisURL = "rediss://:s3cr3t@redis.example.com:6380/2"
	opts, err := tlsCfg.RedisOptions()
	if err != nil {
		t.Fatalf("failed to parse rediss URL: %v", err)
	}
	if opts.Addr != "redis.example.com:6380" || opts.Password != "s3cr3t" || opts.DB != 2 || opts.TLSConfig == nil {
		t.Fatalf("unexpected parsed Redis options: %+v", opts)
	}
}
