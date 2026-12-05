package shared

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/hibiken/asynq"
	"github.com/joho/godotenv"
	"github.com/redis/go-redis/v9"
)

const MinJWTSecretLength = 32

// Config encapsulates all application environment configurations with defaults, type-safety, and validation.
type Config struct {
	AppEnv                  string        `env:"APP_ENV" envDefault:"development"`
	AppURL                  string        `env:"APP_URL" envDefault:"http://localhost:8080"`
	FrontendURL             string        `env:"FRONTEND_URL" envDefault:"http://localhost:5173"`
	APIPort                 string        `env:"API_PORT" envDefault:"8080"`
	MetricsAddr             string        `env:"METRICS_ADDR" envDefault:"127.0.0.1:9091"`
	DBURL                   string        `env:"DB_URL,required"`
	DBQueryTimeout          time.Duration `env:"DB_QUERY_TIMEOUT" envDefault:"5s"`
	RedisURL                string        `env:"REDIS_URL"`
	RedisAddr               string        `env:"REDIS_ADDR" envDefault:"localhost:6379"`
	RedisPassword           string        `env:"REDIS_PASSWORD"`
	RedisDB                 int           `env:"REDIS_DB" envDefault:"0"`
	RedisTLS                bool          `env:"REDIS_TLS" envDefault:"false"`
	JWTSecret               string        `env:"JWT_SECRET,required"`
	JWTIssuer               string        `env:"JWT_ISSUER" envDefault:"auth-api"`
	MFAEncryptionKey        string        `env:"MFA_ENCRYPTION_KEY"`
	TOTPIssuer              string        `env:"TOTP_ISSUER" envDefault:"AuthAPI"`
	SMTPHost                string        `env:"SMTP_HOST" envDefault:"localhost"`
	SMTPPort                int           `env:"SMTP_PORT" envDefault:"1025"`
	SMTPFrom                string        `env:"SMTP_FROM" envDefault:"noreply@example.com"`
	SMTPUsername            string        `env:"SMTP_USERNAME"`
	SMTPPassword            string        `env:"SMTP_PASSWORD"`
	SMTPTLSPolicy           string        `env:"SMTP_TLS_POLICY"`
	SMTPTimeout             time.Duration `env:"SMTP_TIMEOUT" envDefault:"10s"`
	TempoEndpoint           string        `env:"TEMPO_ENDPOINT" envDefault:"127.0.0.1:4317"`
	TempoTLS                bool          `env:"TEMPO_TLS" envDefault:"false"`
	TraceSampleRatio        *float64      `env:"TRACE_SAMPLE_RATIO"`
	LogDir                  string        `env:"LOG_DIR"`
	CSRFAllowedOrigins      []string      `env:"CSRF_ALLOWED_ORIGINS" envSeparator:","`
	CSRFEnforceDoubleSubmit *bool         `env:"CSRF_ENFORCE_DOUBLE_SUBMIT"`
	TrustedProxies          []string      `env:"TRUSTED_PROXIES" envSeparator:"," envDefault:"127.0.0.1/32,::1/128"`
	MaxRequestBodyBytes     int64         `env:"MAX_REQUEST_BODY_BYTES" envDefault:"1048576"`
}

// IsProduction returns true when APP_ENV is "production" (case-insensitive).
func (c Config) IsProduction() bool {
	return strings.EqualFold(strings.TrimSpace(c.AppEnv), "production")
}

// EffectiveTraceSampleRatio returns the configured sampling ratio, defaulting to
// 1.0 in non-production environments and 0.1 in production.
func (c Config) EffectiveTraceSampleRatio() float64 {
	if c.TraceSampleRatio != nil && *c.TraceSampleRatio >= 0 && *c.TraceSampleRatio <= 1 {
		return *c.TraceSampleRatio
	}
	if c.IsProduction() {
		return 0.1
	}
	return 1.0
}

// EffectiveSMTPTLSPolicy returns the SMTP TLS mode, defaulting to "mandatory" in
// production and "opportunistic" in non-production environments.
func (c Config) EffectiveSMTPTLSPolicy() string {
	policy := strings.ToLower(strings.TrimSpace(c.SMTPTLSPolicy))
	if policy != "" {
		return policy
	}
	if c.IsProduction() {
		return "mandatory"
	}
	return "opportunistic"
}

// EffectiveCSRFEnforceDoubleSubmit returns whether CSRF double-submit cookies are strictly required.
func (c Config) EffectiveCSRFEnforceDoubleSubmit() bool {
	if c.CSRFEnforceDoubleSubmit != nil {
		return *c.CSRFEnforceDoubleSubmit
	}
	return c.IsProduction()
}

// RedisOptions constructs hardened go-redis client options supporting REDIS_URL (including rediss://)
// as well as individual REDIS_ADDR / REDIS_PASSWORD / REDIS_DB / REDIS_TLS settings.
func (c Config) RedisOptions() (*redis.Options, error) {
	var opts *redis.Options
	if strings.TrimSpace(c.RedisURL) != "" {
		parsed, err := redis.ParseURL(strings.TrimSpace(c.RedisURL))
		if err != nil {
			return nil, fmt.Errorf("parse REDIS_URL: %w", err)
		}
		opts = parsed
	} else {
		opts = &redis.Options{
			Addr:     c.RedisAddr,
			Password: c.RedisPassword,
			DB:       c.RedisDB,
		}
	}

	if opts.Password == "" && c.RedisPassword != "" {
		opts.Password = c.RedisPassword
	}
	if c.RedisTLS && opts.TLSConfig == nil {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	// Production-safe network timeouts
	if opts.DialTimeout == 0 {
		opts.DialTimeout = 5 * time.Second
	}
	if opts.ReadTimeout == 0 {
		opts.ReadTimeout = 3 * time.Second
	}
	if opts.WriteTimeout == 0 {
		opts.WriteTimeout = 3 * time.Second
	}

	return opts, nil
}

// AsynqRedisOpt builds matching Asynq Redis connection options (including password and TLS).
func (c Config) AsynqRedisOpt() (asynq.RedisClientOpt, error) {
	opts, err := c.RedisOptions()
	if err != nil {
		return asynq.RedisClientOpt{}, err
	}
	return asynq.RedisClientOpt{
		Addr:         opts.Addr,
		Username:     opts.Username,
		Password:     opts.Password,
		DB:           opts.DB,
		DialTimeout:  opts.DialTimeout,
		ReadTimeout:  opts.ReadTimeout,
		WriteTimeout: opts.WriteTimeout,
		TLSConfig:    opts.TLSConfig,
	}, nil
}

// Validate checks security-critical invariants before allowing the server to boot.
func (c Config) Validate() error {
	if len(c.JWTSecret) < MinJWTSecretLength {
		return fmt.Errorf("JWT_SECRET must be at least %d characters long", MinJWTSecretLength)
	}

	if _, err := mail.ParseAddress(c.SMTPFrom); err != nil {
		return fmt.Errorf("SMTP_FROM %q is not a valid email address: %w", c.SMTPFrom, err)
	}

	if c.MaxRequestBodyBytes <= 0 {
		return errors.New("MAX_REQUEST_BODY_BYTES must be positive")
	}

	if c.DBQueryTimeout <= 0 {
		return errors.New("DB_QUERY_TIMEOUT must be positive")
	}

	if _, err := c.RedisOptions(); err != nil {
		return err
	}

	if c.IsProduction() {
		if strings.TrimSpace(c.MFAEncryptionKey) == "" {
			return errors.New("MFA_ENCRYPTION_KEY is required when APP_ENV=production")
		}
		if _, err := DeriveEncryptionKey(c.MFAEncryptionKey); err != nil {
			return fmt.Errorf("invalid MFA_ENCRYPTION_KEY: %w", err)
		}
	} else if strings.TrimSpace(c.MFAEncryptionKey) != "" {
		if _, err := DeriveEncryptionKey(c.MFAEncryptionKey); err != nil {
			return fmt.Errorf("invalid MFA_ENCRYPTION_KEY: %w", err)
		}
	}

	return nil
}

// LoadConfig loads variables from .env file (if present), parses them into Config, and validates invariants.
func LoadConfig() (Config, error) {
	_ = godotenv.Load()

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return Config{}, fmt.Errorf("load config: %w", err)
	}

	cfg.AppURL = strings.TrimRight(strings.TrimSpace(cfg.AppURL), "/")
	cfg.FrontendURL = strings.TrimRight(strings.TrimSpace(cfg.FrontendURL), "/")

	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("validate config: %w", err)
	}

	return cfg, nil
}
