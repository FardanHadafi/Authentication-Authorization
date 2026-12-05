package main

import (
	"authentication-authorization/modules/auth"
	"authentication-authorization/shared"
	"authentication-authorization/shared/db"
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/go-redis/redis_rate/v10"
	"github.com/hibiken/asynq"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
)

func main() {
	os.Exit(run())
}

func run() int {
	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	bootstrapLogger := shared.InitLogger()

	cfg, err := shared.LoadConfig()
	if err != nil {
		bootstrapLogger.Error("Failed to load environment configuration", "error", err)
		return 1
	}

	logger, closeLogger := shared.InitLoggerWithConfig(cfg.LogDir, cfg.IsProduction())
	defer func() { _ = closeLogger() }()

	if err := shared.ConfigureTrustedProxies(cfg.TrustedProxies); err != nil {
		logger.Error("Invalid TRUSTED_PROXIES configuration", "error", err)
		return 1
	}

	// Build AES-256-GCM cipher for encrypting MFA secrets at rest
	var mfaKey []byte
	if strings.TrimSpace(cfg.MFAEncryptionKey) != "" {
		mfaKey, err = shared.DeriveEncryptionKey(cfg.MFAEncryptionKey)
		if err != nil {
			logger.Error("Failed to derive MFA encryption key", "error", err)
			return 1
		}
	} else {
		logger.Warn("MFA_ENCRYPTION_KEY not set; using derived development fallback key (never use this in production)")
		mfaKey = shared.DeriveDevFallbackKey(cfg.JWTSecret)
	}
	secretCipher, err := shared.NewSecretCipher(mfaKey)
	if err != nil {
		logger.Error("Failed to initialize MFA secret cipher", "error", err)
		return 1
	}

	// Initialize PostgreSQL pool
	database, err := shared.InitDatabase(rootCtx, cfg.DBURL)
	if err != nil {
		logger.Error("Cannot init database", "error", err)
		return 1
	}
	defer database.Close()
	logger.Info("Database connected successfully")

	// Initialize Redis client with timeouts/auth/TLS and fail-fast ping
	redisOpts, err := cfg.RedisOptions()
	if err != nil {
		logger.Error("Invalid Redis configuration", "error", err)
		return 1
	}
	redisClient := redis.NewClient(redisOpts)
	defer redisClient.Close()

	redisPingCtx, redisPingCancel := context.WithTimeout(rootCtx, 5*time.Second)
	if err := redisClient.Ping(redisPingCtx).Err(); err != nil {
		redisPingCancel()
		logger.Error("Cannot connect to Redis", "error", err)
		return 1
	}
	redisPingCancel()
	logger.Info("Redis connected successfully")

	// Initialize Asynq client & worker with matching Redis auth/TLS options
	asynqRedisOpt, err := cfg.AsynqRedisOpt()
	if err != nil {
		logger.Error("Invalid Asynq Redis configuration", "error", err)
		return 1
	}
	asynqClient := asynq.NewClient(asynqRedisOpt)
	defer asynqClient.Close()

	mailer := shared.NewMailerWithConfig(shared.MailerConfig{
		Host:      cfg.SMTPHost,
		Port:      cfg.SMTPPort,
		From:      cfg.SMTPFrom,
		Username:  cfg.SMTPUsername,
		Password:  cfg.SMTPPassword,
		TLSPolicy: cfg.EffectiveSMTPTLSPolicy(),
		Timeout:   cfg.SMTPTimeout,
	})

	asynqServer := asynq.NewServer(
		asynqRedisOpt,
		asynq.Config{Concurrency: 10},
	)
	asynqMux := asynq.NewServeMux()
	taskHandler := shared.NewTaskHandler(mailer, logger)
	taskHandler.Register(asynqMux)

	go func() {
		if err := asynqServer.Run(asynqMux); err != nil {
			logger.Error("Asynq worker exited with error", "error", err)
		}
	}()

	// Initialize OpenTelemetry tracer before constructing HTTP middleware chain
	_, shutdownTracer, err := shared.InitTracerWithConfig(rootCtx, shared.TracerConfig{
		ServiceName: "auth-api",
		Environment: cfg.AppEnv,
		Endpoint:    cfg.TempoEndpoint,
		UseTLS:      cfg.TempoTLS,
		SampleRatio: cfg.EffectiveTraceSampleRatio(),
	})
	if err != nil {
		logger.Warn("Failed to initialize OpenTelemetry tracer, continuing without tracing", "error", err)
	} else {
		logger.Info("OpenTelemetry tracer initialized", "endpoint", cfg.TempoEndpoint, "sample_ratio", cfg.EffectiveTraceSampleRatio())
	}

	queries := db.New(database)
	transactor := shared.NewTransactor(database)
	validate := validator.New(validator.WithRequiredStructEnabled())
	tokenManager := shared.NewTokenManager([]byte(cfg.JWTSecret), 15*time.Minute, cfg.JWTIssuer)
	auditLogger := shared.NewAuditLogger(queries, logger, 1000)
	permissionChecker := shared.NewPermissionChecker(queries, redisClient)
	revocationChecker := shared.NewRevocationChecker(redisClient, queries)
	limiter := redis_rate.NewLimiter(redisClient)

	authService := auth.NewAuthService(
		queries,
		transactor,
		asynqClient,
		redisClient,
		tokenManager,
		revocationChecker,
		auditLogger,
		permissionChecker,
		secretCipher,
		cfg,
	)
	authHandler := auth.NewAuthHandler(authService, logger, validate, cfg)

	mux := http.NewServeMux()
	auth.RegisterRoutes(mux, authHandler, tokenManager, limiter, revocationChecker, permissionChecker)

	// Health & Readiness Probes on main API mux
	mux.Handle("GET /healthz", shared.HealthzHandler())
	mux.Handle("GET /readyz", shared.ReadyzHandler(map[string]shared.Pinger{
		"postgres": database,
		"redis":    shared.NewPingFunc(func(ctx context.Context) error { return redisClient.Ping(ctx).Err() }),
	}, 2*time.Second))

	csrfConfig := shared.NewCSRFConfig(cfg)

	router := shared.Chain(
		mux,
		shared.RequestIDMiddleware,
		shared.SecurityHeadersMiddleware(cfg.IsProduction()),
		shared.CORSMiddleware(csrfConfig.AllowedOrigins),
		shared.MaxBodyBytesMiddleware(cfg.MaxRequestBodyBytes),
		shared.TracingMiddleware("auth-api"),
		shared.MetricsMiddleware,
		shared.RecoveryMiddleware(logger),
		shared.LoggingMiddleware(logger),
		shared.CSRFMiddleware(csrfConfig),
	)

	port := cfg.APIPort
	if port == "" {
		port = "8080"
	}

	apiServer := &http.Server{
		Addr:              ":" + port,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       1 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}

	// Dedicated internal metrics server (isolated from public API port)
	var metricsServer *http.Server
	if strings.TrimSpace(cfg.MetricsAddr) != "" {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("GET /metrics", promhttp.Handler())
		metricsServer = &http.Server{
			Addr:              cfg.MetricsAddr,
			Handler:           metricsMux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			logger.Info("Internal Prometheus metrics server listening", "addr", cfg.MetricsAddr)
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("Metrics server failed", "error", err)
			}
		}()
	}

	serverErrCh := make(chan error, 1)
	go func() {
		logger.Info("HTTP API server listening", "port", port, "env", cfg.AppEnv)
		if err := apiServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrCh <- err
		}
		close(serverErrCh)
	}()

	exitCode := 0
	select {
	case err := <-serverErrCh:
		if err != nil {
			logger.Error("HTTP API server failed unexpectedly", "error", err)
			exitCode = 1
		}
	case <-rootCtx.Done():
		logger.Info("Shutdown signal received, starting graceful shutdown...")
	}

	// Use a fresh context (rootCtx is already canceled!) with a 15s drain budget
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Drain public HTTP API server
	if err := apiServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("HTTP API server forced to shutdown", "error", err)
		exitCode = 1
	} else {
		logger.Info("HTTP API server stopped gracefully")
	}

	// 2. Shutdown internal metrics server
	if metricsServer != nil {
		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("Metrics server forced to shutdown", "error", err)
		} else {
			logger.Info("Metrics server stopped gracefully")
		}
	}

	// 3. Drain Asynq background workers (called once, cleanly)
	asynqServer.Shutdown()
	logger.Info("Asynq worker stopped gracefully")

	// 4. Flush pending asynchronous audit logs to PostgreSQL
	if err := auditLogger.Shutdown(shutdownCtx); err != nil {
		logger.Error("Audit logger forced to shutdown", "error", err)
		exitCode = 1
	} else {
		logger.Info("Audit logger flushed and stopped gracefully")
	}

	// 5. Flush OpenTelemetry spans to Tempo
	if shutdownTracer != nil {
		if err := shutdownTracer(shutdownCtx); err != nil {
			logger.Error("Failed to shutdown tracer gracefully", "error", err)
		} else {
			logger.Info("OpenTelemetry tracer stopped gracefully")
		}
	}

	logger.Info("Application exited cleanly")
	return exitCode
}
