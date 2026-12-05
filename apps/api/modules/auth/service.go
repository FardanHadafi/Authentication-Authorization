package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"authentication-authorization/shared"
	"authentication-authorization/shared/db"

	"github.com/alexedwards/argon2id"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
)

var (
	ErrEmailAlreadyExists        = errors.New("email already registered")
	ErrInvalidOrExpiredToken     = errors.New("invalid or expired token")
	ErrInvalidCredentials        = errors.New("invalid credentials")
	ErrAccountNotVerified        = errors.New("email not verified, please check your email inbox")
	ErrAccountInactive           = errors.New("account is inactive or suspended")
	ErrRedisClientNotInitialized = errors.New("redis client not initialized")
	ErrUserNotFound              = errors.New("user not found")
	ErrMFAAlreadyEnabled         = errors.New("MFA is already enabled on this account")
	ErrMFANotEnabled             = errors.New("MFA is not enabled on this account")
	ErrMFASetupExpired           = errors.New("MFA setup session expired or not found, please initiate setup again")
	ErrInvalidMFACode            = errors.New("invalid 2FA verification code")
	ErrInvalidMFAToken           = errors.New("invalid or expired MFA challenge session")
	ErrInvalidRecoveryCode       = errors.New("invalid or previously consumed recovery code")
	ErrMFACodeOrRecoveryRequired = errors.New("either code or recovery_code is required")
	ErrTooManyAttempts           = errors.New("too many failed attempts, please try again later")
	ErrSamePassword              = errors.New("new password must differ from current password")
	ErrCannotModifySelf          = errors.New("cannot change your own account status")
)

const (
	maxLoginFailuresPerAccount = 10
	loginFailureWindow         = 15 * time.Minute
	maxMFAVerifyAttempts       = 5
	totpReplayTTL              = 90 * time.Second
	refreshTokenTTL            = 7 * 24 * time.Hour
	verificationTokenTTL       = 24 * time.Hour
	resetTokenTTL              = 15 * time.Minute
	mfaChallengeTTL            = 5 * time.Minute
	mfaSetupTTL                = 15 * time.Minute
	defaultDBQueryTimeout      = 5 * time.Second
)

var (
	dummyHashOnce sync.Once
	dummyHashVal  string
)

func getDummyPasswordHash() string {
	dummyHashOnce.Do(func() {
		h, err := argon2id.CreateHash("dummy-constant-time-shield-value", argon2id.DefaultParams)
		if err == nil {
			dummyHashVal = h
		}
	})
	return dummyHashVal
}

func generateOpaqueSecretToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

type AuthService interface {
	Register(ctx context.Context, request CreateUserRequest) (UserResponse, error)
	VerifyEmail(ctx context.Context, token string) error
	Login(ctx context.Context, request LoginUserRequest) (AuthResponse, error)
	RefreshToken(ctx context.Context, refreshToken string) (AuthResponse, error)
	Logout(ctx context.Context, claims *shared.JWTClaims, refreshToken string) error
	ForgotPassword(ctx context.Context, request ForgotPasswordRequest) error
	ResetPassword(ctx context.Context, request ResetPasswordRequest) error
	ChangePassword(ctx context.Context, userID uuid.UUID, request ChangePasswordRequest) error
	ResendVerificationEmail(ctx context.Context, request ResendVerificationEmailRequest) error
	GetProfile(ctx context.Context, userID uuid.UUID) (UserResponse, error)
	ListUsers(ctx context.Context, page, limit int32) (PaginatedUsersResponse, error)
	UpdateUserStatus(ctx context.Context, actorID, targetUserID uuid.UUID, status string) error
	ListAuditLogs(ctx context.Context, page, limit int32) (PaginatedAuditLogsResponse, error)
	GetUserPermissions(ctx context.Context, role string) (UserPermissionsResponse, error)
	SetupMFA(ctx context.Context, userID uuid.UUID) (MFASetupResponse, error)
	EnableMFA(ctx context.Context, userID uuid.UUID, code string) error
	DisableMFA(ctx context.Context, userID uuid.UUID, code, password string) error
	VerifyMFA(ctx context.Context, request MFAVerifyRequest) (AuthResponse, error)
}

type authService struct {
	querier           db.Querier
	transactor        shared.Transactor
	asynqClient       *asynq.Client
	redis             *redis.Client
	tokenManager      shared.TokenManager
	revocationChecker shared.TokenRevocationChecker
	auditLogger       shared.AuditLogger
	permissionChecker shared.PermissionChecker
	secretCipher      *shared.SecretCipher
	cfg               shared.Config
}

func NewAuthService(
	querier db.Querier,
	transactor shared.Transactor,
	asynqClient *asynq.Client,
	redisClient *redis.Client,
	tokenManager shared.TokenManager,
	revocationChecker shared.TokenRevocationChecker,
	auditLogger shared.AuditLogger,
	permissionChecker shared.PermissionChecker,
	secretCipher *shared.SecretCipher,
	cfg shared.Config,
) AuthService {
	if cfg.AppURL == "" {
		cfg.AppURL = "http://localhost:8080"
	}
	if cfg.FrontendURL == "" {
		cfg.FrontendURL = "http://localhost:5173"
	}
	if cfg.TOTPIssuer == "" {
		cfg.TOTPIssuer = shared.TOTPIssuer
	}
	if cfg.DBQueryTimeout <= 0 {
		cfg.DBQueryTimeout = defaultDBQueryTimeout
	}

	return &authService{
		querier:           querier,
		transactor:        transactor,
		asynqClient:       asynqClient,
		redis:             redisClient,
		tokenManager:      tokenManager,
		revocationChecker: revocationChecker,
		auditLogger:       auditLogger,
		permissionChecker: permissionChecker,
		secretCipher:      secretCipher,
		cfg:               cfg,
	}
}

func (a *authService) dbCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, a.cfg.DBQueryTimeout)
}

func (a *authService) runInTx(ctx context.Context, fn func(q db.Querier) error) error {
	if a.transactor != nil {
		return a.transactor.RunInTx(ctx, fn)
	}
	return fn(a.querier)
}

func (a *authService) encryptMFASecret(plaintext string) (string, error) {
	if a.secretCipher == nil {
		return "", errors.New("MFA secret cipher is not configured")
	}
	return a.secretCipher.Encrypt(plaintext)
}

func (a *authService) decryptMFASecret(ciphertext string) (string, error) {
	if a.secretCipher == nil {
		return "", errors.New("MFA secret cipher is not configured")
	}
	return a.secretCipher.Decrypt(ciphertext)
}

func (a *authService) storeRefreshToken(ctx context.Context, userID uuid.UUID, token string) error {
	if a.redis == nil {
		return nil
	}
	tokenHash := shared.HashOpaqueToken(token)
	refreshKey := fmt.Sprintf("refresh:%s", tokenHash)
	userTokensKey := fmt.Sprintf("user:%s:refresh_tokens", userID.String())

	pipe := a.redis.Pipeline()
	pipe.Set(ctx, refreshKey, userID.String(), refreshTokenTTL)
	pipe.SAdd(ctx, userTokensKey, tokenHash)
	pipe.Expire(ctx, userTokensKey, refreshTokenTTL)
	_, err := pipe.Exec(ctx)
	return err
}

func (a *authService) deleteRefreshTokenByHash(ctx context.Context, userID uuid.UUID, tokenHash string) {
	if a.redis == nil {
		return
	}
	refreshKey := fmt.Sprintf("refresh:%s", tokenHash)
	userTokensKey := fmt.Sprintf("user:%s:refresh_tokens", userID.String())

	pipe := a.redis.Pipeline()
	pipe.Del(ctx, refreshKey)
	pipe.SRem(ctx, userTokensKey, tokenHash)
	_, _ = pipe.Exec(ctx)
}

func (a *authService) revokeAllUserRefreshTokens(ctx context.Context, userID uuid.UUID) error {
	if a.redis == nil {
		return nil
	}
	userTokensKey := fmt.Sprintf("user:%s:refresh_tokens", userID.String())
	tokenHashes, err := a.redis.SMembers(ctx, userTokensKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}

	pipe := a.redis.Pipeline()
	for _, h := range tokenHashes {
		pipe.Del(ctx, fmt.Sprintf("refresh:%s", h))
	}
	pipe.Del(ctx, userTokensKey)
	_, err = pipe.Exec(ctx)
	return err
}

func (a *authService) cacheTokenVersion(ctx context.Context, userID uuid.UUID, version int) {
	if a.revocationChecker != nil {
		_ = a.revocationChecker.RevokeAllUserTokens(ctx, userID, version)
		return
	}
	if a.redis != nil {
		versionKey := fmt.Sprintf("user:%s:token_version", userID.String())
		_ = a.redis.Set(ctx, versionKey, strconv.Itoa(version), 30*24*time.Hour).Err()
	}
}

func (a *authService) isAccountLoginLocked(ctx context.Context, email string) bool {
	if a.redis == nil {
		return false
	}
	key := fmt.Sprintf("login:failures:%s", shared.HashOpaqueToken(email))
	countStr, err := a.redis.Get(ctx, key).Result()
	if err != nil {
		return false
	}
	count, err := strconv.Atoi(countStr)
	return err == nil && count >= maxLoginFailuresPerAccount
}

func (a *authService) recordLoginFailure(ctx context.Context, email string) {
	if a.redis == nil {
		return
	}
	key := fmt.Sprintf("login:failures:%s", shared.HashOpaqueToken(email))
	pipe := a.redis.Pipeline()
	pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, loginFailureWindow)
	_, _ = pipe.Exec(ctx)
}

func (a *authService) clearLoginFailures(ctx context.Context, email string) {
	if a.redis == nil {
		return
	}
	key := fmt.Sprintf("login:failures:%s", shared.HashOpaqueToken(email))
	_ = a.redis.Del(ctx, key).Err()
}

func (a *authService) checkAndMarkTOTPUsed(ctx context.Context, userID uuid.UUID, code string) (bool, error) {
	if a.redis == nil {
		return true, nil
	}
	key := fmt.Sprintf("mfa:totp_used:%s:%s", userID.String(), shared.HashOpaqueToken(code))
	ok, err := a.redis.SetNX(ctx, key, "1", totpReplayTTL).Result()
	if err != nil {
		return false, err
	}
	return ok, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (a *authService) Register(ctx context.Context, request CreateUserRequest) (UserResponse, error) {
	request.Email = strings.TrimSpace(strings.ToLower(request.Email))

	qCtx, cancel := a.dbCtx(ctx)
	existingUser, err := a.querier.GetUserByEmail(qCtx, request.Email)
	cancel()
	if err == nil && existingUser.ID != uuid.Nil {
		return UserResponse{}, ErrEmailAlreadyExists
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return UserResponse{}, fmt.Errorf("failed to check existing user: %w", err)
	}

	hashedPassword, err := argon2id.CreateHash(request.Password, argon2id.DefaultParams)
	if err != nil {
		return UserResponse{}, fmt.Errorf("failed to hash password: %w", err)
	}

	verificationToken, err := generateOpaqueSecretToken()
	if err != nil {
		return UserResponse{}, err
	}
	verifyKey := fmt.Sprintf("verify:%s", shared.HashOpaqueToken(verificationToken))
	verificationLink := fmt.Sprintf("%s/api/auth/verify?token=%s", strings.TrimRight(a.cfg.AppURL, "/"), verificationToken)

	task, err := shared.NewVerificationEmailTask(request.Email, request.FullName, verificationLink)
	if err != nil {
		return UserResponse{}, fmt.Errorf("failed to create verification email task: %w", err)
	}

	var newUser db.CreateUserRow
	txCtx, txCancel := a.dbCtx(ctx)
	defer txCancel()

	err = a.runInTx(txCtx, func(q db.Querier) error {
		created, createErr := q.CreateUser(txCtx, db.CreateUserParams{
			FullName:     strings.TrimSpace(request.FullName),
			Email:        request.Email,
			PasswordHash: hashedPassword,
		})
		if createErr != nil {
			if isUniqueViolation(createErr) {
				return ErrEmailAlreadyExists
			}
			return fmt.Errorf("failed to create new user: %w", createErr)
		}
		newUser = created

		if a.redis != nil {
			if setErr := a.redis.Set(txCtx, verifyKey, newUser.ID.String(), verificationTokenTTL).Err(); setErr != nil {
				return fmt.Errorf("failed to save verification token to redis: %w", setErr)
			}
		}

		if a.asynqClient != nil {
			if _, enqErr := a.asynqClient.EnqueueContext(txCtx, task); enqErr != nil {
				if a.redis != nil {
					_ = a.redis.Del(context.Background(), verifyKey).Err()
				}
				return fmt.Errorf("failed to enqueue verification email task: %w", enqErr)
			}
		}

		return nil
	})
	if err != nil {
		return UserResponse{}, err
	}

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &newUser.ID,
			ActorEmail:   newUser.Email,
			ActorRole:    newUser.Role,
			Action:       "auth.register",
			ResourceType: "user",
			ResourceID:   newUser.ID.String(),
			Status:       "success",
		})
	}

	return UserResponse{
		ID:           newUser.ID.String(),
		FullName:     newUser.FullName,
		Email:        newUser.Email,
		Role:         newUser.Role,
		Status:       newUser.Status,
		TokenVersion: int(newUser.TokenVersion),
		MFAEnabled:   newUser.MfaEnabled,
		CreatedAt:    newUser.CreatedAt,
		UpdatedAt:    newUser.UpdatedAt,
	}, nil
}

func (a *authService) VerifyEmail(ctx context.Context, token string) error {
	if a.redis == nil {
		return ErrRedisClientNotInitialized
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return ErrInvalidOrExpiredToken
	}

	// Atomic GetDel prevents concurrent replay of the same verification link
	key := fmt.Sprintf("verify:%s", shared.HashOpaqueToken(token))
	userIDStr, err := a.redis.GetDel(ctx, key).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return ErrInvalidOrExpiredToken
		}
		return fmt.Errorf("failed to consume verification token: %w", err)
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		return fmt.Errorf("invalid user id in token: %w", err)
	}

	// Only transition 'pending' -> 'active' (never reactivate suspended/deleted accounts)
	qCtx, cancel := a.dbCtx(ctx)
	defer cancel()
	if _, err := a.querier.ActivatePendingUser(qCtx, userID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidOrExpiredToken
		}
		return fmt.Errorf("failed to activate user: %w", err)
	}

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &userID,
			Action:       "auth.email_verified",
			ResourceType: "user",
			ResourceID:   userID.String(),
			Status:       "success",
		})
	}

	return nil
}

func (a *authService) Login(ctx context.Context, request LoginUserRequest) (AuthResponse, error) {
	if a.redis == nil {
		return AuthResponse{}, ErrRedisClientNotInitialized
	}

	request.Email = strings.TrimSpace(strings.ToLower(request.Email))

	// Per-account brute-force protection (resists distributed credential stuffing across IPs)
	if a.isAccountLoginLocked(ctx, request.Email) {
		if a.auditLogger != nil {
			a.auditLogger.Log(ctx, shared.AuditEntry{
				ActorEmail:   request.Email,
				Action:       "auth.login",
				ResourceType: "session",
				Status:       "failure",
				Metadata:     map[string]any{"reason": "account_rate_limited"},
			})
		}
		return AuthResponse{}, ErrTooManyAttempts
	}

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByEmail(qCtx, request.Email)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Constant-time timing-attack defense against email enumeration
			if dh := getDummyPasswordHash(); dh != "" {
				_, _ = argon2id.ComparePasswordAndHash(request.Password, dh)
			}
			a.recordLoginFailure(ctx, request.Email)
			if a.auditLogger != nil {
				a.auditLogger.Log(ctx, shared.AuditEntry{
					ActorEmail:   request.Email,
					Action:       "auth.login",
					ResourceType: "session",
					Status:       "failure",
					Metadata:     map[string]any{"reason": "user_not_found"},
				})
			}
			return AuthResponse{}, ErrInvalidCredentials
		}
		return AuthResponse{}, fmt.Errorf("failed to get user from database: %w", err)
	}

	match, err := argon2id.ComparePasswordAndHash(request.Password, user.PasswordHash)
	if err != nil {
		return AuthResponse{}, fmt.Errorf("failed to verify password hash: %w", err)
	}

	if !match {
		a.recordLoginFailure(ctx, request.Email)
		if a.auditLogger != nil {
			a.auditLogger.Log(ctx, shared.AuditEntry{
				ActorID:      &user.ID,
				ActorEmail:   user.Email,
				ActorRole:    user.Role,
				Action:       "auth.login",
				ResourceType: "session",
				Status:       "failure",
				Metadata:     map[string]any{"reason": "invalid_credentials"},
			})
		}
		return AuthResponse{}, ErrInvalidCredentials
	}

	a.clearLoginFailures(ctx, request.Email)

	if user.Status == "pending" {
		if a.auditLogger != nil {
			a.auditLogger.Log(ctx, shared.AuditEntry{
				ActorID:      &user.ID,
				ActorEmail:   user.Email,
				ActorRole:    user.Role,
				Action:       "auth.login",
				ResourceType: "session",
				Status:       "failure",
				Metadata:     map[string]any{"reason": "pending_verification"},
			})
		}
		return AuthResponse{}, ErrAccountNotVerified
	}
	if user.Status != "active" {
		if a.auditLogger != nil {
			a.auditLogger.Log(ctx, shared.AuditEntry{
				ActorID:      &user.ID,
				ActorEmail:   user.Email,
				ActorRole:    user.Role,
				Action:       "auth.login",
				ResourceType: "session",
				Status:       "failure",
				Metadata:     map[string]any{"reason": "account_inactive"},
			})
		}
		return AuthResponse{}, ErrAccountInactive
	}

	if user.MfaEnabled {
		mfaToken, err := generateOpaqueSecretToken()
		if err != nil {
			return AuthResponse{}, err
		}
		challengeKey := fmt.Sprintf("mfa:challenge:%s", shared.HashOpaqueToken(mfaToken))
		if err := a.redis.Set(ctx, challengeKey, user.ID.String(), mfaChallengeTTL).Err(); err != nil {
			return AuthResponse{}, fmt.Errorf("failed to save MFA challenge to redis: %w", err)
		}

		if a.auditLogger != nil {
			a.auditLogger.Log(ctx, shared.AuditEntry{
				ActorID:      &user.ID,
				ActorEmail:   user.Email,
				ActorRole:    user.Role,
				Action:       "auth.mfa_challenge_issued",
				ResourceType: "session",
				ResourceID:   user.ID.String(),
				Status:       "success",
			})
		}

		return AuthResponse{
			MFARequired: true,
			MFAToken:    mfaToken,
		}, nil
	}

	return a.issueSessionTokens(ctx, user.ID, user.FullName, user.Email, user.Role, user.Status, user.TokenVersion, user.MfaEnabled, user.CreatedAt, user.UpdatedAt, "auth.login")
}

func (a *authService) issueSessionTokens(
	ctx context.Context,
	id uuid.UUID,
	fullName, email, role, status string,
	tokenVersion int32,
	mfaEnabled bool,
	createdAt, updatedAt time.Time,
	auditAction string,
) (AuthResponse, error) {
	accessToken, expiresAt, err := a.tokenManager.GenerateAccessToken(id, email, role, int(tokenVersion))
	if err != nil {
		return AuthResponse{}, fmt.Errorf("failed to generate access token: %w", err)
	}

	refreshToken, err := a.tokenManager.GenerateRefreshToken()
	if err != nil {
		return AuthResponse{}, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	if err := a.storeRefreshToken(ctx, id, refreshToken); err != nil {
		return AuthResponse{}, fmt.Errorf("failed to save refresh token to redis: %w", err)
	}

	if a.auditLogger != nil && auditAction != "" {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &id,
			ActorEmail:   email,
			ActorRole:    role,
			Action:       auditAction,
			ResourceType: "session",
			ResourceID:   id.String(),
			Status:       "success",
		})
	}

	return AuthResponse{
		TokenType:    "Bearer",
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    expiresAt,
		User: UserResponse{
			ID:           id.String(),
			FullName:     fullName,
			Email:        email,
			Role:         role,
			Status:       status,
			TokenVersion: int(tokenVersion),
			MFAEnabled:   mfaEnabled,
			CreatedAt:    createdAt,
			UpdatedAt:    updatedAt,
		},
	}, nil
}

func (a *authService) RefreshToken(ctx context.Context, refreshToken string) (AuthResponse, error) {
	if a.redis == nil {
		return AuthResponse{}, ErrRedisClientNotInitialized
	}

	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return AuthResponse{}, ErrInvalidOrExpiredToken
	}

	tokenHash := shared.HashOpaqueToken(refreshToken)
	key := fmt.Sprintf("refresh:%s", tokenHash)
	usedKey := fmt.Sprintf("refresh:used:%s", tokenHash)

	// Atomic GetDel ensures two concurrent refresh requests with the same token cannot both succeed
	userIDStr, err := a.redis.GetDel(ctx, key).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			// Refresh Token Reuse Detection: if this rotated token was previously used, revoke ALL sessions!
			if reusedUserIDStr, usedErr := a.redis.Get(ctx, usedKey).Result(); usedErr == nil {
				if compromisedID, parseErr := uuid.Parse(reusedUserIDStr); parseErr == nil {
					a.handleRefreshTokenReuse(ctx, compromisedID)
				}
			}
			return AuthResponse{}, ErrInvalidOrExpiredToken
		}
		return AuthResponse{}, fmt.Errorf("failed to get refresh token: %w", err)
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		return AuthResponse{}, fmt.Errorf("invalid user id in refresh token: %w", err)
	}

	// Remove from active index and mark hash as rotated for reuse detection
	pipe := a.redis.Pipeline()
	pipe.SRem(ctx, fmt.Sprintf("user:%s:refresh_tokens", userID.String()), tokenHash)
	pipe.Set(ctx, usedKey, userID.String(), refreshTokenTTL)
	_, _ = pipe.Exec(ctx)

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByID(qCtx, userID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AuthResponse{}, ErrInvalidOrExpiredToken
		}
		return AuthResponse{}, fmt.Errorf("failed to get user: %w", err)
	}

	if user.Status != "active" {
		return AuthResponse{}, ErrAccountInactive
	}

	return a.issueSessionTokens(ctx, user.ID, user.FullName, user.Email, user.Role, user.Status, user.TokenVersion, user.MfaEnabled, user.CreatedAt, user.UpdatedAt, "")
}

func (a *authService) handleRefreshTokenReuse(ctx context.Context, userID uuid.UUID) {
	qCtx, cancel := a.dbCtx(ctx)
	newVersion, err := a.querier.IncrementUserTokenVersion(qCtx, userID)
	cancel()
	if err == nil {
		a.cacheTokenVersion(ctx, userID, int(newVersion))
	}
	_ = a.revokeAllUserRefreshTokens(ctx, userID)

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &userID,
			Action:       "auth.refresh_token_reuse_detected",
			ResourceType: "session",
			ResourceID:   userID.String(),
			Status:       "failure",
			Metadata:     map[string]any{"action_taken": "revoked_all_sessions"},
		})
	}
}

func (a *authService) Logout(ctx context.Context, claims *shared.JWTClaims, refreshToken string) error {
	if a.redis == nil {
		return ErrRedisClientNotInitialized
	}

	// 1. Immediately revoke the active Access Token by blacklisting its JTI for its remaining TTL
	if claims != nil && claims.ID != "" && a.revocationChecker != nil {
		ttl := 15 * time.Minute
		if claims.ExpiresAt != nil {
			if rem := time.Until(claims.ExpiresAt.Time); rem > 0 {
				ttl = rem
			} else {
				ttl = time.Minute
			}
		}
		if err := a.revocationChecker.BlacklistJTI(ctx, claims.ID, ttl); err != nil {
			return fmt.Errorf("failed to blacklist access token JTI: %w", err)
		}
	}

	// 2. Revoke the associated Refresh Token from Redis
	var actorID *uuid.UUID
	var actorEmail, actorRole string
	if claims != nil {
		idCopy := claims.UserID
		actorID = &idCopy
		actorEmail = claims.Email
		actorRole = claims.Role
	}

	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken != "" {
		tokenHash := shared.HashOpaqueToken(refreshToken)
		key := fmt.Sprintf("refresh:%s", tokenHash)
		userIDStr, err := a.redis.GetDel(ctx, key).Result()
		if err == nil {
			if uID, parseErr := uuid.Parse(userIDStr); parseErr == nil {
				a.deleteRefreshTokenByHash(ctx, uID, tokenHash)
				if actorID == nil {
					actorID = &uID
				}
			}
		}
	}

	if a.auditLogger != nil {
		var resID string
		if actorID != nil {
			resID = actorID.String()
		}
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      actorID,
			ActorEmail:   actorEmail,
			ActorRole:    actorRole,
			Action:       "auth.logout",
			ResourceType: "session",
			ResourceID:   resID,
			Status:       "success",
		})
	}

	return nil
}

func (a *authService) ForgotPassword(ctx context.Context, request ForgotPasswordRequest) error {
	if a.redis == nil {
		return ErrRedisClientNotInitialized
	}

	request.Email = strings.TrimSpace(strings.ToLower(request.Email))

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByEmail(qCtx, request.Email)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // Anti-user enumeration
		}
		return fmt.Errorf("failed to get user from database: %w", err)
	}

	if user.Status != "active" {
		return nil
	}

	resetToken, err := generateOpaqueSecretToken()
	if err != nil {
		return err
	}
	resetKey := fmt.Sprintf("reset:%s", shared.HashOpaqueToken(resetToken))
	if err := a.redis.Set(ctx, resetKey, user.ID.String(), resetTokenTTL).Err(); err != nil {
		return fmt.Errorf("failed to save reset token to redis: %w", err)
	}

	resetLink := fmt.Sprintf("%s/reset-password?token=%s", strings.TrimRight(a.cfg.FrontendURL, "/"), resetToken)

	task, taskErr := shared.NewResetPasswordEmailTask(user.Email, user.FullName, resetLink)
	if taskErr != nil {
		return fmt.Errorf("failed to create reset email task: %w", taskErr)
	}
	if a.asynqClient != nil {
		if _, err := a.asynqClient.EnqueueContext(ctx, task); err != nil {
			return fmt.Errorf("failed to enqueue reset email task: %w", err)
		}
	}

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &user.ID,
			ActorEmail:   user.Email,
			ActorRole:    user.Role,
			Action:       "auth.forgot_password_requested",
			ResourceType: "user",
			ResourceID:   user.ID.String(),
			Status:       "success",
		})
	}

	return nil
}

func (a *authService) ResetPassword(ctx context.Context, request ResetPasswordRequest) error {
	if a.redis == nil {
		return ErrRedisClientNotInitialized
	}

	token := strings.TrimSpace(request.Token)
	if token == "" {
		return ErrInvalidOrExpiredToken
	}

	// Atomic GetDel prevents concurrent reuse of a one-time reset token
	resetKey := fmt.Sprintf("reset:%s", shared.HashOpaqueToken(token))
	userIDStr, err := a.redis.GetDel(ctx, resetKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return ErrInvalidOrExpiredToken
		}
		return fmt.Errorf("failed to get reset token from redis: %w", err)
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		return fmt.Errorf("invalid user id in reset token: %w", err)
	}

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByID(qCtx, userID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidOrExpiredToken
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	if user.Status != "active" {
		return ErrAccountInactive
	}

	hashedPassword, err := argon2id.CreateHash(request.NewPassword, argon2id.DefaultParams)
	if err != nil {
		return fmt.Errorf("failed to hash new password: %w", err)
	}

	var newVersion int32
	txCtx, txCancel := a.dbCtx(ctx)
	defer txCancel()

	err = a.runInTx(txCtx, func(q db.Querier) error {
		if err := q.UpdateUserPassword(txCtx, db.UpdateUserPasswordParams{
			ID:           user.ID,
			PasswordHash: hashedPassword,
		}); err != nil {
			return fmt.Errorf("failed to update user password: %w", err)
		}

		nv, err := q.IncrementUserTokenVersion(txCtx, user.ID)
		if err != nil {
			return fmt.Errorf("failed to increment token version: %w", err)
		}
		newVersion = nv
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to reset password in transaction: %w", err)
	}

	a.cacheTokenVersion(ctx, user.ID, int(newVersion))
	_ = a.revokeAllUserRefreshTokens(ctx, user.ID)

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &user.ID,
			ActorEmail:   user.Email,
			ActorRole:    user.Role,
			Action:       "auth.password_reset",
			ResourceType: "user",
			ResourceID:   user.ID.String(),
			Status:       "success",
			Metadata: map[string]any{
				"new_token_version": newVersion,
			},
		})
	}

	return nil
}

func (a *authService) ChangePassword(ctx context.Context, userID uuid.UUID, request ChangePasswordRequest) error {
	if request.CurrentPassword == request.NewPassword {
		return ErrSamePassword
	}

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByID(qCtx, userID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	if user.Status != "active" {
		return ErrAccountInactive
	}

	match, err := argon2id.ComparePasswordAndHash(request.CurrentPassword, user.PasswordHash)
	if err != nil || !match {
		return ErrInvalidCredentials
	}

	hashedPassword, err := argon2id.CreateHash(request.NewPassword, argon2id.DefaultParams)
	if err != nil {
		return fmt.Errorf("failed to hash new password: %w", err)
	}

	var newVersion int32
	txCtx, txCancel := a.dbCtx(ctx)
	defer txCancel()

	err = a.runInTx(txCtx, func(q db.Querier) error {
		if err := q.UpdateUserPassword(txCtx, db.UpdateUserPasswordParams{
			ID:           user.ID,
			PasswordHash: hashedPassword,
		}); err != nil {
			return fmt.Errorf("failed to update user password: %w", err)
		}

		nv, err := q.IncrementUserTokenVersion(txCtx, user.ID)
		if err != nil {
			return fmt.Errorf("failed to increment token version: %w", err)
		}
		newVersion = nv
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to change password in transaction: %w", err)
	}

	a.cacheTokenVersion(ctx, user.ID, int(newVersion))
	_ = a.revokeAllUserRefreshTokens(ctx, user.ID)

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &user.ID,
			ActorEmail:   user.Email,
			ActorRole:    user.Role,
			Action:       "auth.password_changed",
			ResourceType: "user",
			ResourceID:   user.ID.String(),
			Status:       "success",
			Metadata: map[string]any{
				"new_token_version": newVersion,
			},
		})
	}

	return nil
}

func (a *authService) ResendVerificationEmail(ctx context.Context, request ResendVerificationEmailRequest) error {
	if a.redis == nil {
		return ErrRedisClientNotInitialized
	}

	request.Email = strings.TrimSpace(strings.ToLower(request.Email))

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByEmail(qCtx, request.Email)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // Anti-user enumeration
		}
		return fmt.Errorf("failed to get user from database: %w", err)
	}

	if user.Status != "pending" {
		return nil
	}

	verificationToken, err := generateOpaqueSecretToken()
	if err != nil {
		return err
	}

	verifyKey := fmt.Sprintf("verify:%s", shared.HashOpaqueToken(verificationToken))
	if err := a.redis.Set(ctx, verifyKey, user.ID.String(), verificationTokenTTL).Err(); err != nil {
		return fmt.Errorf("failed to save verification token to redis: %w", err)
	}

	verificationLink := fmt.Sprintf("%s/api/auth/verify?token=%s", strings.TrimRight(a.cfg.AppURL, "/"), verificationToken)

	task, taskErr := shared.NewResendVerificationEmailTask(user.Email, user.FullName, verificationLink)
	if taskErr != nil {
		return fmt.Errorf("failed to create resend verification email task: %w", taskErr)
	}
	if a.asynqClient != nil {
		if _, err := a.asynqClient.EnqueueContext(ctx, task); err != nil {
			return fmt.Errorf("failed to enqueue resend verification email task: %w", err)
		}
	}

	return nil
}

func (a *authService) GetProfile(ctx context.Context, userID uuid.UUID) (UserResponse, error) {
	if userID == uuid.Nil {
		return UserResponse{}, ErrUserNotFound
	}

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByID(qCtx, userID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UserResponse{}, ErrUserNotFound
		}
		return UserResponse{}, fmt.Errorf("failed to get user from database: %w", err)
	}

	if user.Status != "active" {
		return UserResponse{}, ErrAccountInactive
	}

	return UserResponse{
		ID:           user.ID.String(),
		FullName:     user.FullName,
		Email:        user.Email,
		Role:         user.Role,
		Status:       user.Status,
		TokenVersion: int(user.TokenVersion),
		MFAEnabled:   user.MfaEnabled,
		CreatedAt:    user.CreatedAt,
		UpdatedAt:    user.UpdatedAt,
	}, nil
}

func (a *authService) ListUsers(ctx context.Context, page, limit int32) (PaginatedUsersResponse, error) {
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	offset := (page - 1) * limit

	qCtx, cancel := a.dbCtx(ctx)
	defer cancel()

	totalCount, err := a.querier.CountUsers(qCtx)
	if err != nil {
		return PaginatedUsersResponse{}, fmt.Errorf("failed to count users: %w", err)
	}

	users, err := a.querier.ListUsers(qCtx, db.ListUsersParams{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return PaginatedUsersResponse{}, fmt.Errorf("failed to get users from database: %w", err)
	}

	data := make([]UserResponse, len(users))
	for i, u := range users {
		data[i] = UserResponse{
			ID:           u.ID.String(),
			FullName:     u.FullName,
			Email:        u.Email,
			Role:         u.Role,
			Status:       u.Status,
			TokenVersion: int(u.TokenVersion),
			MFAEnabled:   u.MfaEnabled,
			CreatedAt:    u.CreatedAt,
			UpdatedAt:    u.UpdatedAt,
		}
	}

	return PaginatedUsersResponse{
		Data:       data,
		TotalCount: totalCount,
		Page:       page,
		Limit:      limit,
	}, nil
}

func (a *authService) UpdateUserStatus(ctx context.Context, actorID, targetUserID uuid.UUID, status string) error {
	if actorID == targetUserID {
		return ErrCannotModifySelf
	}

	qCtx, cancel := a.dbCtx(ctx)
	target, err := a.querier.GetUserByID(qCtx, targetUserID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to get target user: %w", err)
	}

	var newVersion int32
	txCtx, txCancel := a.dbCtx(ctx)
	defer txCancel()

	err = a.runInTx(txCtx, func(q db.Querier) error {
		if err := q.UpdateUserStatus(txCtx, db.UpdateUserStatusParams{
			ID:     targetUserID,
			Status: status,
		}); err != nil {
			return fmt.Errorf("failed to update user status: %w", err)
		}

		if status == "suspended" {
			nv, err := q.IncrementUserTokenVersion(txCtx, targetUserID)
			if err != nil {
				return fmt.Errorf("failed to increment token version: %w", err)
			}
			newVersion = nv
		}
		return nil
	})
	if err != nil {
		return err
	}

	if status == "suspended" {
		a.cacheTokenVersion(ctx, targetUserID, int(newVersion))
		_ = a.revokeAllUserRefreshTokens(ctx, targetUserID)
	}

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &actorID,
			Action:       "admin.user_status_updated",
			ResourceType: "user",
			ResourceID:   targetUserID.String(),
			Status:       "success",
			Metadata: map[string]any{
				"target_email": target.Email,
				"old_status":   target.Status,
				"new_status":   status,
			},
		})
	}

	return nil
}

func (a *authService) ListAuditLogs(ctx context.Context, page, limit int32) (PaginatedAuditLogsResponse, error) {
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	offset := (page - 1) * limit

	qCtx, cancel := a.dbCtx(ctx)
	defer cancel()

	totalCount, err := a.querier.CountAuditLogs(qCtx)
	if err != nil {
		return PaginatedAuditLogsResponse{}, fmt.Errorf("failed to count audit logs: %w", err)
	}

	logs, err := a.querier.ListAuditLogs(qCtx, db.ListAuditLogsParams{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return PaginatedAuditLogsResponse{}, fmt.Errorf("failed to list audit logs: %w", err)
	}

	data := make([]AuditLogResponse, len(logs))
	for i, l := range logs {
		var actorID *string
		if l.ActorID.Valid {
			idStr := uuid.UUID(l.ActorID.Bytes).String()
			actorID = &idStr
		}
		var actorEmail *string
		if l.ActorEmail.Valid {
			actorEmail = &l.ActorEmail.String
		}
		var actorRole *string
		if l.ActorRole.Valid {
			actorRole = &l.ActorRole.String
		}
		var resourceID *string
		if l.ResourceID.Valid {
			resourceID = &l.ResourceID.String
		}

		var metadata map[string]any
		if len(l.Metadata) > 0 {
			_ = json.Unmarshal(l.Metadata, &metadata)
		}

		data[i] = AuditLogResponse{
			ID:           l.ID.String(),
			ActorID:      actorID,
			ActorEmail:   actorEmail,
			ActorRole:    actorRole,
			Action:       l.Action,
			ResourceType: l.ResourceType,
			ResourceID:   resourceID,
			Status:       l.Status,
			IPAddress:    l.IpAddress,
			UserAgent:    l.UserAgent,
			Metadata:     metadata,
			CreatedAt:    l.CreatedAt,
		}
	}

	return PaginatedAuditLogsResponse{
		Data:       data,
		TotalCount: totalCount,
		Page:       page,
		Limit:      limit,
	}, nil
}

func (a *authService) GetUserPermissions(ctx context.Context, role string) (UserPermissionsResponse, error) {
	if a.permissionChecker == nil {
		return UserPermissionsResponse{Role: role, Permissions: []string{}}, nil
	}
	perms, err := a.permissionChecker.GetRolePermissions(ctx, role)
	if err != nil {
		return UserPermissionsResponse{}, fmt.Errorf("failed to get user permissions: %w", err)
	}
	return UserPermissionsResponse{
		Role:        role,
		Permissions: perms,
	}, nil
}

func (a *authService) SetupMFA(ctx context.Context, userID uuid.UUID) (MFASetupResponse, error) {
	if a.redis == nil {
		return MFASetupResponse{}, ErrRedisClientNotInitialized
	}

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByID(qCtx, userID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MFASetupResponse{}, ErrUserNotFound
		}
		return MFASetupResponse{}, fmt.Errorf("failed to get user: %w", err)
	}

	if user.MfaEnabled {
		return MFASetupResponse{}, ErrMFAAlreadyEnabled
	}

	key, err := shared.GenerateTOTPSecret(user.Email, a.cfg.TOTPIssuer)
	if err != nil {
		return MFASetupResponse{}, fmt.Errorf("failed to generate TOTP secret: %w", err)
	}

	qrCodeDataURL, err := shared.GenerateQRCodePNG(key, 250, 250)
	if err != nil {
		return MFASetupResponse{}, fmt.Errorf("failed to generate QR code: %w", err)
	}

	plainCodes, hashedCodes, err := shared.GenerateRecoveryCodes(8)
	if err != nil {
		return MFASetupResponse{}, fmt.Errorf("failed to generate recovery codes: %w", err)
	}

	encryptedSecret, err := a.encryptMFASecret(key.Secret())
	if err != nil {
		return MFASetupResponse{}, fmt.Errorf("failed to encrypt MFA secret: %w", err)
	}

	setupData := struct {
		EncryptedSecret string   `json:"encrypted_secret"`
		RecoveryCodes   []string `json:"recovery_codes"`
	}{
		EncryptedSecret: encryptedSecret,
		RecoveryCodes:   hashedCodes,
	}

	dataBytes, err := json.Marshal(setupData)
	if err != nil {
		return MFASetupResponse{}, fmt.Errorf("failed to marshal setup data: %w", err)
	}

	setupKey := fmt.Sprintf("mfa:setup:%s", user.ID.String())
	if err := a.redis.Set(ctx, setupKey, string(dataBytes), mfaSetupTTL).Err(); err != nil {
		return MFASetupResponse{}, fmt.Errorf("failed to save temporary MFA setup in redis: %w", err)
	}

	return MFASetupResponse{
		Secret:        key.Secret(),
		QRCodeURL:     key.URL(),
		QRCodeDataURL: qrCodeDataURL,
		RecoveryCodes: plainCodes,
	}, nil
}

func (a *authService) EnableMFA(ctx context.Context, userID uuid.UUID, code string) error {
	if a.redis == nil {
		return ErrRedisClientNotInitialized
	}

	setupKey := fmt.Sprintf("mfa:setup:%s", userID.String())
	setupJSON, err := a.redis.Get(ctx, setupKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return ErrMFASetupExpired
		}
		return fmt.Errorf("failed to retrieve MFA setup session: %w", err)
	}

	var setupData struct {
		EncryptedSecret string   `json:"encrypted_secret"`
		RecoveryCodes   []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal([]byte(setupJSON), &setupData); err != nil {
		return fmt.Errorf("failed to parse setup data: %w", err)
	}

	plainSecret, err := a.decryptMFASecret(setupData.EncryptedSecret)
	if err != nil {
		return fmt.Errorf("failed to decrypt setup secret: %w", err)
	}

	if !shared.ValidateTOTPCode(code, plainSecret) {
		return ErrInvalidMFACode
	}

	// Prevent immediate replay of the enrollment TOTP code
	fresh, err := a.checkAndMarkTOTPUsed(ctx, userID, code)
	if err != nil {
		return fmt.Errorf("failed to verify TOTP replay protection: %w", err)
	}
	if !fresh {
		return ErrInvalidMFACode
	}

	qCtx, cancel := a.dbCtx(ctx)
	err = a.querier.EnableUserMFA(qCtx, db.EnableUserMFAParams{
		ID:               userID,
		MfaSecret:        pgtype.Text{String: setupData.EncryptedSecret, Valid: true},
		MfaRecoveryCodes: setupData.RecoveryCodes,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("failed to enable MFA in database: %w", err)
	}

	_ = a.redis.Del(ctx, setupKey).Err()

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &userID,
			Action:       "auth.mfa_enabled",
			ResourceType: "user",
			ResourceID:   userID.String(),
			Status:       "success",
		})
	}

	return nil
}

func (a *authService) DisableMFA(ctx context.Context, userID uuid.UUID, code, password string) error {
	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByID(qCtx, userID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	if !user.MfaEnabled {
		return ErrMFANotEnabled
	}

	match, err := argon2id.ComparePasswordAndHash(password, user.PasswordHash)
	if err != nil || !match {
		return ErrInvalidCredentials
	}

	plainSecret, err := a.decryptMFASecret(user.MfaSecret.String)
	if err != nil {
		return fmt.Errorf("failed to decrypt MFA secret: %w", err)
	}

	if !shared.ValidateTOTPCode(code, plainSecret) {
		return ErrInvalidMFACode
	}

	fresh, err := a.checkAndMarkTOTPUsed(ctx, userID, code)
	if err != nil {
		return fmt.Errorf("failed to verify TOTP replay protection: %w", err)
	}
	if !fresh {
		return ErrInvalidMFACode
	}

	dCtx, dCancel := a.dbCtx(ctx)
	err = a.querier.DisableUserMFA(dCtx, userID)
	dCancel()
	if err != nil {
		return fmt.Errorf("failed to disable MFA in database: %w", err)
	}

	if a.auditLogger != nil {
		a.auditLogger.Log(ctx, shared.AuditEntry{
			ActorID:      &userID,
			Action:       "auth.mfa_disabled",
			ResourceType: "user",
			ResourceID:   userID.String(),
			Status:       "success",
		})
	}

	return nil
}

func (a *authService) recordMFAFailure(ctx context.Context, tokenHash, challengeKey string) error {
	attemptsKey := fmt.Sprintf("mfa:attempts:%s", tokenHash)
	attempts, err := a.redis.Incr(ctx, attemptsKey).Result()
	if err == nil {
		_ = a.redis.Expire(ctx, attemptsKey, mfaChallengeTTL).Err()
		if attempts >= maxMFAVerifyAttempts {
			_ = a.redis.Del(ctx, challengeKey, attemptsKey).Err()
			return ErrTooManyAttempts
		}
	}
	return nil
}

func (a *authService) VerifyMFA(ctx context.Context, request MFAVerifyRequest) (AuthResponse, error) {
	if a.redis == nil {
		return AuthResponse{}, ErrRedisClientNotInitialized
	}

	rawToken := strings.TrimSpace(request.MFAToken)
	if rawToken == "" {
		return AuthResponse{}, ErrInvalidMFAToken
	}

	code := strings.TrimSpace(request.Code)
	recoveryCode := strings.TrimSpace(request.RecoveryCode)
	if code == "" && recoveryCode == "" {
		return AuthResponse{}, ErrMFACodeOrRecoveryRequired
	}

	tokenHash := shared.HashOpaqueToken(rawToken)
	challengeKey := fmt.Sprintf("mfa:challenge:%s", tokenHash)
	attemptsKey := fmt.Sprintf("mfa:attempts:%s", tokenHash)

	userIDStr, err := a.redis.Get(ctx, challengeKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return AuthResponse{}, ErrInvalidMFAToken
		}
		return AuthResponse{}, fmt.Errorf("failed to get MFA challenge: %w", err)
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		return AuthResponse{}, fmt.Errorf("invalid user id in MFA challenge: %w", err)
	}

	qCtx, cancel := a.dbCtx(ctx)
	user, err := a.querier.GetUserByID(qCtx, userID)
	cancel()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AuthResponse{}, ErrInvalidMFAToken
		}
		return AuthResponse{}, fmt.Errorf("failed to get user: %w", err)
	}

	if user.Status != "active" {
		_ = a.redis.Del(ctx, challengeKey, attemptsKey).Err()
		return AuthResponse{}, ErrAccountInactive
	}

	if !user.MfaEnabled {
		return AuthResponse{}, ErrMFANotEnabled
	}

	if code != "" {
		plainSecret, decErr := a.decryptMFASecret(user.MfaSecret.String)
		if decErr != nil {
			return AuthResponse{}, fmt.Errorf("failed to decrypt MFA secret: %w", decErr)
		}

		valid := shared.ValidateTOTPCode(code, plainSecret)
		if valid {
			fresh, replayErr := a.checkAndMarkTOTPUsed(ctx, user.ID, code)
			if replayErr != nil {
				return AuthResponse{}, fmt.Errorf("failed to check TOTP replay: %w", replayErr)
			}
			valid = fresh
		}

		if !valid {
			if a.auditLogger != nil {
				a.auditLogger.Log(ctx, shared.AuditEntry{
					ActorID:      &user.ID,
					ActorEmail:   user.Email,
					ActorRole:    user.Role,
					Action:       "auth.mfa_verify",
					ResourceType: "session",
					Status:       "failure",
					Metadata:     map[string]any{"reason": "invalid_or_replayed_code"},
				})
			}
			if lockErr := a.recordMFAFailure(ctx, tokenHash, challengeKey); lockErr != nil {
				return AuthResponse{}, lockErr
			}
			return AuthResponse{}, ErrInvalidMFACode
		}
	} else {
		// Consume recovery code atomically inside a DB transaction using SELECT ... FOR UPDATE
		txCtx, txCancel := a.dbCtx(ctx)
		txErr := a.runInTx(txCtx, func(q db.Querier) error {
			lockedUser, lockErr := q.GetUserByIDForUpdate(txCtx, user.ID)
			if lockErr != nil {
				return fmt.Errorf("lock user for recovery code consumption: %w", lockErr)
			}

			valid, remainingCodes := shared.ValidateAndConsumeRecoveryCode(recoveryCode, lockedUser.MfaRecoveryCodes)
			if !valid {
				return ErrInvalidRecoveryCode
			}

			if updErr := q.UpdateUserRecoveryCodes(txCtx, db.UpdateUserRecoveryCodesParams{
				ID:               user.ID,
				MfaRecoveryCodes: remainingCodes,
			}); updErr != nil {
				return fmt.Errorf("failed to update recovery codes in database: %w", updErr)
			}
			return nil
		})
		txCancel()

		if txErr != nil {
			if errors.Is(txErr, ErrInvalidRecoveryCode) {
				if a.auditLogger != nil {
					a.auditLogger.Log(ctx, shared.AuditEntry{
						ActorID:      &user.ID,
						ActorEmail:   user.Email,
						ActorRole:    user.Role,
						Action:       "auth.mfa_verify",
						ResourceType: "session",
						Status:       "failure",
						Metadata:     map[string]any{"reason": "invalid_recovery_code"},
					})
				}
				if lockErr := a.recordMFAFailure(ctx, tokenHash, challengeKey); lockErr != nil {
					return AuthResponse{}, lockErr
				}
				return AuthResponse{}, ErrInvalidRecoveryCode
			}
			return AuthResponse{}, txErr
		}
	}

	// Atomically consume the MFA challenge so concurrent valid submissions cannot mint two sessions
	if _, err := a.redis.GetDel(ctx, challengeKey).Result(); err != nil {
		if errors.Is(err, redis.Nil) {
			return AuthResponse{}, ErrInvalidMFAToken
		}
		return AuthResponse{}, fmt.Errorf("failed to consume MFA challenge: %w", err)
	}
	_ = a.redis.Del(ctx, attemptsKey).Err()

	return a.issueSessionTokens(ctx, user.ID, user.FullName, user.Email, user.Role, user.Status, user.TokenVersion, user.MfaEnabled, user.CreatedAt, user.UpdatedAt, "auth.login_mfa_success")
}
