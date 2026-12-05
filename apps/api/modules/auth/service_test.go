package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"authentication-authorization/shared"
	"authentication-authorization/shared/db"

	"github.com/alexedwards/argon2id"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

type inMemoryQuerier struct {
	db.Querier
	mu        sync.Mutex
	users     map[uuid.UUID]*db.User
	auditLogs []db.AuditLog
	rolePerms map[string][]string
}

func newInMemoryQuerier() *inMemoryQuerier {
	return &inMemoryQuerier{
		users: make(map[uuid.UUID]*db.User),
		rolePerms: map[string][]string{
			"admin":  {"users:read", "users:write", "users:delete", "audit_logs:read", "profile:read", "profile:write"},
			"member": {"profile:read", "profile:write"},
		},
	}
}

func (m *inMemoryQuerier) addUser(u *db.User) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[u.ID] = u
}

func (m *inMemoryQuerier) CreateUser(ctx context.Context, arg db.CreateUserParams) (db.CreateUserRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := uuid.New()
	now := time.Now()
	u := &db.User{
		ID:               id,
		FullName:         arg.FullName,
		Email:            arg.Email,
		PasswordHash:     arg.PasswordHash,
		Role:             "member",
		Status:           "pending",
		TokenVersion:     1,
		MfaEnabled:       false,
		MfaRecoveryCodes: []string{},
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	m.users[id] = u
	return db.CreateUserRow{
		ID:           u.ID,
		FullName:     u.FullName,
		Email:        u.Email,
		PasswordHash: u.PasswordHash,
		Role:         u.Role,
		Status:       u.Status,
		TokenVersion: u.TokenVersion,
		MfaEnabled:   u.MfaEnabled,
		CreatedAt:    u.CreatedAt,
		UpdatedAt:    u.UpdatedAt,
	}, nil
}

func (m *inMemoryQuerier) GetUserByEmail(ctx context.Context, email string) (db.GetUserByEmailRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if strings.EqualFold(u.Email, email) {
			return db.GetUserByEmailRow{
				ID:               u.ID,
				FullName:         u.FullName,
				Email:            u.Email,
				PasswordHash:     u.PasswordHash,
				Role:             u.Role,
				Status:           u.Status,
				TokenVersion:     u.TokenVersion,
				MfaEnabled:       u.MfaEnabled,
				MfaSecret:        u.MfaSecret,
				MfaRecoveryCodes: append([]string(nil), u.MfaRecoveryCodes...),
				CreatedAt:        u.CreatedAt,
				UpdatedAt:        u.UpdatedAt,
			}, nil
		}
	}
	return db.GetUserByEmailRow{}, pgx.ErrNoRows
}

func (m *inMemoryQuerier) GetUserByID(ctx context.Context, id uuid.UUID) (db.GetUserByIDRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return db.GetUserByIDRow{}, pgx.ErrNoRows
	}
	return db.GetUserByIDRow{
		ID:               u.ID,
		FullName:         u.FullName,
		Email:            u.Email,
		PasswordHash:     u.PasswordHash,
		Role:             u.Role,
		Status:           u.Status,
		TokenVersion:     u.TokenVersion,
		MfaEnabled:       u.MfaEnabled,
		MfaSecret:        u.MfaSecret,
		MfaRecoveryCodes: append([]string(nil), u.MfaRecoveryCodes...),
		CreatedAt:        u.CreatedAt,
		UpdatedAt:        u.UpdatedAt,
	}, nil
}

func (m *inMemoryQuerier) GetUserByIDForUpdate(ctx context.Context, id uuid.UUID) (db.GetUserByIDForUpdateRow, error) {
	u, err := m.GetUserByID(ctx, id)
	if err != nil {
		return db.GetUserByIDForUpdateRow{}, err
	}
	return db.GetUserByIDForUpdateRow(u), nil
}

func (m *inMemoryQuerier) ActivatePendingUser(ctx context.Context, id uuid.UUID) (uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok || u.Status != "pending" {
		return uuid.Nil, pgx.ErrNoRows
	}
	u.Status = "active"
	u.UpdatedAt = time.Now()
	return u.ID, nil
}

func (m *inMemoryQuerier) UpdateUserStatus(ctx context.Context, arg db.UpdateUserStatusParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[arg.ID]
	if !ok {
		return pgx.ErrNoRows
	}
	u.Status = arg.Status
	u.UpdatedAt = time.Now()
	return nil
}

func (m *inMemoryQuerier) UpdateUserPassword(ctx context.Context, arg db.UpdateUserPasswordParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[arg.ID]
	if !ok {
		return pgx.ErrNoRows
	}
	u.PasswordHash = arg.PasswordHash
	u.UpdatedAt = time.Now()
	return nil
}

func (m *inMemoryQuerier) IncrementUserTokenVersion(ctx context.Context, id uuid.UUID) (int32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return 0, pgx.ErrNoRows
	}
	u.TokenVersion++
	u.UpdatedAt = time.Now()
	return u.TokenVersion, nil
}

func (m *inMemoryQuerier) GetUserTokenVersion(ctx context.Context, id uuid.UUID) (int32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return 0, pgx.ErrNoRows
	}
	return u.TokenVersion, nil
}

func (m *inMemoryQuerier) CountUsers(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.users)), nil
}

func (m *inMemoryQuerier) ListUsers(ctx context.Context, arg db.ListUsersParams) ([]db.ListUsersRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := make([]db.ListUsersRow, 0, len(m.users))
	for _, u := range m.users {
		all = append(all, db.ListUsersRow{
			ID:           u.ID,
			FullName:     u.FullName,
			Email:        u.Email,
			Role:         u.Role,
			Status:       u.Status,
			TokenVersion: u.TokenVersion,
			MfaEnabled:   u.MfaEnabled,
			CreatedAt:    u.CreatedAt,
			UpdatedAt:    u.UpdatedAt,
		})
	}
	start := int(arg.Offset)
	if start >= len(all) {
		return []db.ListUsersRow{}, nil
	}
	end := min(start+int(arg.Limit), len(all))
	return all[start:end], nil
}

func (m *inMemoryQuerier) EnableUserMFA(ctx context.Context, arg db.EnableUserMFAParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[arg.ID]
	if !ok {
		return pgx.ErrNoRows
	}
	u.MfaEnabled = true
	u.MfaSecret = arg.MfaSecret
	u.MfaRecoveryCodes = append([]string(nil), arg.MfaRecoveryCodes...)
	return nil
}

func (m *inMemoryQuerier) DisableUserMFA(ctx context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return pgx.ErrNoRows
	}
	u.MfaEnabled = false
	u.MfaSecret = pgtype.Text{}
	u.MfaRecoveryCodes = []string{}
	return nil
}

func (m *inMemoryQuerier) UpdateUserRecoveryCodes(ctx context.Context, arg db.UpdateUserRecoveryCodesParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[arg.ID]
	if !ok {
		return pgx.ErrNoRows
	}
	u.MfaRecoveryCodes = append([]string(nil), arg.MfaRecoveryCodes...)
	return nil
}

func (m *inMemoryQuerier) CountAuditLogs(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.auditLogs)), nil
}

func (m *inMemoryQuerier) ListAuditLogs(ctx context.Context, arg db.ListAuditLogsParams) ([]db.AuditLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.auditLogs, nil
}

func (m *inMemoryQuerier) GetRolePermissions(ctx context.Context, roleID string) ([]string, error) {
	if perms, ok := m.rolePerms[roleID]; ok {
		return perms, nil
	}
	return []string{}, nil
}

func (m *inMemoryQuerier) CheckRoleHasPermission(ctx context.Context, arg db.CheckRoleHasPermissionParams) (bool, error) {
	for _, p := range m.rolePerms[arg.RoleID] {
		if p == arg.PermissionID {
			return true, nil
		}
	}
	return false, nil
}

type mockTransactor struct {
	txCalled int
	q        db.Querier
}

func (m *mockTransactor) RunInTx(ctx context.Context, fn func(q db.Querier) error) error {
	m.txCalled++
	return fn(m.q)
}

type mockAuditLogger struct {
	mu      sync.Mutex
	entries []shared.AuditEntry
}

func (m *mockAuditLogger) Log(ctx context.Context, entry shared.AuditEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, entry)
}

func (m *mockAuditLogger) Shutdown(ctx context.Context) error { return nil }

func newTestEnv(t *testing.T) (*inMemoryQuerier, *mockTransactor, *miniredis.Miniredis, *redis.Client, shared.TokenManager, shared.TokenRevocationChecker, *mockAuditLogger, *shared.SecretCipher, AuthService) {
	t.Helper()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cipher, err := shared.NewSecretCipher(key)
	if err != nil {
		t.Fatalf("failed to create secret cipher: %v", err)
	}

	mq := newInMemoryQuerier()
	mtx := &mockTransactor{q: mq}
	tm := shared.NewTokenManager([]byte("test-jwt-secret-key-at-least-32-bytes-long!"), 15*time.Minute, "auth-api")
	revChecker := shared.NewRevocationChecker(rdb, mq)
	al := &mockAuditLogger{}
	pc := shared.NewPermissionChecker(mq, rdb)

	cfg := shared.Config{
		AppEnv:         "test",
		AppURL:         "https://api.example.com",
		FrontendURL:    "https://app.example.com",
		TOTPIssuer:     "AuthAPI",
		DBQueryTimeout: 5 * time.Second,
	}

	svc := NewAuthService(mq, mtx, nil, rdb, tm, revChecker, al, pc, cipher, cfg)
	return mq, mtx, mr, rdb, tm, revChecker, al, cipher, svc
}

func createActiveTestUser(t *testing.T, mq *inMemoryQuerier, email, password, role string) *db.User {
	t.Helper()
	hash, err := argon2id.CreateHash(password, argon2id.DefaultParams)
	if err != nil {
		t.Fatalf("failed to hash test password: %v", err)
	}
	u := &db.User{
		ID:               uuid.New(),
		FullName:         "Test User",
		Email:            email,
		PasswordHash:     hash,
		Role:             role,
		Status:           "active",
		TokenVersion:     1,
		MfaEnabled:       false,
		MfaRecoveryCodes: []string{},
		CreatedAt:        time.Now(),
		UpdatedAt:        time.Now(),
	}
	mq.addUser(u)
	return u
}

func TestAuthService_RegisterAndVerifyEmail(t *testing.T) {
	mq, _, _, rdb, _, _, _, _, svc := newTestEnv(t)
	ctx := context.Background()

	userResp, err := svc.Register(ctx, CreateUserRequest{
		FullName: "Alice Doe",
		Email:    "Alice@Example.com",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("expected Register to succeed, got %v", err)
	}
	if userResp.Email != "alice@example.com" || userResp.Status != "pending" {
		t.Fatalf("unexpected user response: %+v", userResp)
	}

	// Duplicate registration returns ErrEmailAlreadyExists
	if _, err := svc.Register(ctx, CreateUserRequest{
		FullName: "Alice Duplicate",
		Email:    "alice@example.com",
		Password: "StrongPassword123!",
	}); !errors.Is(err, ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", err)
	}

	// Seed a known verification token hash to test atomic VerifyEmail
	rawToken := "verify-token-xyz"
	_ = rdb.Set(ctx, "verify:"+shared.HashOpaqueToken(rawToken), userResp.ID, time.Hour).Err()

	if err := svc.VerifyEmail(ctx, rawToken); err != nil {
		t.Fatalf("expected VerifyEmail to succeed, got %v", err)
	}

	// Second verification attempt with same token must fail (atomic GetDel)
	if err := svc.VerifyEmail(ctx, rawToken); !errors.Is(err, ErrInvalidOrExpiredToken) {
		t.Fatalf("expected second VerifyEmail to fail with ErrInvalidOrExpiredToken, got %v", err)
	}

	// Suspended user CANNOT be reactivated by an old verification link
	uid := uuid.MustParse(userResp.ID)
	mq.users[uid].Status = "suspended"
	rawToken2 := "verify-token-suspended"
	_ = rdb.Set(ctx, "verify:"+shared.HashOpaqueToken(rawToken2), userResp.ID, time.Hour).Err()
	if err := svc.VerifyEmail(ctx, rawToken2); !errors.Is(err, ErrInvalidOrExpiredToken) {
		t.Fatalf("expected suspended user verification to fail, got %v", err)
	}
}

func TestAuthService_LoginRefreshReuseDetectionAndLogout(t *testing.T) {
	mq, _, _, _, tm, revChecker, al, _, svc := newTestEnv(t)
	ctx := context.Background()

	user := createActiveTestUser(t, mq, "bob@example.com", "CorrectPass123!", "member")

	// Wrong password fails
	if _, err := svc.Login(ctx, LoginUserRequest{Email: "bob@example.com", Password: "WrongPassword!"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// Login succeeds
	authResp, err := svc.Login(ctx, LoginUserRequest{Email: "bob@example.com", Password: "CorrectPass123!"})
	if err != nil {
		t.Fatalf("expected Login to succeed, got %v", err)
	}
	if authResp.AccessToken == "" || authResp.RefreshToken == "" {
		t.Fatalf("expected access and refresh tokens")
	}

	// Logout immediately blacklists the access token JTI
	claims, err := tm.ValidateAccessToken(authResp.AccessToken)
	if err != nil {
		t.Fatalf("expected valid access token: %v", err)
	}
	if err := svc.Logout(ctx, claims, authResp.RefreshToken); err != nil {
		t.Fatalf("expected Logout to succeed, got %v", err)
	}
	revoked, err := revChecker.IsTokenRevoked(ctx, claims.UserID, claims.TokenVersion, claims.ID)
	if err != nil || !revoked {
		t.Fatalf("expected access token JTI to be immediately revoked after logout")
	}

	// Login again and test Refresh Token Rotation + Reuse Detection
	authResp2, err := svc.Login(ctx, LoginUserRequest{Email: "bob@example.com", Password: "CorrectPass123!"})
	if err != nil {
		t.Fatalf("second login failed: %v", err)
	}
	rotated, err := svc.RefreshToken(ctx, authResp2.RefreshToken)
	if err != nil {
		t.Fatalf("refresh token rotation failed: %v", err)
	}
	if rotated.RefreshToken == authResp2.RefreshToken {
		t.Fatalf("expected rotated refresh token to differ from old token")
	}

	// Reusing the OLD already-rotated refresh token must trigger reuse detection and revoke ALL sessions!
	if _, err := svc.RefreshToken(ctx, authResp2.RefreshToken); !errors.Is(err, ErrInvalidOrExpiredToken) {
		t.Fatalf("expected ErrInvalidOrExpiredToken on refresh reuse, got %v", err)
	}
	if mq.users[user.ID].TokenVersion != 2 {
		t.Fatalf("expected token_version to be bumped to 2 on refresh token reuse, got %d", mq.users[user.ID].TokenVersion)
	}
	// The newer rotated token must also now be revoked!
	if _, err := svc.RefreshToken(ctx, rotated.RefreshToken); !errors.Is(err, ErrInvalidOrExpiredToken) {
		t.Fatalf("expected rotated token to be invalidated after reuse detection, got %v", err)
	}

	// Verify audit event logged
	foundReuseEvent := false
	for _, e := range al.entries {
		if e.Action == "auth.refresh_token_reuse_detected" {
			foundReuseEvent = true
		}
	}
	if !foundReuseEvent {
		t.Fatalf("expected auth.refresh_token_reuse_detected audit event")
	}
}

func TestAuthService_MFA_EncryptedSecret_ReplayAndLockout(t *testing.T) {
	mq, _, _, _, _, _, _, _, svc := newTestEnv(t)
	ctx := context.Background()

	user := createActiveTestUser(t, mq, "mfa@example.com", "Password123!", "member")

	// 1. Setup MFA
	setupRes, err := svc.SetupMFA(ctx, user.ID)
	if err != nil {
		t.Fatalf("SetupMFA failed: %v", err)
	}
	if len(setupRes.RecoveryCodes) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(setupRes.RecoveryCodes))
	}

	// 2. Enable MFA with valid TOTP code
	validCode, err := totp.GenerateCode(setupRes.Secret, time.Now())
	if err != nil {
		t.Fatalf("failed to generate TOTP code: %v", err)
	}
	if err := svc.EnableMFA(ctx, user.ID, validCode); err != nil {
		t.Fatalf("EnableMFA failed: %v", err)
	}

	// 3. Stored DB mfa_secret MUST be encrypted with AES-256-GCM (NOT plaintext!)
	storedSecret := mq.users[user.ID].MfaSecret.String
	if !strings.HasPrefix(storedSecret, "enc:v1:") || strings.Contains(storedSecret, setupRes.Secret) {
		t.Fatalf("mfa_secret in DB must be encrypted, got %q", storedSecret)
	}

	// 4. Login now issues an MFA step-up challenge
	loginRes, err := svc.Login(ctx, LoginUserRequest{Email: "mfa@example.com", Password: "Password123!"})
	if err != nil || !loginRes.MFARequired || loginRes.MFAToken == "" {
		t.Fatalf("expected MFA challenge on login, got res=%+v err=%v", loginRes, err)
	}

	// 5. Replaying the exact same TOTP code used during EnableMFA within 90s must be rejected!
	if _, err := svc.VerifyMFA(ctx, MFAVerifyRequest{MFAToken: loginRes.MFAToken, Code: validCode}); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("expected replayed TOTP code to be rejected with ErrInvalidMFACode, got %v", err)
	}

	// 6. Verify MFA with a recovery code succeeds and consumes that recovery code atomically
	verifyRes, err := svc.VerifyMFA(ctx, MFAVerifyRequest{
		MFAToken:     loginRes.MFAToken,
		RecoveryCode: setupRes.RecoveryCodes[0],
	})
	if err != nil || verifyRes.AccessToken == "" {
		t.Fatalf("expected VerifyMFA with recovery code to succeed, got res=%+v err=%v", verifyRes, err)
	}
	if len(mq.users[user.ID].MfaRecoveryCodes) != 7 {
		t.Fatalf("expected 7 remaining recovery codes, got %d", len(mq.users[user.ID].MfaRecoveryCodes))
	}

	// 7. 5 failed MFA verify attempts lock out & invalidate the challenge token
	loginRes2, _ := svc.Login(ctx, LoginUserRequest{Email: "mfa@example.com", Password: "Password123!"})
	for i := range maxMFAVerifyAttempts - 1 {
		if _, err := svc.VerifyMFA(ctx, MFAVerifyRequest{MFAToken: loginRes2.MFAToken, RecoveryCode: "WRONG-CODE"}); !errors.Is(err, ErrInvalidRecoveryCode) {
			t.Fatalf("attempt %d: expected ErrInvalidRecoveryCode, got %v", i+1, err)
		}
	}
	if _, err := svc.VerifyMFA(ctx, MFAVerifyRequest{MFAToken: loginRes2.MFAToken, RecoveryCode: "WRONG-CODE"}); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("final attempt: expected ErrTooManyAttempts, got %v", err)
	}
	// Challenge must now be gone
	if _, err := svc.VerifyMFA(ctx, MFAVerifyRequest{MFAToken: loginRes2.MFAToken, RecoveryCode: setupRes.RecoveryCodes[1]}); !errors.Is(err, ErrInvalidMFAToken) {
		t.Fatalf("expected challenge to be invalidated after lockout, got %v", err)
	}
}

func TestAuthService_ResetPassword_ChangePassword_And_AdminSuspend(t *testing.T) {
	mq, mtx, _, rdb, _, _, _, _, svc := newTestEnv(t)
	ctx := context.Background()

	admin := createActiveTestUser(t, mq, "admin@example.com", "AdminPass123!", "admin")
	member := createActiveTestUser(t, mq, "member@example.com", "MemberPass123!", "member")

	// Seed reset token (hashed) & 2 active refresh tokens (hashed)
	rawReset := "valid-reset-token-123"
	_ = rdb.Set(ctx, "reset:"+shared.HashOpaqueToken(rawReset), member.ID.String(), 15*time.Minute).Err()
	h1 := shared.HashOpaqueToken("rt-1")
	h2 := shared.HashOpaqueToken("rt-2")
	_ = rdb.Set(ctx, "refresh:"+h1, member.ID.String(), time.Hour).Err()
	_ = rdb.Set(ctx, "refresh:"+h2, member.ID.String(), time.Hour).Err()
	_ = rdb.SAdd(ctx, fmt.Sprintf("user:%s:refresh_tokens", member.ID.String()), h1, h2).Err()

	if err := svc.ResetPassword(ctx, ResetPasswordRequest{
		Token:              rawReset,
		NewPassword:        "NewSecurePass123!",
		ConfirmNewPassword: "NewSecurePass123!",
	}); err != nil {
		t.Fatalf("ResetPassword failed: %v", err)
	}

	if mtx.txCalled == 0 {
		t.Fatalf("expected ResetPassword to run inside a transaction")
	}
	if mq.users[member.ID].TokenVersion != 2 {
		t.Fatalf("expected token_version 2 after reset, got %d", mq.users[member.ID].TokenVersion)
	}
	if exists, _ := rdb.Exists(ctx, "refresh:"+h1, "refresh:"+h2).Result(); exists != 0 {
		t.Fatalf("expected all refresh tokens revoked after password reset")
	}

	// ChangePassword while logged in
	if err := svc.ChangePassword(ctx, member.ID, ChangePasswordRequest{
		CurrentPassword:    "NewSecurePass123!",
		NewPassword:        "EvenNewerPass456!",
		ConfirmNewPassword: "EvenNewerPass456!",
	}); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if mq.users[member.ID].TokenVersion != 3 {
		t.Fatalf("expected token_version 3 after change password, got %d", mq.users[member.ID].TokenVersion)
	}

	// Admin cannot suspend themselves
	if err := svc.UpdateUserStatus(ctx, admin.ID, admin.ID, "suspended"); !errors.Is(err, ErrCannotModifySelf) {
		t.Fatalf("expected ErrCannotModifySelf, got %v", err)
	}

	// Admin suspending member bumps token_version immediately
	if err := svc.UpdateUserStatus(ctx, admin.ID, member.ID, "suspended"); err != nil {
		t.Fatalf("UpdateUserStatus failed: %v", err)
	}
	if mq.users[member.ID].Status != "suspended" || mq.users[member.ID].TokenVersion != 4 {
		t.Fatalf("expected suspended status & token_version 4, got status=%s v=%d", mq.users[member.ID].Status, mq.users[member.ID].TokenVersion)
	}

	// Paginated ListUsers
	usersPage, err := svc.ListUsers(ctx, 1, 10)
	if err != nil || usersPage.TotalCount != 2 || len(usersPage.Data) != 2 {
		t.Fatalf("unexpected ListUsers result: %+v err=%v", usersPage, err)
	}
}

func TestAuthService_ListAuditLogsAndPermissions(t *testing.T) {
	mq, _, _, _, _, _, _, _, svc := newTestEnv(t)
	ctx := context.Background()

	actorID := uuid.New()
	mq.auditLogs = []db.AuditLog{
		{
			ID:           uuid.New(),
			ActorID:      pgtype.UUID{Bytes: actorID, Valid: true},
			ActorEmail:   pgtype.Text{String: "admin@example.com", Valid: true},
			ActorRole:    pgtype.Text{String: "admin", Valid: true},
			Action:       "auth.login",
			ResourceType: "session",
			Status:       "success",
			IpAddress:    "127.0.0.1",
			UserAgent:    "Go-Test",
			Metadata:     []byte(`{"ip":"127.0.0.1"}`),
			CreatedAt:    time.Now(),
		},
	}

	res, err := svc.ListAuditLogs(ctx, 1, 20)
	if err != nil || res.TotalCount != 1 || len(res.Data) != 1 {
		t.Fatalf("unexpected ListAuditLogs result: %+v err=%v", res, err)
	}

	perms, err := svc.GetUserPermissions(ctx, "admin")
	if err != nil || perms.Role != "admin" || len(perms.Permissions) == 0 {
		t.Fatalf("unexpected GetUserPermissions result: %+v err=%v", perms, err)
	}
}
