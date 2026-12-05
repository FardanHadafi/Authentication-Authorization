package auth

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"authentication-authorization/shared"

	"github.com/go-playground/validator/v10"
)

func newTestRouter(t *testing.T) (http.Handler, *inMemoryQuerier, shared.TokenManager) {
	t.Helper()

	mq, _, _, rdb, tm, revChecker, _, _, svc := newTestEnv(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	validate := validator.New(validator.WithRequiredStructEnabled())

	cfg := shared.Config{
		AppEnv:              "development",
		AppURL:              "http://localhost:8080",
		FrontendURL:         "http://localhost:5173",
		MaxRequestBodyBytes: 1024, // Small limit in test to verify 413 handling
	}

	handler := NewAuthHandler(svc, logger, validate, cfg)
	pc := shared.NewPermissionChecker(mq, rdb)

	mux := http.NewServeMux()
	RegisterRoutes(mux, handler, tm, nil, revChecker, pc)

	router := shared.Chain(
		mux,
		shared.RequestIDMiddleware,
		shared.SecurityHeadersMiddleware(false),
		shared.MaxBodyBytesMiddleware(cfg.MaxRequestBodyBytes),
	)

	return router, mq, tm
}

func TestHTTP_FullAuthLifecycle_LoginMeLogoutRevocationAndRBAC(t *testing.T) {
	router, mq, _ := newTestRouter(t)

	admin := createActiveTestUser(t, mq, "admin@example.com", "AdminPass123!", "admin")
	member := createActiveTestUser(t, mq, "member@example.com", "MemberPass123!", "member")

	// 1. Login as member -> 200 OK + httpOnly cookies set
	loginBody := `{"email":"member@example.com","password":"MemberPass123!"}`
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(loginBody))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d: %s", rec.Code, rec.Body.String())
	}

	var memberAuth AuthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &memberAuth); err != nil {
		t.Fatalf("failed to parse login response: %v", err)
	}
	if len(rec.Result().Cookies()) < 2 {
		t.Fatalf("expected access_token and refresh_token cookies on login")
	}

	// 2. GET /api/auth/me works with Bearer token
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+memberAuth.AccessToken)
	meRec := httptest.NewRecorder()
	router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/me, got %d", meRec.Code)
	}

	// 3. Member calling admin endpoint -> 403 Forbidden (PBAC enforced)
	adminUsersReq := httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
	adminUsersReq.Header.Set("Authorization", "Bearer "+memberAuth.AccessToken)
	adminUsersRec := httptest.NewRecorder()
	router.ServeHTTP(adminUsersRec, adminUsersReq)
	if adminUsersRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for member on /api/admin/users, got %d", adminUsersRec.Code)
	}

	// 4. Logout requires auth, returns 200, and IMMEDIATELY revokes the Access Token!
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", strings.NewReader(`{"refresh_token":"`+memberAuth.RefreshToken+`"}`))
	logoutReq.Header.Set("Authorization", "Bearer "+memberAuth.AccessToken)
	logoutRec := httptest.NewRecorder()
	router.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d: %s", logoutRec.Code, logoutRec.Body.String())
	}

	// Calling /api/auth/me with the logged-out access token MUST immediately return 401!
	meAfterLogoutReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meAfterLogoutReq.Header.Set("Authorization", "Bearer "+memberAuth.AccessToken)
	meAfterLogoutRec := httptest.NewRecorder()
	router.ServeHTTP(meAfterLogoutRec, meAfterLogoutReq)
	if meAfterLogoutRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout JTI revocation, got %d", meAfterLogoutRec.Code)
	}

	// 5. Login as admin -> GET /api/admin/users returns paginated 200 & PATCH status suspends member
	adminLoginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"AdminPass123!"}`))
	adminLoginRec := httptest.NewRecorder()
	router.ServeHTTP(adminLoginRec, adminLoginReq)
	var adminAuth AuthResponse
	_ = json.Unmarshal(adminLoginRec.Body.Bytes(), &adminAuth)

	listReq := httptest.NewRequest(http.MethodGet, "/api/admin/users?page=1&limit=10", nil)
	listReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	listRec := httptest.NewRecorder()
	router.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin /api/admin/users, got %d", listRec.Code)
	}
	var pagedUsers PaginatedUsersResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &pagedUsers); err != nil || pagedUsers.TotalCount != 2 {
		t.Fatalf("expected 2 users in paginated response, got %+v err=%v", pagedUsers, err)
	}

	suspendReq := httptest.NewRequest(http.MethodPatch, "/api/admin/users/"+member.ID.String()+"/status", strings.NewReader(`{"status":"suspended"}`))
	suspendReq.Header.Set("Authorization", "Bearer "+adminAuth.AccessToken)
	suspendRec := httptest.NewRecorder()
	router.ServeHTTP(suspendRec, suspendReq)
	if suspendRec.Code != http.StatusOK {
		t.Fatalf("expected 200 when admin suspends member, got %d: %s", suspendRec.Code, suspendRec.Body.String())
	}

	// Suspended member trying to login receives 403 Forbidden (NOT 500!)
	suspendedLoginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(loginBody))
	suspendedLoginRec := httptest.NewRecorder()
	router.ServeHTTP(suspendedLoginRec, suspendedLoginReq)
	if suspendedLoginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for suspended account login, got %d", suspendedLoginRec.Code)
	}

	// Oversized request body returns 413 Request Entity Too Large
	bigBody := bytes.NewBufferString(`{"email":"` + strings.Repeat("a", 2048) + `@example.com","password":"Password123!"}`)
	bigReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bigBody)
	bigRec := httptest.NewRecorder()
	router.ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized payload, got %d", bigRec.Code)
	}

	// CSRF token endpoint sets _csrf cookie
	csrfReq := httptest.NewRequest(http.MethodGet, "/api/auth/csrf", nil)
	csrfRec := httptest.NewRecorder()
	router.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/csrf, got %d", csrfRec.Code)
	}

	_ = admin
}

func TestHTTP_LoginMFAChallenge_DoesNotSetEmptyCookies_VerifyMFASetsCookies(t *testing.T) {
	router, mq, _ := newTestRouter(t)

	user := createActiveTestUser(t, mq, "mfa-http@example.com", "Password123!", "member")

	// Login first to get token for SetupMFA
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"mfa-http@example.com","password":"Password123!"}`))
	loginRec := httptest.NewRecorder()
	router.ServeHTTP(loginRec, loginReq)
	var initAuth AuthResponse
	_ = json.Unmarshal(loginRec.Body.Bytes(), &initAuth)

	// Setup MFA via HTTP
	setupReq := httptest.NewRequest(http.MethodPost, "/api/auth/mfa/setup", nil)
	setupReq.Header.Set("Authorization", "Bearer "+initAuth.AccessToken)
	setupRec := httptest.NewRecorder()
	router.ServeHTTP(setupRec, setupReq)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/mfa/setup, got %d: %s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp MFASetupResponse
	_ = json.Unmarshal(setupRec.Body.Bytes(), &setupResp)

	// Enable MFA via HTTP (directly mark enabled in mock to avoid waiting 30s or reuse recovery code)
	mq.users[user.ID].MfaEnabled = true
	hashedCodes := make([]string, len(setupResp.RecoveryCodes))
	for i, c := range setupResp.RecoveryCodes {
		hashedCodes[i] = shared.HashRecoveryCode(c)
	}
	mq.users[user.ID].MfaRecoveryCodes = hashedCodes

	// Login now returns mfa_required=true and MUST NOT set empty auth cookies
	mfaLoginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"mfa-http@example.com","password":"Password123!"}`))
	mfaLoginRec := httptest.NewRecorder()
	router.ServeHTTP(mfaLoginRec, mfaLoginReq)
	if mfaLoginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on MFA login step 1, got %d", mfaLoginRec.Code)
	}
	if len(mfaLoginRec.Result().Cookies()) != 0 {
		t.Fatalf("expected NO auth cookies during MFA step-up challenge, got %v", mfaLoginRec.Result().Cookies())
	}
	var challengeResp AuthResponse
	_ = json.Unmarshal(mfaLoginRec.Body.Bytes(), &challengeResp)

	// Verify MFA via HTTP MUST set httpOnly auth cookies!
	verifyBody := `{"mfa_token":"` + challengeResp.MFAToken + `","recovery_code":"` + setupResp.RecoveryCodes[0] + `"}`
	verifyReq := httptest.NewRequest(http.MethodPost, "/api/auth/mfa/verify", strings.NewReader(verifyBody))
	verifyRec := httptest.NewRecorder()
	router.ServeHTTP(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/mfa/verify, got %d: %s", verifyRec.Code, verifyRec.Body.String())
	}
	if len(verifyRec.Result().Cookies()) < 2 {
		t.Fatalf("expected access_token and refresh_token cookies to be set on /api/auth/mfa/verify")
	}
}

func TestHTTP_AdditionalEndpoints_RegisterVerifyResetChangeAndPermissions(t *testing.T) {
	router, mq, _ := newTestRouter(t)

	// 1. Register -> 201 Created
	regRec := httptest.NewRecorder()
	router.ServeHTTP(regRec, httptest.NewRequest(http.MethodPost, "/api/auth/register", strings.NewReader(`{"full_name":"Jane Doe","email":"jane@example.com","password":"Password123!"}`)))
	if regRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on register, got %d: %s", regRec.Code, regRec.Body.String())
	}

	// 2. Duplicate register -> 409 Conflict
	dupRec := httptest.NewRecorder()
	router.ServeHTTP(dupRec, httptest.NewRequest(http.MethodPost, "/api/auth/register", strings.NewReader(`{"full_name":"Jane Doe","email":"jane@example.com","password":"Password123!"}`)))
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate register, got %d", dupRec.Code)
	}

	// 3. Resend verification -> 200 OK (anti-enumeration)
	resendRec := httptest.NewRecorder()
	router.ServeHTTP(resendRec, httptest.NewRequest(http.MethodPost, "/api/auth/resend-verification", strings.NewReader(`{"email":"jane@example.com"}`)))
	if resendRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on resend-verification, got %d", resendRec.Code)
	}

	// 4. Forgot password -> 200 OK (anti-enumeration even for unknown email)
	forgotRec := httptest.NewRecorder()
	router.ServeHTTP(forgotRec, httptest.NewRequest(http.MethodPost, "/api/auth/forgot-password", strings.NewReader(`{"email":"unknown@example.com"}`)))
	if forgotRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on forgot-password, got %d", forgotRec.Code)
	}

	// 5. Verify with missing token -> 400
	verifyMissing := httptest.NewRecorder()
	router.ServeHTTP(verifyMissing, httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil))
	if verifyMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on verify without token, got %d", verifyMissing.Code)
	}

	// 6. Active user: Login -> Refresh -> GetPermissions -> ChangePassword -> Admin AuditLogs
	admin := createActiveTestUser(t, mq, "ops@example.com", "OldPassword123!", "admin")
	loginRec := httptest.NewRecorder()
	router.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"ops@example.com","password":"OldPassword123!"}`)))
	var authResp AuthResponse
	_ = json.Unmarshal(loginRec.Body.Bytes(), &authResp)

	// Refresh via body
	refRec := httptest.NewRecorder()
	router.ServeHTTP(refRec, httptest.NewRequest(http.MethodPost, "/api/auth/refresh", strings.NewReader(`{"refresh_token":"`+authResp.RefreshToken+`"}`)))
	if refRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh, got %d: %s", refRec.Code, refRec.Body.String())
	}
	var refreshed AuthResponse
	_ = json.Unmarshal(refRec.Body.Bytes(), &refreshed)

	// Permissions endpoint
	permReq := httptest.NewRequest(http.MethodGet, "/api/auth/me/permissions", nil)
	permReq.Header.Set("Authorization", "Bearer "+refreshed.AccessToken)
	permRec := httptest.NewRecorder()
	router.ServeHTTP(permRec, permReq)
	if permRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/me/permissions, got %d", permRec.Code)
	}

	// Audit logs endpoint for admin
	auditReq := httptest.NewRequest(http.MethodGet, "/api/admin/audit-logs?page=1&limit=10", nil)
	auditReq.Header.Set("Authorization", "Bearer "+refreshed.AccessToken)
	auditRec := httptest.NewRecorder()
	router.ServeHTTP(auditRec, auditReq)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/admin/audit-logs, got %d", auditRec.Code)
	}

	// Change password -> 200 OK & immediately revokes previous access token!
	cpReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"current_password":"OldPassword123!","new_password":"NewPassword456!","confirm_new_password":"NewPassword456!"}`))
	cpReq.Header.Set("Authorization", "Bearer "+refreshed.AccessToken)
	cpRec := httptest.NewRecorder()
	router.ServeHTTP(cpRec, cpReq)
	if cpRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on change-password, got %d: %s", cpRec.Code, cpRec.Body.String())
	}

	// Old access token must be rejected immediately because token_version bumped
	staleReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	staleReq.Header.Set("Authorization", "Bearer "+refreshed.AccessToken)
	staleRec := httptest.NewRecorder()
	router.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after change-password bumped token_version, got %d", staleRec.Code)
	}
	_ = admin
}
