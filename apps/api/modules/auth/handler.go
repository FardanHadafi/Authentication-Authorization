package auth

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"authentication-authorization/shared"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
)

type AuthHandler interface {
	Register(w http.ResponseWriter, r *http.Request)
	VerifyEmail(w http.ResponseWriter, r *http.Request)
	Login(w http.ResponseWriter, r *http.Request)
	RefreshToken(w http.ResponseWriter, r *http.Request)
	Logout(w http.ResponseWriter, r *http.Request)
	ForgotPassword(w http.ResponseWriter, r *http.Request)
	ResetPassword(w http.ResponseWriter, r *http.Request)
	ChangePassword(w http.ResponseWriter, r *http.Request)
	ResendVerificationEmail(w http.ResponseWriter, r *http.Request)
	GetProfile(w http.ResponseWriter, r *http.Request)
	ListUsers(w http.ResponseWriter, r *http.Request)
	UpdateUserStatus(w http.ResponseWriter, r *http.Request)
	ListAuditLogs(w http.ResponseWriter, r *http.Request)
	GetCSRFToken(w http.ResponseWriter, r *http.Request)
	GetPermissions(w http.ResponseWriter, r *http.Request)
	SetupMFA(w http.ResponseWriter, r *http.Request)
	EnableMFA(w http.ResponseWriter, r *http.Request)
	DisableMFA(w http.ResponseWriter, r *http.Request)
	VerifyMFA(w http.ResponseWriter, r *http.Request)
}

type authHandler struct {
	authService AuthService
	logger      *slog.Logger
	validator   *validator.Validate
	cfg         shared.Config
}

func NewAuthHandler(authService AuthService, logger *slog.Logger, validator *validator.Validate, cfg shared.Config) AuthHandler {
	if cfg.FrontendURL == "" {
		cfg.FrontendURL = "http://localhost:5173"
	}
	return &authHandler{
		authService: authService,
		logger:      logger,
		validator:   validator,
		cfg:         cfg,
	}
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.UnmarshalRead(r.Body, dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			shared.WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		shared.WriteError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func parsePagination(r *http.Request) (int32, int32) {
	page := int32(1)
	limit := int32(20)

	if pageStr := r.URL.Query().Get("page"); pageStr != "" {
		if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
			page = int32(p)
		}
	}
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 100 {
			limit = int32(l)
		}
	}
	return page, limit
}

// handleError maps known domain sentinel errors to safe HTTP status codes and NEVER leaks internal errors.
func (h *authHandler) handleError(w http.ResponseWriter, action string, err error) {
	switch {
	case errors.Is(err, ErrEmailAlreadyExists):
		shared.WriteError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrInvalidCredentials),
		errors.Is(err, ErrInvalidMFAToken),
		errors.Is(err, ErrInvalidMFACode),
		errors.Is(err, ErrInvalidRecoveryCode):
		shared.WriteError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, ErrAccountNotVerified),
		errors.Is(err, ErrAccountInactive):
		shared.WriteError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrUserNotFound):
		shared.WriteError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrTooManyAttempts):
		shared.WriteError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, ErrInvalidOrExpiredToken),
		errors.Is(err, ErrMFAAlreadyEnabled),
		errors.Is(err, ErrMFANotEnabled),
		errors.Is(err, ErrMFASetupExpired),
		errors.Is(err, ErrMFACodeOrRecoveryRequired),
		errors.Is(err, ErrSamePassword),
		errors.Is(err, ErrCannotModifySelf):
		shared.WriteError(w, http.StatusBadRequest, err.Error())
	default:
		if h.logger != nil {
			h.logger.Error(action, "error", err)
		}
		shared.WriteError(w, http.StatusInternalServerError, "internal server error")
	}
}

func (h *authHandler) Register(w http.ResponseWriter, r *http.Request) {
	var request CreateUserRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), request); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, err := h.authService.Register(r.Context(), request)
	if err != nil {
		h.handleError(w, "failed to register user", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusCreated, user)
}

func (h *authHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		shared.WriteError(w, http.StatusBadRequest, "token is required")
		return
	}

	if err := h.authService.VerifyEmail(r.Context(), token); err != nil {
		h.handleError(w, "failed to verify email", err)
		return
	}

	frontendURL := strings.TrimRight(h.cfg.FrontendURL, "/")
	http.Redirect(w, r, fmt.Sprintf("%s/register?verified=true", frontendURL), http.StatusSeeOther)
}

func (h *authHandler) Login(w http.ResponseWriter, r *http.Request) {
	var request LoginUserRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), request); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	authResponse, err := h.authService.Login(r.Context(), request)
	if err != nil {
		h.handleError(w, "failed to login", err)
		return
	}

	// Only attach auth cookies when login completed without requiring an MFA step-up challenge
	if !authResponse.MFARequired && authResponse.AccessToken != "" {
		shared.SetAuthCookie(w, authResponse.AccessToken, authResponse.RefreshToken, h.cfg.IsProduction())
	}

	_ = shared.WriteJSON(w, http.StatusOK, authResponse)
}

func (h *authHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	var token string

	if r.Body != nil && r.ContentLength != 0 {
		var request RefreshTokenRequest
		if err := json.UnmarshalRead(r.Body, &request); err == nil {
			token = request.RefreshToken
		} else {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				shared.WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
		}
	}

	if strings.TrimSpace(token) == "" {
		if cookie, err := r.Cookie(shared.RefreshTokenCookieName); err == nil {
			token = cookie.Value
		}
	}

	token = strings.TrimSpace(token)
	if token == "" {
		shared.WriteError(w, http.StatusBadRequest, "refresh token is required")
		return
	}

	authResponse, err := h.authService.RefreshToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, ErrInvalidOrExpiredToken) {
			shared.ClearAuthCookie(w, h.cfg.IsProduction())
			shared.WriteError(w, http.StatusUnauthorized, "invalid or expired refresh token")
			return
		}
		h.handleError(w, "failed to refresh token", err)
		return
	}

	shared.SetAuthCookie(w, authResponse.AccessToken, authResponse.RefreshToken, h.cfg.IsProduction())
	_ = shared.WriteJSON(w, http.StatusOK, authResponse)
}

func (h *authHandler) Logout(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	var token string

	if r.Body != nil && r.ContentLength != 0 {
		var request LogoutRequest
		if err := json.UnmarshalRead(r.Body, &request); err == nil {
			token = request.RefreshToken
		}
	}

	if strings.TrimSpace(token) == "" {
		if cookie, err := r.Cookie(shared.RefreshTokenCookieName); err == nil {
			token = cookie.Value
		}
	}

	if err := h.authService.Logout(r.Context(), claims, token); err != nil && h.logger != nil {
		h.logger.Error("failed to revoke tokens during logout", "error", err)
	}

	shared.ClearAuthCookie(w, h.cfg.IsProduction())

	_ = shared.WriteJSON(w, http.StatusOK, MessageResponse{
		Message: "logged out successfully",
	})
}

func (h *authHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var request ForgotPasswordRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), request); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.authService.ForgotPassword(r.Context(), request); err != nil {
		h.handleError(w, "failed to process forgot password", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, MessageResponse{
		Message: "Jika email terdaftar di sistem kami, instruksi reset kata sandi telah dikirimkan ke kotak masuk Anda.",
	})
}

func (h *authHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var request ResetPasswordRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), request); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.authService.ResetPassword(r.Context(), request); err != nil {
		if errors.Is(err, ErrInvalidOrExpiredToken) {
			shared.WriteError(w, http.StatusBadRequest, "invalid or expired reset token")
			return
		}
		h.handleError(w, "failed to reset password", err)
		return
	}

	shared.ClearAuthCookie(w, h.cfg.IsProduction())

	_ = shared.WriteJSON(w, http.StatusOK, ResetPasswordResponse{
		Message: "password has been reset successfully, please login with your new password",
	})
}

func (h *authHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	if claims == nil {
		shared.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var request ChangePasswordRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), request); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.authService.ChangePassword(r.Context(), claims.UserID, request); err != nil {
		h.handleError(w, "failed to change password", err)
		return
	}

	shared.ClearAuthCookie(w, h.cfg.IsProduction())
	_ = shared.WriteJSON(w, http.StatusOK, MessageResponse{
		Message: "password changed successfully, please login again with your new password",
	})
}

func (h *authHandler) ResendVerificationEmail(w http.ResponseWriter, r *http.Request) {
	var request ResendVerificationEmailRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), request); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.authService.ResendVerificationEmail(r.Context(), request); err != nil {
		h.handleError(w, "failed to resend verification email", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, ResendVerificationEmailResponse{
		Message: "Jika email terdaftar dan belum diverifikasi, tautan verifikasi baru telah dikirimkan ke kotak masuk Anda.",
	})
}

func (h *authHandler) GetProfile(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	if claims == nil {
		shared.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	user, err := h.authService.GetProfile(r.Context(), claims.UserID)
	if err != nil {
		h.handleError(w, "failed to get user profile", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, user)
}

func (h *authHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	page, limit := parsePagination(r)

	res, err := h.authService.ListUsers(r.Context(), page, limit)
	if err != nil {
		h.handleError(w, "failed to list users", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, res)
}

func (h *authHandler) UpdateUserStatus(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	if claims == nil {
		shared.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	targetID, err := uuid.Parse(strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		shared.WriteError(w, http.StatusBadRequest, "invalid user id")
		return
	}

	var request UpdateUserStatusRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), request); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.authService.UpdateUserStatus(r.Context(), claims.UserID, targetID, request.Status); err != nil {
		h.handleError(w, "failed to update user status", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, MessageResponse{
		Message: "user status updated successfully",
	})
}

func (h *authHandler) ListAuditLogs(w http.ResponseWriter, r *http.Request) {
	page, limit := parsePagination(r)

	res, err := h.authService.ListAuditLogs(r.Context(), page, limit)
	if err != nil {
		h.handleError(w, "failed to list audit logs", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, res)
}

func (h *authHandler) GetCSRFToken(w http.ResponseWriter, r *http.Request) {
	token, err := shared.GenerateCSRFToken()
	if err != nil {
		if h.logger != nil {
			h.logger.Error("failed to generate csrf token", "error", err)
		}
		shared.WriteError(w, http.StatusInternalServerError, "failed to generate csrf token")
		return
	}

	shared.SetCSRFCookie(w, token, h.cfg.IsProduction())
	_ = shared.WriteJSON(w, http.StatusOK, CSRFTokenResponse{CSRFToken: token})
}

func (h *authHandler) GetPermissions(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	if claims == nil {
		shared.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	res, err := h.authService.GetUserPermissions(r.Context(), claims.Role)
	if err != nil {
		h.handleError(w, "failed to get user permissions", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, res)
}

func (h *authHandler) SetupMFA(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	if claims == nil {
		shared.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	res, err := h.authService.SetupMFA(r.Context(), claims.UserID)
	if err != nil {
		h.handleError(w, "failed to setup MFA", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, res)
}

func (h *authHandler) EnableMFA(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	if claims == nil {
		shared.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req MFAEnableRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), req); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.authService.EnableMFA(r.Context(), claims.UserID, req.Code); err != nil {
		h.handleError(w, "failed to enable MFA", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, MFAMessageResponse{
		Message: "Multi-Factor Authentication has been successfully enabled",
	})
}

func (h *authHandler) DisableMFA(w http.ResponseWriter, r *http.Request) {
	claims := shared.GetUserClaims(r.Context())
	if claims == nil {
		shared.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req MFADisableRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), req); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.authService.DisableMFA(r.Context(), claims.UserID, req.Code, req.Password); err != nil {
		h.handleError(w, "failed to disable MFA", err)
		return
	}

	_ = shared.WriteJSON(w, http.StatusOK, MFAMessageResponse{
		Message: "Multi-Factor Authentication has been successfully disabled",
	})
}

func (h *authHandler) VerifyMFA(w http.ResponseWriter, r *http.Request) {
	var req MFAVerifyRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}

	if err := h.validator.StructCtx(r.Context(), req); err != nil {
		shared.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	res, err := h.authService.VerifyMFA(r.Context(), req)
	if err != nil {
		h.handleError(w, "failed to verify MFA", err)
		return
	}

	// Set httpOnly auth cookies upon successful MFA verification
	shared.SetAuthCookie(w, res.AccessToken, res.RefreshToken, h.cfg.IsProduction())
	_ = shared.WriteJSON(w, http.StatusOK, res)
}
