package shared

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"uuid"
)

type contextKey string

const RequestIDKey contextKey = "request_id"
const UserClaimsKey contextKey = "user_claims"
const ClientInfoKey contextKey = "client_info"

type ClientInfo struct {
	IP        string
	UserAgent string
}

func GetClientInfo(ctx context.Context) ClientInfo {
	if info, ok := ctx.Value(ClientInfoKey).(ClientInfo); ok {
		return info
	}
	return ClientInfo{IP: "127.0.0.1", UserAgent: "unknown"}
}

// Helper untuk mengambil request ID dari context manapun
func GetRequestID(ctx context.Context) string {
	if id, ok := ctx.Value(RequestIDKey).(string); ok {
		return id
	}
	return ""
}

func GetUserClaims(ctx context.Context) *JWTClaims {
	if claims, ok := ctx.Value(UserClaimsKey).(*JWTClaims); ok {
		return claims
	}
	return nil
}

// Menginjeksi / meneruskan X-Request-ID serta ClientInfo ke context
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ambil dari header request jika ada (dibatasi panjangnya untuk keamanan)
		requestID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if requestID == "" || len(requestID) > 128 {
			requestID = uuid.NewV7().String()
		}

		w.Header().Set("X-Request-ID", requestID)

		clientInfo := ClientInfo{
			IP:        GetClientIP(r),
			UserAgent: r.UserAgent(),
		}

		ctx := context.WithValue(r.Context(), RequestIDKey, requestID)
		ctx = context.WithValue(ctx, ClientInfoKey, clientInfo)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RecoveryMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wrapped := newResponseWriter(w)
			defer func() {
				if rec := recover(); rec != nil {
					reqID := GetRequestID(r.Context())
					stack := string(debug.Stack())

					logger.Error("panic recovered during request processing",
						"request_id", reqID,
						"method", r.Method,
						"path", r.URL.Path,
						"client_ip", GetClientIP(r),
						"panic", rec,
						"stack_trace", stack,
					)

					if !wrapped.wroteHeader {
						wrapped.Header().Set("Connection", "close")
						WriteError(wrapped, http.StatusInternalServerError, "internal server error")
					}
				}
			}()

			next.ServeHTTP(wrapped, r)
		})
	}
}

type responseWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int64
	wroteHeader  bool
}

func newResponseWriter(w http.ResponseWriter) *responseWriter {
	if rw, ok := w.(*responseWriter); ok {
		return rw
	}

	return &responseWriter{
		ResponseWriter: w,
		statusCode:     http.StatusOK,
	}
}

func (rw *responseWriter) WriteHeader(code int) {
	if !rw.wroteHeader {
		rw.statusCode = code
		rw.wroteHeader = true
		rw.ResponseWriter.WriteHeader(code)
	}
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}

	n, err := rw.ResponseWriter.Write(b)
	rw.bytesWritten += int64(n)
	return n, err
}

// Unwrap mendukung http.ResponseController (Standard Go 1.20+)
func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

// Mencatat log terstruktur untuk setiap HTTP Request
func LoggingMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Abaikan noise logging untuk endpoint internal scrape & liveness/readiness
			if r.URL.Path == "/metrics" || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				next.ServeHTTP(w, r)
				return
			}

			start := time.Now()
			reqID := GetRequestID(r.Context())
			clientIP := GetClientIP(r)

			wrapped := newResponseWriter(w)
			next.ServeHTTP(wrapped, r)

			duration := time.Since(start)

			traceID, _ := r.Context().Value(TraceIDKey).(string)
			spanID, _ := r.Context().Value(SpanIDKey).(string)

			msg := "http request completed"
			attrs := []any{
				"request_id", reqID,
				"method", r.Method,
				"path", r.URL.Path,
				"status", wrapped.statusCode,
				"duration_ms", duration.Milliseconds(),
				"bytes", wrapped.bytesWritten,
				"client_ip", clientIP,
				"user_agent", r.UserAgent(),
			}

			if traceID != "" {
				attrs = append(attrs, "trace_id", traceID)
			}
			if spanID != "" {
				attrs = append(attrs, "span_id", spanID)
			}

			switch {
			case wrapped.statusCode >= 500:
				logger.Error(msg, attrs...)
			case wrapped.statusCode >= 400:
				logger.Warn(msg, attrs...)
			default:
				logger.Info(msg, attrs...)
			}
		})
	}
}

type Middleware func(http.Handler) http.Handler

// Chain menggabungkan beberapa middleware secara berurutan
func Chain(h http.Handler, middlewares ...Middleware) http.Handler {
	for _, mw := range slices.Backward(middlewares) {
		h = mw(h)
	}
	return h
}

// RequireAuth memvalidasi JWT Access Token dari header Authorization: Bearer <token>
// (dengan fallback ke httpOnly cookie access_token) serta memeriksa revocation status secara fail-closed.
func RequireAuth(tokenManager TokenManager, revocationCheckers ...TokenRevocationChecker) Middleware {
	var revocationChecker TokenRevocationChecker
	if len(revocationCheckers) > 0 {
		revocationChecker = revocationCheckers[0]
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var tokenString string

			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			if authHeader != "" {
				scheme, token, found := strings.Cut(authHeader, " ")
				if !found || !strings.EqualFold(scheme, "Bearer") {
					WriteError(w, http.StatusUnauthorized, "invalid authorization format, expected 'Bearer <token>'")
					return
				}
				tokenString = strings.TrimSpace(token)
			} else if cookie, err := r.Cookie(AccessTokenCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
				tokenString = strings.TrimSpace(cookie.Value)
			}

			if tokenString == "" {
				WriteError(w, http.StatusUnauthorized, "authorization header is required")
				return
			}

			claims, err := tokenManager.ValidateAccessToken(tokenString)
			if err != nil {
				WriteError(w, http.StatusUnauthorized, "invalid or expired access token")
				return
			}

			// Cek apakah token telah dicabut (Revocation Check via Redis + PostgreSQL fallback, fail-closed)
			if revocationChecker != nil {
				revoked, err := revocationChecker.IsTokenRevoked(r.Context(), claims.UserID, claims.TokenVersion, claims.ID)
				if err != nil {
					WriteError(w, http.StatusServiceUnavailable, "authentication verification temporarily unavailable")
					return
				}
				if revoked {
					WriteError(w, http.StatusUnauthorized, "access token has been revoked")
					return
				}
			}

			ctx := context.WithValue(r.Context(), UserClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireRole membatasi akses endpoint hanya untuk role tertentu (RBAC)
func RequireRole(allowedRoles ...string) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := GetUserClaims(r.Context())
			if claims == nil {
				WriteError(w, http.StatusUnauthorized, "unauthorized: no user identity found")
				return
			}

			if !slices.Contains(allowedRoles, claims.Role) {
				WriteError(w, http.StatusForbidden, "forbidden: insufficient permissions")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequirePermission membatasi akses endpoint berdasarkan permission granular (PBAC)
func RequirePermission(checker PermissionChecker, permission string) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := GetUserClaims(r.Context())
			if claims == nil {
				WriteError(w, http.StatusUnauthorized, "unauthorized: no user identity found")
				return
			}

			hasPerm, err := checker.HasPermission(r.Context(), claims.Role, permission)
			if err != nil || !hasPerm {
				WriteError(w, http.StatusForbidden, fmt.Sprintf("forbidden: missing required permission '%s'", permission))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
