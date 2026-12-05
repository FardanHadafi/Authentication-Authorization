package shared

import (
	"context"
	"net/http"
	"time"
)

// Pinger abstracts dependency readiness checks (e.g. *pgxpool.Pool, *redis.Client).
type Pinger interface {
	Ping(ctx context.Context) error
}

type pingFunc func(ctx context.Context) error

func (f pingFunc) Ping(ctx context.Context) error { return f(ctx) }

// NewPingFunc adapts a plain ping closure to Pinger.
func NewPingFunc(fn func(ctx context.Context) error) Pinger {
	return pingFunc(fn)
}

// HealthzHandler responds 200 OK as long as the HTTP server process is alive (liveness probe).
func HealthzHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = WriteJSON(w, http.StatusOK, map[string]string{
			"status": "ok",
		})
	}
}

// ReadyzHandler verifies all critical dependencies (PostgreSQL, Redis) within a bounded timeout (readiness probe).
func ReadyzHandler(deps map[string]Pinger, timeout time.Duration) http.HandlerFunc {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		checks := make(map[string]string, len(deps))
		allHealthy := true

		for name, pinger := range deps {
			if pinger == nil {
				checks[name] = "unconfigured"
				allHealthy = false
				continue
			}
			if err := pinger.Ping(ctx); err != nil {
				checks[name] = "unhealthy"
				allHealthy = false
			} else {
				checks[name] = "ok"
			}
		}

		statusCode := http.StatusOK
		overall := "ready"
		if !allHealthy {
			statusCode = http.StatusServiceUnavailable
			overall = "not_ready"
		}

		_ = WriteJSON(w, statusCode, map[string]any{
			"status": overall,
			"checks": checks,
		})
	}
}
