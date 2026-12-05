package shared

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthzAndReadyzHandlers(t *testing.T) {
	// Liveness probe always 200
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	HealthzHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}

	// Readiness healthy -> 200
	readyOK := ReadyzHandler(map[string]Pinger{
		"postgres": NewPingFunc(func(ctx context.Context) error { return nil }),
		"redis":    NewPingFunc(func(ctx context.Context) error { return nil }),
	}, time.Second)
	recOK := httptest.NewRecorder()
	readyOK.ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on healthy /readyz, got %d", recOK.Code)
	}

	// Readiness degraded -> 503
	readyFail := ReadyzHandler(map[string]Pinger{
		"postgres": NewPingFunc(func(ctx context.Context) error { return nil }),
		"redis":    NewPingFunc(func(ctx context.Context) error { return errors.New("connection refused") }),
	}, time.Second)
	recFail := httptest.NewRecorder()
	readyFail.ServeHTTP(recFail, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on degraded /readyz, got %d", recFail.Code)
	}
	if !strings.Contains(recFail.Body.String(), `"redis":"unhealthy"`) {
		t.Fatalf("expected unhealthy redis status in body, got %s", recFail.Body.String())
	}
}

func TestMailTemplate_EscapesHTMLInjection(t *testing.T) {
	maliciousName := `<script>alert(1)</script><a href="https://evil.test">Click</a>`
	link := "https://app.example.com/api/auth/verify?token=abc123"

	rendered, err := renderEmailTemplate(verificationEmailTmpl, maliciousName, link)
	if err != nil {
		t.Fatalf("failed to render template: %v", err)
	}
	if strings.Contains(rendered, "<script>") || strings.Contains(rendered, `<a href="https://evil.test">`) {
		t.Fatalf("expected HTML injection in full_name to be escaped, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "&lt;script&gt;") {
		t.Fatalf("expected escaped script tag in rendered email")
	}
}
