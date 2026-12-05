package shared

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-redis/redis_rate/v10"
)

type KeyFunc func(r *http.Request) string

// IPExtractor safely extracts the client IP address while resisting header spoofing.
// Forwarded headers (CF-Connecting-IP, X-Real-IP, X-Forwarded-For) are ONLY honored
// when r.RemoteAddr belongs to an explicitly configured trusted proxy CIDR.
type IPExtractor struct {
	trustedNets []*net.IPNet
}

// NewIPExtractor parses a list of CIDR ranges or single IP addresses into an IPExtractor.
func NewIPExtractor(cidrs []string) (*IPExtractor, error) {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, entry := range cidrs {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, ipNet, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", entry, err)
			}
			nets = append(nets, ipNet)
		} else {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("invalid trusted proxy IP %q", entry)
			}
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip = v4
				bits = 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return &IPExtractor{trustedNets: nets}, nil
}

func (e *IPExtractor) isTrusted(ip net.IP) bool {
	if e == nil || ip == nil {
		return false
	}
	for _, n := range e.trustedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func parseHostIP(raw string) (string, net.IP) {
	raw = strings.TrimSpace(raw)
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	host = strings.Trim(host, "[]")
	return host, net.ParseIP(host)
}

func validHeaderIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return ""
}

// Extract returns the verified client IP address for request r.
func (e *IPExtractor) Extract(r *http.Request) string {
	remoteHost, remoteIP := parseHostIP(r.RemoteAddr)

	// Never trust forwarded headers unless the immediate TCP peer is a trusted proxy
	if !e.isTrusted(remoteIP) {
		if remoteIP != nil {
			return remoteIP.String()
		}
		return remoteHost
	}

	if cfIP := validHeaderIP(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
		return cfIP
	}

	if xRealIP := validHeaderIP(r.Header.Get("X-Real-IP")); xRealIP != "" {
		return xRealIP
	}

	if xForwarded := r.Header.Get("X-Forwarded-For"); xForwarded != "" {
		// Walk right-to-left skipping trusted proxies to prevent client-injected XFF spoofing
		parts := strings.Split(xForwarded, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			ip := net.ParseIP(candidate)
			if ip == nil {
				continue
			}
			if !e.isTrusted(ip) {
				return ip.String()
			}
		}
		// If every hop in XFF is trusted, take the leftmost valid IP
		for _, p := range parts {
			if ipStr := validHeaderIP(p); ipStr != "" {
				return ipStr
			}
		}
	}

	if remoteIP != nil {
		return remoteIP.String()
	}
	return remoteHost
}

var (
	ipExtractorMu      sync.RWMutex
	defaultIPExtractor = mustDefaultIPExtractor()
)

func mustDefaultIPExtractor() *IPExtractor {
	ext, err := NewIPExtractor([]string{"127.0.0.1/32", "::1/128"})
	if err != nil {
		panic(err)
	}
	return ext
}

// ConfigureTrustedProxies updates the package-level IPExtractor used by GetClientIP.
func ConfigureTrustedProxies(cidrs []string) error {
	ext, err := NewIPExtractor(cidrs)
	if err != nil {
		return err
	}
	ipExtractorMu.Lock()
	defaultIPExtractor = ext
	ipExtractorMu.Unlock()
	return nil
}

// GetClientIP extracts the real client IP while rejecting spoofed proxy headers from untrusted peers.
func GetClientIP(r *http.Request) string {
	ipExtractorMu.RLock()
	ext := defaultIPExtractor
	ipExtractorMu.RUnlock()
	return ext.Extract(r)
}

// IPKey menghasilkan kunci rate limit berdasarkan IP murni
func IPKey(prefix string) KeyFunc {
	return func(r *http.Request) string {
		return fmt.Sprintf("rate:%s:ip:%s", prefix, GetClientIP(r))
	}
}

// UserKey menghasilkan kunci rate limit berdasarkan User ID dari JWT claims
func UserKey(prefix string) KeyFunc {
	return func(r *http.Request) string {
		if claims := GetUserClaims(r.Context()); claims != nil {
			return fmt.Sprintf("rate:%s:user:%s", prefix, claims.UserID.String())
		}
		return ""
	}
}

// AutoKey memilih User ID jika sudah login, atau Client IP jika belum login
func AutoKey(prefix string) KeyFunc {
	return func(r *http.Request) string {
		if claims := GetUserClaims(r.Context()); claims != nil {
			return fmt.Sprintf("rate:%s:user:%s", prefix, claims.UserID.String())
		}

		return fmt.Sprintf("rate:%s:ip:%s", prefix, GetClientIP(r))
	}
}

// RateLimitMiddleware membatasi jumlah request menggunakan algoritma GCRA Redis (redis_rate)
func RateLimitMiddleware(limiter *redis_rate.Limiter, keyFunc KeyFunc, limit int, window time.Duration) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if limiter == nil {
				next.ServeHTTP(w, r)
				return
			}

			key := keyFunc(r)
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}

			// Evaluasi kuota di Redis via GCRA
			res, err := limiter.Allow(r.Context(), key, redis_rate.Limit{
				Rate:   limit,
				Period: window,
				Burst:  limit,
			})
			if err != nil {
				// Fail-open: Izinkan request jika koneksi Redis bermasalah
				next.ServeHTTP(w, r)
				return
			}

			// Pasang header standar IETF RateLimit
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(res.ResetAfter).Unix(), 10))

			// Jika kuota habis, tolak dengan 429 Too Many Requests
			if res.Allowed == 0 {
				retryAfterSecs := max(1, int(res.RetryAfter.Seconds()))
				w.Header().Set("Retry-After", strconv.Itoa(retryAfterSecs))

				WriteError(w, http.StatusTooManyRequests, fmt.Sprintf("too many requests, please try again in %d seconds", retryAfterSecs))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
