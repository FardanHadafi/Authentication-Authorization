package shared

import (
	"context"
	"errors"
	"testing"
	"time"

	"authentication-authorization/shared/db"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type mockRevocationQuerier struct {
	db.Querier
	version int32
	err     error
}

func (m *mockRevocationQuerier) GetUserTokenVersion(ctx context.Context, id uuid.UUID) (int32, error) {
	return m.version, m.err
}

func TestTokenRevocationChecker(t *testing.T) {
	s := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: s.Addr()})
	defer rdb.Close()

	checker := NewRevocationChecker(rdb)
	ctx := context.Background()
	userID := uuid.New()
	jti := uuid.New().String()

	// 1. Initial state: token version 1, not revoked
	revoked, err := checker.IsTokenRevoked(ctx, userID, 1, jti)
	if err != nil || revoked {
		t.Fatalf("expected token not revoked initially, got revoked=%v err=%v", revoked, err)
	}

	// 2. Blacklist JTI
	if err := checker.BlacklistJTI(ctx, jti, time.Hour); err != nil {
		t.Fatalf("failed to blacklist JTI: %v", err)
	}
	revoked, err = checker.IsTokenRevoked(ctx, userID, 1, jti)
	if err != nil || !revoked {
		t.Fatalf("expected blacklisted JTI to be revoked, got revoked=%v err=%v", revoked, err)
	}

	// 3. Global revocation via token_version
	newJTI := uuid.New().String()
	if err := checker.RevokeAllUserTokens(ctx, userID, 2); err != nil {
		t.Fatalf("failed to revoke all user tokens: %v", err)
	}
	revoked, err = checker.IsTokenRevoked(ctx, userID, 1, newJTI)
	if err != nil || !revoked {
		t.Fatalf("expected version 1 token to be revoked after bump to 2")
	}
	revoked, err = checker.IsTokenRevoked(ctx, userID, 2, newJTI)
	if err != nil || revoked {
		t.Fatalf("expected version 2 token to remain valid")
	}
}

func TestTokenRevocationChecker_PostgresFallbackAndFailClosed(t *testing.T) {
	s := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: s.Addr()})
	defer rdb.Close()

	ctx := context.Background()
	userID := uuid.New()

	// Redis is empty (simulates Redis restart/eviction), DB says token_version = 4
	mq := &mockRevocationQuerier{version: 4}
	checker := NewRevocationChecker(rdb, mq)

	revoked, err := checker.IsTokenRevoked(ctx, userID, 3, "jti-1")
	if err != nil || !revoked {
		t.Fatalf("expected DB fallback to revoke stale version 3 against DB version 4, got revoked=%v err=%v", revoked, err)
	}

	// Valid version 4 passes
	revoked, err = checker.IsTokenRevoked(ctx, userID, 4, "jti-2")
	if err != nil || revoked {
		t.Fatalf("expected version 4 to be valid, got revoked=%v err=%v", revoked, err)
	}

	// Both Redis down and DB error -> fail-closed (revoked=true, err!=nil)
	deadRedis := redis.NewClient(&redis.Options{Addr: "127.0.0.1:65531"})
	defer deadRedis.Close()
	failingDB := &mockRevocationQuerier{err: errors.New("db unavailable")}
	failClosedChecker := NewRevocationChecker(deadRedis, failingDB)

	revoked, err = failClosedChecker.IsTokenRevoked(ctx, userID, 4, "jti-3")
	if err == nil || !revoked {
		t.Fatalf("expected fail-closed behavior when both stores fail, got revoked=%v err=%v", revoked, err)
	}
}
