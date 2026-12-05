package shared

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"authentication-authorization/shared/db"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

type TokenRevocationChecker interface {
	IsTokenRevoked(ctx context.Context, userID uuid.UUID, tokenVersion int, jti string) (bool, error)
	RevokeAllUserTokens(ctx context.Context, userID uuid.UUID, newVersion int) error
	BlacklistJTI(ctx context.Context, jti string, ttl time.Duration) error
}

type RedisRevocationChecker struct {
	redis   *redis.Client
	querier db.Querier
}

// NewRevocationChecker constructs a TokenRevocationChecker backed by Redis with an
// optional PostgreSQL db.Querier fallback for durability across Redis restarts/evictions.
func NewRevocationChecker(redisClient *redis.Client, queriers ...db.Querier) TokenRevocationChecker {
	var q db.Querier
	if len(queriers) > 0 {
		q = queriers[0]
	}
	return &RedisRevocationChecker{
		redis:   redisClient,
		querier: q,
	}
}

func (r *RedisRevocationChecker) IsTokenRevoked(ctx context.Context, userID uuid.UUID, tokenVersion int, jti string) (bool, error) {
	if r.redis == nil && r.querier == nil {
		return false, nil
	}

	var redisErr error

	// 1. Check specific JTI blacklist in Redis
	if r.redis != nil && jti != "" {
		blacklisted, err := r.redis.Exists(ctx, fmt.Sprintf("blacklist:jti:%s", jti)).Result()
		if err != nil {
			redisErr = err
		} else if blacklisted > 0 {
			return true, nil
		}
	}

	// 2. Check cached user token_version in Redis
	versionKey := fmt.Sprintf("user:%s:token_version", userID.String())
	if r.redis != nil {
		cachedVersionStr, err := r.redis.Get(ctx, versionKey).Result()
		if err == nil {
			if cachedVersion, convErr := strconv.Atoi(cachedVersionStr); convErr == nil {
				if tokenVersion < cachedVersion {
					return true, nil
				}
				return false, nil
			}
		} else if !errors.Is(err, redis.Nil) {
			redisErr = err
		}
	}

	// 3. Fallback to PostgreSQL on Redis cache miss or Redis outage
	if r.querier != nil {
		dbVersion, err := r.querier.GetUserTokenVersion(ctx, userID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return true, nil // User no longer exists -> treat token as revoked
			}
			// Fail-closed: cannot verify revocation against either store
			return true, fmt.Errorf("verify token revocation in database: %w", err)
		}

		// Warm Redis cache best-effort
		if r.redis != nil && redisErr == nil {
			_ = r.redis.Set(ctx, versionKey, strconv.Itoa(int(dbVersion)), 30*24*time.Hour).Err()
		}

		if tokenVersion < int(dbVersion) {
			return true, nil
		}
		return false, nil
	}

	// If no DB fallback is configured and Redis itself errored, fail-closed
	if redisErr != nil {
		return true, fmt.Errorf("verify token revocation in redis: %w", redisErr)
	}

	return false, nil
}

func (r *RedisRevocationChecker) RevokeAllUserTokens(ctx context.Context, userID uuid.UUID, newVersion int) error {
	if r.redis == nil {
		return nil
	}
	versionKey := fmt.Sprintf("user:%s:token_version", userID.String())
	return r.redis.Set(ctx, versionKey, strconv.Itoa(newVersion), 30*24*time.Hour).Err()
}

func (r *RedisRevocationChecker) BlacklistJTI(ctx context.Context, jti string, ttl time.Duration) error {
	if r.redis == nil || jti == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	blacklistKey := fmt.Sprintf("blacklist:jti:%s", jti)
	return r.redis.Set(ctx, blacklistKey, "revoked", ttl).Err()
}
