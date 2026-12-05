-- name: CreateUser :one
INSERT INTO users (
    full_name,
    email,
    password_hash
) VALUES (
    $1, $2, $3
) RETURNING id, full_name, email, password_hash, role, status, token_version, mfa_enabled, created_at, updated_at;

-- name: GetUserByEmail :one
SELECT id, full_name, email, password_hash, role, status, token_version, mfa_enabled, mfa_secret, mfa_recovery_codes, created_at, updated_at
FROM users
WHERE LOWER(email) = LOWER($1)
LIMIT 1;

-- name: UpdateUserStatus :exec
UPDATE users
SET status = $2,
    updated_at = NOW()
WHERE id = $1;

-- name: ActivatePendingUser :one
UPDATE users
SET status = 'active',
    updated_at = NOW()
WHERE id = $1 AND status = 'pending'
RETURNING id;

-- name: GetUserByID :one
SELECT id, full_name, email, password_hash, role, status, token_version, mfa_enabled, mfa_secret, mfa_recovery_codes, created_at, updated_at
FROM users
WHERE id = $1
LIMIT 1;

-- name: GetUserByIDForUpdate :one
SELECT id, full_name, email, password_hash, role, status, token_version, mfa_enabled, mfa_secret, mfa_recovery_codes, created_at, updated_at
FROM users
WHERE id = $1
LIMIT 1
FOR UPDATE;

-- name: UpdateUserPassword :exec
UPDATE users
SET password_hash = $2,
    updated_at = NOW()
WHERE id = $1;

-- name: IncrementUserTokenVersion :one
UPDATE users
SET token_version = token_version + 1,
    updated_at = NOW()
WHERE id = $1
RETURNING token_version;

-- name: GetUserTokenVersion :one
SELECT token_version FROM users WHERE id = $1 LIMIT 1;

-- name: ListUsers :many
SELECT id, full_name, email, role, status, token_version, mfa_enabled, created_at, updated_at
FROM users
ORDER BY created_at DESC
LIMIT $1 OFFSET $2;

-- name: CountUsers :one
SELECT COUNT(*) FROM users;

-- name: EnableUserMFA :exec
UPDATE users
SET mfa_enabled = TRUE,
    mfa_secret = $2,
    mfa_recovery_codes = $3,
    updated_at = NOW()
WHERE id = $1;

-- name: DisableUserMFA :exec
UPDATE users
SET mfa_enabled = FALSE,
    mfa_secret = NULL,
    mfa_recovery_codes = '{}',
    updated_at = NOW()
WHERE id = $1;

-- name: UpdateUserRecoveryCodes :exec
UPDATE users
SET mfa_recovery_codes = $2,
    updated_at = NOW()
WHERE id = $1;
