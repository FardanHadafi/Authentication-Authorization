-- +goose Up
-- +goose StatementBegin
ALTER TABLE users
    ADD CONSTRAINT fk_users_role
    FOREIGN KEY (role) REFERENCES roles(id)
    ON UPDATE CASCADE ON DELETE RESTRICT;

ALTER TABLE users
    ADD CONSTRAINT chk_users_status
    CHECK (status IN ('pending', 'active', 'suspended', 'deleted'));

CREATE INDEX IF NOT EXISTS idx_users_created_at ON users (created_at DESC);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs table is append-only and immutable';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
DROP FUNCTION IF EXISTS prevent_audit_log_mutation();
DROP INDEX IF EXISTS idx_users_created_at;
ALTER TABLE users DROP CONSTRAINT IF EXISTS chk_users_status;
ALTER TABLE users DROP CONSTRAINT IF EXISTS fk_users_role;
-- +goose StatementEnd
