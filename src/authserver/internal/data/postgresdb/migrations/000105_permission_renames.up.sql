-- Records operator permissions on the authserver resource that an upgrade renamed to make room for
-- new built-in permissions (#1126 decisions 16 and 17). See the sqlite migration of the same
-- number for why permission_id is not a foreign key and why no .down.sql is kept.
-- PostgreSQL compares strings byte-wise, so the identifier columns need no collation pin.
CREATE TABLE permission_renames (
    id BIGSERIAL PRIMARY KEY,
    permission_id BIGINT NOT NULL,
    old_permission_identifier VARCHAR(40) NOT NULL,
    new_permission_identifier VARCHAR(40) NOT NULL,
    renamed_at TIMESTAMP(6) NOT NULL
);
CREATE INDEX idx_permission_renames_old_permission_identifier ON permission_renames (old_permission_identifier);
