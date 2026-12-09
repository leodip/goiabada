-- Pending staged rotation of the admin console's own client secret (#1033). See the sqlite
-- migration of the same number for why and for the six questions.
CREATE TABLE admin_console_secret_rotations (
    id BIGSERIAL PRIMARY KEY,
    created_at timestamp(6) without time zone,
    updated_at timestamp(6) without time zone,
    client_id BIGINT NOT NULL,
    staged_secret_encrypted bytea NOT NULL,
    started_at timestamp(6) without time zone NOT NULL,
    staged_last_used_at timestamp(6) without time zone,
    staged_sign_in_verified_at timestamp(6) without time zone,
    current_last_used_at timestamp(6) without time zone,
    current_sign_in_verified_at timestamp(6) without time zone,
    current_used_since_staged_sign_in boolean NOT NULL DEFAULT false,
    staged_used_since_current_sign_in boolean NOT NULL DEFAULT false,
    CONSTRAINT fk_admin_console_secret_rotations_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_admin_console_secret_rotations_client_id ON admin_console_secret_rotations(client_id);
