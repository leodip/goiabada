-- Remembered browsers and non-cascading session association snapshot (#1169 decision 3). See
-- the sqlite migration of the same number for the columns, indexes, and #1168 ordering rule.
-- PostgreSQL compares strings byte-wise, so string columns need no collation pin.
CREATE TABLE remembered_browsers (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    management_id character varying(32) NOT NULL,
    secret_hash character varying(64) NOT NULL,
    browser_name character varying(256) NOT NULL,
    browser_os character varying(64) NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    last_used_at timestamp(6) without time zone NULL,
    expires_at timestamp(6) without time zone NOT NULL,
    auth_state_generation BIGINT NOT NULL,
    otp_config_generation BIGINT NOT NULL,
    CONSTRAINT fk_remembered_browsers_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_remembered_browsers_secret_hash ON remembered_browsers (secret_hash);
CREATE UNIQUE INDEX idx_remembered_browsers_management_id ON remembered_browsers (management_id);
CREATE INDEX idx_remembered_browsers_user_id_created_at_id ON remembered_browsers (user_id, created_at, id);
CREATE INDEX idx_remembered_browsers_expires_at ON remembered_browsers (expires_at);

ALTER TABLE user_sessions ADD COLUMN remembered_browser_management_id character varying(32) NULL;
