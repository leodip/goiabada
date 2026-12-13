-- Remembered browsers and non-cascading session association snapshot (#1169 decision 3).
--
-- Version 000110 is reserved for #1168 (policy settings); do not deploy 000111 without 000110
-- because a database already at 000111 skips an earlier migration added afterwards (#1169
-- decision 1).
--
-- remembered_browsers stores revocable, time-limited browser entries keyed by a globally unique
-- SHA-256 hex digest of the canonical cookie secret (secret_hash, 64 lowercase hex characters)
-- and a separate globally unique random 16-byte management ID (management_id, 32 lowercase hex
-- characters). Only bounded display labels (browser_name, browser_os), UTC microsecond
-- timestamps (created_at, nullable last_used_at, expires_at), and both user generation snapshots
-- are stored; no raw user agent, device ID, fingerprint, or IP address is stored. Deleting a
-- user cascades away their remembered_browsers rows immediately.
--
-- user_sessions gains a nullable remembered_browser_management_id snapshot with no foreign key
-- or cascade so forgetting an entry never locks sessions and avoids SQL Server multi-path
-- cascades; earlier sessions start NULL and dangling references grant nothing.
CREATE TABLE remembered_browsers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    management_id TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    browser_name TEXT NOT NULL,
    browser_os TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    last_used_at DATETIME NULL,
    expires_at DATETIME NOT NULL,
    auth_state_generation INTEGER NOT NULL,
    otp_config_generation INTEGER NOT NULL,
    CONSTRAINT fk_remembered_browsers_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_remembered_browsers_secret_hash ON remembered_browsers (secret_hash);
CREATE UNIQUE INDEX idx_remembered_browsers_management_id ON remembered_browsers (management_id);
CREATE INDEX idx_remembered_browsers_user_id_created_at_id ON remembered_browsers (user_id, created_at, id);
CREATE INDEX idx_remembered_browsers_expires_at ON remembered_browsers (expires_at);

ALTER TABLE user_sessions ADD COLUMN remembered_browser_management_id TEXT NULL;
