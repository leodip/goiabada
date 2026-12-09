-- Pending staged rotation of the admin console's own client secret (#1033).
--
-- Holds at most one pending replacement secret for admin-console-client while the deployment
-- switches over, together with usage and fresh-sign-in verification state so the old secret is not
-- retired before every instance has switched and a fresh admin sign-in has succeeded, and a
-- cancellation after partial switch-over cannot discard the staged secret until instances move back
-- and a fresh admin sign-in succeeds with the current secret.
--
-- The six questions a migration answers: (1) all four engines. (2) staged_secret_encrypted is
-- AES-GCM ciphertext matching clients.client_secret_encrypted (BLOB on SQLite, LONGBLOB on MySQL,
-- BYTEA on PostgreSQL, VARBINARY(MAX) on SQL Server); timestamps match created_at/updated_at;
-- boolean guards default to false. (3) Lookup and updates are by client_id. (4) client_id is unique
-- across the table (idx_admin_console_secret_rotations_client_id) so at most one rotation can be
-- pending at a time. (5) New empty table, no existing rows change meaning. (6) Each schema.golden
-- gains admin_console_secret_rotations.
CREATE TABLE admin_console_secret_rotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME,
    updated_at DATETIME,
    client_id INTEGER NOT NULL,
    staged_secret_encrypted BLOB NOT NULL,
    started_at DATETIME NOT NULL,
    staged_last_used_at DATETIME,
    staged_sign_in_verified_at DATETIME,
    current_last_used_at DATETIME,
    current_sign_in_verified_at DATETIME,
    current_used_since_staged_sign_in NUMERIC NOT NULL DEFAULT 0,
    staged_used_since_current_sign_in NUMERIC NOT NULL DEFAULT 0,
    CONSTRAINT fk_admin_console_secret_rotations_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_admin_console_secret_rotations_client_id ON admin_console_secret_rotations(client_id);
