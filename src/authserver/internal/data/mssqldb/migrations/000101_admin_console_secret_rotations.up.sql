-- Pending staged rotation of the admin console's own client secret (#1033). See the sqlite
-- migration of the same number for why and for the six questions.
CREATE TABLE [admin_console_secret_rotations] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [client_id] BIGINT NOT NULL,
    [staged_secret_encrypted] VARBINARY(MAX) NOT NULL,
    [started_at] DATETIME2(6) NOT NULL,
    [staged_last_used_at] DATETIME2(6) NULL,
    [staged_sign_in_verified_at] DATETIME2(6) NULL,
    [current_last_used_at] DATETIME2(6) NULL,
    [current_sign_in_verified_at] DATETIME2(6) NULL,
    [current_used_since_staged_sign_in] BIT NOT NULL CONSTRAINT [df_admin_console_secret_rotations_current_used_since_staged_sign_in] DEFAULT 0,
    [staged_used_since_current_sign_in] BIT NOT NULL CONSTRAINT [df_admin_console_secret_rotations_staged_used_since_current_sign_in] DEFAULT 0,
    CONSTRAINT [fk_admin_console_secret_rotations_client] FOREIGN KEY ([client_id])
        REFERENCES [clients] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_admin_console_secret_rotations_client_id] ON [admin_console_secret_rotations]([client_id]);
