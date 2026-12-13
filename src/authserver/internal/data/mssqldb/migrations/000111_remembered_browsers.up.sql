-- Remembered browsers and non-cascading session association snapshot (#1169 decision 3). See
-- the sqlite migration of the same number for the columns, indexes, and #1168 ordering rule.
--
-- Every string column is pinned to Latin1_General_100_CS_AS_KS_WS_SC_UTF8 (#283). The single
-- cascade starts from users with no FK from user_sessions, avoiding multi-path cascades.
-- Wrapped in an explicit transaction with XACT_ABORT ON so table creation and column addition
-- succeed or roll back together.
SET XACT_ABORT ON;
BEGIN TRANSACTION;

CREATE TABLE [remembered_browsers] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [user_id] BIGINT NOT NULL,
    [management_id] NVARCHAR(32) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [secret_hash] NVARCHAR(64) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [browser_name] NVARCHAR(256) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [browser_os] NVARCHAR(64) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [created_at] DATETIME2(6) NOT NULL,
    [last_used_at] DATETIME2(6) NULL,
    [expires_at] DATETIME2(6) NOT NULL,
    [auth_state_generation] BIGINT NOT NULL,
    [otp_config_generation] BIGINT NOT NULL,
    CONSTRAINT [fk_remembered_browsers_user] FOREIGN KEY ([user_id])
        REFERENCES [users] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_remembered_browsers_secret_hash] ON [remembered_browsers] ([secret_hash]);
CREATE UNIQUE INDEX [idx_remembered_browsers_management_id] ON [remembered_browsers] ([management_id]);
CREATE INDEX [idx_remembered_browsers_user_id_created_at_id] ON [remembered_browsers] ([user_id], [created_at], [id]);
CREATE INDEX [idx_remembered_browsers_expires_at] ON [remembered_browsers] ([expires_at]);

ALTER TABLE [user_sessions] ADD [remembered_browser_management_id] NVARCHAR(32) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NULL;

COMMIT TRANSACTION;
