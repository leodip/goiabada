-- Email stays the default. Absent identifiers do not participate in uniqueness (#674).
ALTER TABLE settings ADD sign_in_identifier NVARCHAR(24) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL CONSTRAINT df_settings_sign_in_identifier DEFAULT 'email';
ALTER TABLE settings ADD email_collection NVARCHAR(24) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL CONSTRAINT df_settings_email_collection DEFAULT 'required';
DROP INDEX idx_username ON users;
ALTER TABLE users ALTER COLUMN username NVARCHAR(32) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NULL;
ALTER TABLE users ADD username_key NVARCHAR(32) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NULL;
DROP INDEX idx_email ON users;
CREATE UNIQUE INDEX idx_email ON users(email) WHERE email IS NOT NULL;
UPDATE users SET username = NULL WHERE username = '';
EXEC(N'UPDATE users SET username_key = LOWER(username) WHERE username IS NOT NULL');
EXEC(N'CREATE UNIQUE INDEX idx_users_username_key ON users(username_key) WHERE username_key IS NOT NULL');
