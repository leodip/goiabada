-- Email stays the default. Absent identifiers do not participate in uniqueness (#674).
ALTER TABLE settings ADD COLUMN sign_in_identifier TEXT NOT NULL DEFAULT 'email';
ALTER TABLE settings ADD COLUMN email_collection TEXT NOT NULL DEFAULT 'required';
DROP INDEX idx_username;
ALTER TABLE users ALTER COLUMN username DROP NOT NULL;
ALTER TABLE users ADD COLUMN username_key TEXT NULL;
UPDATE users SET username = NULL WHERE username = '';
UPDATE users SET username_key = LOWER(username) WHERE username IS NOT NULL;
CREATE UNIQUE INDEX idx_users_username_key ON users(username_key);
