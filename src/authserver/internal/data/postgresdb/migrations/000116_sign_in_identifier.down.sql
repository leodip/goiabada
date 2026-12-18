ALTER TABLE settings DROP COLUMN sign_in_identifier;
ALTER TABLE settings DROP COLUMN email_collection;
DROP INDEX idx_users_username_key;
ALTER TABLE users DROP COLUMN username_key;
UPDATE users SET username = '' WHERE username IS NULL;
ALTER TABLE users ALTER COLUMN username SET NOT NULL;
CREATE INDEX idx_username ON users(username);
