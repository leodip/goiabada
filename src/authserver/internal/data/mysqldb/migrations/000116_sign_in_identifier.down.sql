ALTER TABLE settings DROP COLUMN sign_in_identifier;
ALTER TABLE settings DROP COLUMN email_collection;
DROP INDEX idx_users_username_key ON users;
ALTER TABLE users DROP COLUMN username_key;
UPDATE users SET username = '' WHERE username IS NULL;
ALTER TABLE users MODIFY COLUMN username varchar(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL;
CREATE INDEX idx_username ON users(username);
