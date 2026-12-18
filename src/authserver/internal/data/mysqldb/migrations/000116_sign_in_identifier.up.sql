-- Email stays the default. Absent identifiers do not participate in uniqueness (#674).
ALTER TABLE settings ADD COLUMN sign_in_identifier varchar(24) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL DEFAULT 'email';
ALTER TABLE settings ADD COLUMN email_collection varchar(24) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL DEFAULT 'required';
DROP INDEX idx_username ON users;
ALTER TABLE users MODIFY COLUMN username varchar(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NULL;
ALTER TABLE users ADD COLUMN username_key varchar(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NULL;
UPDATE users SET username = NULL WHERE username = '';
UPDATE users SET username_key = LOWER(username) WHERE username IS NOT NULL;
CREATE UNIQUE INDEX idx_users_username_key ON users(username_key);
