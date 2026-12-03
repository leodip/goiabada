-- The pending email address a signed-in user asked to move to (#947 decision 3). See the sqlite
-- migration of the same number for why and for the six questions.
--
-- 254 wide, matching users.email, nullable with no default, no index and not unique. PostgreSQL
-- compares strings byte-wise, so it needs no collation pin.
ALTER TABLE users ADD COLUMN pending_email varchar(254) NULL;
