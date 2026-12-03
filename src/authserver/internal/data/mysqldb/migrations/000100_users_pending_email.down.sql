-- Reverses migration 000100 (#947 decision 13). See the sqlite migration for why only the column
-- is dropped.
ALTER TABLE `users` DROP COLUMN `pending_email`;
