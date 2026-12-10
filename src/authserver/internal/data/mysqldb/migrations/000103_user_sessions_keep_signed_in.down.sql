-- Migration 000103 down: drop user_sessions.keep_signed_in, and every recorded answer with it.
ALTER TABLE `user_sessions` DROP COLUMN `keep_signed_in`;
