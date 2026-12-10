-- Each password entry's Keep me signed in answer on user_sessions (#1107 decision 3). See the
-- sqlite migration of the same number for what the column holds and why existing rows start false.
ALTER TABLE `user_sessions` ADD COLUMN `keep_signed_in` tinyint(1) NOT NULL DEFAULT 0;
