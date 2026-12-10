-- Kept-session lifetimes on the settings row (#1107 decision 4). See the sqlite migration of the
-- same number for what the columns hold, why they default to 604800 and 2592000, and why an
-- existing row takes its own regular lifetimes.
ALTER TABLE `settings` ADD COLUMN `keep_signed_in_idle_timeout_in_seconds` int NOT NULL DEFAULT 604800;
ALTER TABLE `settings` ADD COLUMN `keep_signed_in_max_lifetime_in_seconds` int NOT NULL DEFAULT 2592000;

UPDATE `settings` SET
    `keep_signed_in_idle_timeout_in_seconds` = `user_session_idle_timeout_in_seconds`,
    `keep_signed_in_max_lifetime_in_seconds` = `user_session_max_lifetime_in_seconds`;
