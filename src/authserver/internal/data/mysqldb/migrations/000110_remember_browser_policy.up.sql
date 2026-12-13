-- Remembered-browser policy on settings and per-client participation on clients (#1168 decision 2).
-- See the sqlite migration of the same number for the defaults and rolling-upgrade behavior.
ALTER TABLE `settings` ADD COLUMN `remember_browser_enabled` tinyint(1) NOT NULL DEFAULT 1;
ALTER TABLE `settings` ADD COLUMN `remember_browser_lifetime_days` int NOT NULL DEFAULT 30;
ALTER TABLE `clients` ADD COLUMN `allow_remembered_browser` tinyint(1) NOT NULL DEFAULT 0;
