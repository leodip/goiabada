-- The "Account Hub" setting (#1276). See the sqlite migration of the same number for defaults and
-- rolling-upgrade behavior.
ALTER TABLE `settings` ADD COLUMN `account_hub_enabled` tinyint(1) NOT NULL DEFAULT 1;
