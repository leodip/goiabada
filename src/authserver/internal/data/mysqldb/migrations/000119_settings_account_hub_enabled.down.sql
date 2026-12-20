-- Removes the account_hub_enabled column added by 000119, discarding the stored choice (#1276).
ALTER TABLE `settings` DROP COLUMN `account_hub_enabled`;
