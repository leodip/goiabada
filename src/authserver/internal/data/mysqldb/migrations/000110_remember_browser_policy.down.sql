-- Removes the remembered-browser policy columns added by 000110, discarding stored choices (#1168).
ALTER TABLE `clients` DROP COLUMN `allow_remembered_browser`;
ALTER TABLE `settings` DROP COLUMN `remember_browser_lifetime_days`;
ALTER TABLE `settings` DROP COLUMN `remember_browser_enabled`;
