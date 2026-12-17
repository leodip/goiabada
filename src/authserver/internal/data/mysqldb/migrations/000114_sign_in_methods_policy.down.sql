-- Removes the sign-in methods policy columns added by 000114, discarding stored choices (#1110).
ALTER TABLE `settings` DROP COLUMN `sign_in_methods_level_2`;
ALTER TABLE `settings` DROP COLUMN `sign_in_methods_level_1`;
