ALTER TABLE `clients` ADD COLUMN `disabled_sign_in_methods` longtext NOT NULL DEFAULT ('[]');
