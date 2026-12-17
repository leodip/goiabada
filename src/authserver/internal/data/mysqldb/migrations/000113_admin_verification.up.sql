-- New and upgraded deployments trust eligible remembered sign-ins by default.
ALTER TABLE `settings` ADD COLUMN `admin_verification` varchar(16) NOT NULL DEFAULT 'trust';
