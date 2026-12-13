-- Remembered browsers and non-cascading session association snapshot (#1169 decision 3). See
-- the sqlite migration of the same number for the columns, indexes, and #1168 ordering rule.
--
-- The table and the added user_sessions column are pinned to utf8mb4_0900_as_cs (#283) so
-- secret_hash and management_id comparisons are case- and accent-sensitive. The composite
-- index leads with user_id so InnoDB reuses it for fk_remembered_browsers_user without adding
-- an extra engine-named key.
CREATE TABLE `remembered_browsers` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `user_id` bigint unsigned NOT NULL,
    `management_id` varchar(32) NOT NULL,
    `secret_hash` varchar(64) NOT NULL,
    `browser_name` varchar(256) NOT NULL,
    `browser_os` varchar(64) NOT NULL,
    `created_at` datetime(6) NOT NULL,
    `last_used_at` datetime(6) DEFAULT NULL,
    `expires_at` datetime(6) NOT NULL,
    `auth_state_generation` bigint NOT NULL,
    `otp_config_generation` bigint NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_remembered_browsers_secret_hash` (`secret_hash`),
    UNIQUE KEY `idx_remembered_browsers_management_id` (`management_id`),
    KEY `idx_remembered_browsers_user_id_created_at_id` (`user_id`, `created_at`, `id`),
    KEY `idx_remembered_browsers_expires_at` (`expires_at`),
    CONSTRAINT `fk_remembered_browsers_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;

ALTER TABLE `user_sessions` ADD COLUMN `remembered_browser_management_id` varchar(32) COLLATE utf8mb4_0900_as_cs DEFAULT NULL;
