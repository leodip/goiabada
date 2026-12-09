-- Pending staged rotation of the admin console's own client secret (#1033). See the sqlite
-- migration of the same number for why and for the six questions.
CREATE TABLE `admin_console_secret_rotations` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `updated_at` datetime(6) DEFAULT NULL,
    `client_id` bigint unsigned NOT NULL,
    `staged_secret_encrypted` longblob NOT NULL,
    `started_at` datetime(6) NOT NULL,
    `staged_last_used_at` datetime(6) DEFAULT NULL,
    `staged_sign_in_verified_at` datetime(6) DEFAULT NULL,
    `current_last_used_at` datetime(6) DEFAULT NULL,
    `current_sign_in_verified_at` datetime(6) DEFAULT NULL,
    `current_used_since_staged_sign_in` tinyint(1) NOT NULL DEFAULT 0,
    `staged_used_since_current_sign_in` tinyint(1) NOT NULL DEFAULT 0,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_admin_console_secret_rotations_client_id` (`client_id`),
    CONSTRAINT `fk_admin_console_secret_rotations_client` FOREIGN KEY (`client_id`) REFERENCES `clients` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;
