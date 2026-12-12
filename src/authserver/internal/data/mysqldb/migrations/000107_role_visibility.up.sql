-- Role visibility by client (#1119 decisions 9 and 11). See the sqlite migration of the same
-- number for the visibility rule, why roles_visible_clients is separate from clients_roles, and
-- why this migration is the rollback floor.
--
-- The table holds no string column and is pinned to utf8mb4_0900_as_cs (#283) so any string
-- column added later starts there. InnoDB reuses idx_roles_visible_clients_role_id_client_id for
-- fk_roles_visible_clients_role and idx_roles_visible_clients_client_id for
-- fk_roles_visible_clients_client, keeping the exact same index names on all four engines.
ALTER TABLE `roles` ADD COLUMN `visible_to_all_clients` tinyint(1) NOT NULL DEFAULT 1;

CREATE TABLE `roles_visible_clients` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `role_id` bigint unsigned NOT NULL,
    `client_id` bigint unsigned NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_roles_visible_clients_role_id_client_id` (`role_id`, `client_id`),
    KEY `idx_roles_visible_clients_client_id` (`client_id`),
    CONSTRAINT `fk_roles_visible_clients_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_roles_visible_clients_client` FOREIGN KEY (`client_id`) REFERENCES `clients` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;
