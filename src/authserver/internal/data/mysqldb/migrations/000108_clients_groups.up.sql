-- Client memberships in groups (#1120 decision 2). See the sqlite migration of the same number for
-- the table's purpose, why it starts empty, and why this migration is the rollback floor.
--
-- The table holds no string column and is pinned to utf8mb4_0900_as_cs (#283) so any string
-- column added later starts there. Both idx_<table>_<column> keys are declared inline so InnoDB
-- reuses them for the foreign keys and all four engines end with the exact same index names.
CREATE TABLE `clients_groups` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `updated_at` datetime(6) DEFAULT NULL,
    `client_id` bigint unsigned NOT NULL,
    `group_id` bigint unsigned NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_clients_groups_client_id_group_id` (`client_id`, `group_id`),
    KEY `idx_clients_groups_client_id` (`client_id`),
    KEY `idx_clients_groups_group_id` (`group_id`),
    CONSTRAINT `fk_clients_groups_client` FOREIGN KEY (`client_id`) REFERENCES `clients` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_clients_groups_group` FOREIGN KEY (`group_id`) REFERENCES `groups` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;
