-- New-user default roles and groups (#1122 decisions 1 and 3). See the sqlite migration of the
-- same number for the tables' purpose, why both start empty, why the stock manage-settings
-- description is updated only on exact match, and why this migration is the rollback floor.
--
-- Both tables hold no string columns and are pinned to utf8mb4_0900_as_cs (#283) so any string
-- column added later starts there. The idx_<table>_<column> keys are declared inline so InnoDB
-- reuses them for the foreign keys and all four engines end with the exact same index names.
-- permissions.description is pinned to utf8mb4_0900_as_cs, so the description comparison is exact.
CREATE TABLE `new_user_default_roles` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `updated_at` datetime(6) DEFAULT NULL,
    `settings_id` bigint unsigned NOT NULL,
    `role_id` bigint unsigned NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_new_user_default_roles_settings_id_role_id` (`settings_id`, `role_id`),
    KEY `idx_new_user_default_roles_settings_id` (`settings_id`),
    KEY `idx_new_user_default_roles_role_id` (`role_id`),
    CONSTRAINT `fk_new_user_default_roles_settings` FOREIGN KEY (`settings_id`) REFERENCES `settings` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_new_user_default_roles_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;

CREATE TABLE `new_user_default_groups` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `updated_at` datetime(6) DEFAULT NULL,
    `settings_id` bigint unsigned NOT NULL,
    `group_id` bigint unsigned NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_new_user_default_groups_settings_id_group_id` (`settings_id`, `group_id`),
    KEY `idx_new_user_default_groups_settings_id` (`settings_id`),
    KEY `idx_new_user_default_groups_group_id` (`group_id`),
    CONSTRAINT `fk_new_user_default_groups_settings` FOREIGN KEY (`settings_id`) REFERENCES `settings` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_new_user_default_groups_group` FOREIGN KEY (`group_id`) REFERENCES `groups` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;

UPDATE `permissions` SET `description` = 'Manage system settings and signing keys, except email, audit logging and new-user defaults', `updated_at` = NOW()
WHERE `permission_identifier` = 'manage-settings' AND `description` = 'Manage system settings, except email and audit logging, and signing keys'
AND `resource_id` = (SELECT `id` FROM `resources` WHERE `resource_identifier` = 'authserver');
