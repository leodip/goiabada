-- Records operator permissions on the authserver resource that an upgrade renamed to make room for
-- new built-in permissions (#1126 decisions 16 and 17). See the sqlite migration of the same
-- number for why permission_id is not a foreign key and why no .down.sql is kept.
--
-- Identifiers are varchar(40), the width of permissions.permission_identifier, and the table is
-- pinned to utf8mb4_0900_as_cs (#283).
CREATE TABLE `permission_renames` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `permission_id` bigint unsigned NOT NULL,
    `old_permission_identifier` varchar(40) NOT NULL,
    `new_permission_identifier` varchar(40) NOT NULL,
    `renamed_at` datetime(6) NOT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_permission_renames_old_permission_identifier` (`old_permission_identifier`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;
