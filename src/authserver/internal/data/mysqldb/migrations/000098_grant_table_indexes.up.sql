-- Rename MySQL's eight grant-table foreign-key indexes to match the idx_<table>_<column>
-- names added on PostgreSQL, SQL Server and SQLite (#944 decision 6, D1).
--
-- MySQL already has all eight indexes from the inline KEY declarations in 000001 that
-- satisfy InnoDB's foreign-key index requirement, so nothing is built here. Renaming them
-- keeps all four engines on the same index names under #284's cross-engine comparison,
-- exactly as 000042 and 000044 did.
--
-- RENAME INDEX is in-place metadata on InnoDB and is accepted for an index a foreign key
-- depends on.
ALTER TABLE `users_permissions`
    RENAME INDEX `fk_users_permissions_user` TO `idx_users_permissions_user_id`,
    RENAME INDEX `fk_users_permissions_permission` TO `idx_users_permissions_permission_id`;
ALTER TABLE `users_groups`
    RENAME INDEX `fk_users_groups_user` TO `idx_users_groups_user_id`,
    RENAME INDEX `fk_users_groups_group` TO `idx_users_groups_group_id`;
ALTER TABLE `groups_permissions`
    RENAME INDEX `fk_groups_permissions_group` TO `idx_groups_permissions_group_id`,
    RENAME INDEX `fk_groups_permissions_permission` TO `idx_groups_permissions_permission_id`;
ALTER TABLE `clients_permissions`
    RENAME INDEX `fk_clients_permissions_client` TO `idx_clients_permissions_client_id`,
    RENAME INDEX `fk_clients_permissions_permission` TO `idx_clients_permissions_permission_id`;
