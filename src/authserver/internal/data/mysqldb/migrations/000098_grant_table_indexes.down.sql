-- Back to the names InnoDB's inline foreign-key keys carried before 000098.
ALTER TABLE `clients_permissions`
    RENAME INDEX `idx_clients_permissions_permission_id` TO `fk_clients_permissions_permission`,
    RENAME INDEX `idx_clients_permissions_client_id` TO `fk_clients_permissions_client`;
ALTER TABLE `groups_permissions`
    RENAME INDEX `idx_groups_permissions_permission_id` TO `fk_groups_permissions_permission`,
    RENAME INDEX `idx_groups_permissions_group_id` TO `fk_groups_permissions_group`;
ALTER TABLE `users_groups`
    RENAME INDEX `idx_users_groups_group_id` TO `fk_users_groups_group`,
    RENAME INDEX `idx_users_groups_user_id` TO `fk_users_groups_user`;
ALTER TABLE `users_permissions`
    RENAME INDEX `idx_users_permissions_permission_id` TO `fk_users_permissions_permission`,
    RENAME INDEX `idx_users_permissions_user_id` TO `fk_users_permissions_user`;
