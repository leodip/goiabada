-- Index both columns of the four grant tables (#944 decision 6, D1). See the sqlite
-- migration of the same number for what reads them and why MySQL renames its existing
-- indexes to match.
CREATE INDEX [idx_users_permissions_user_id]
    ON [users_permissions]([user_id]);
CREATE INDEX [idx_users_permissions_permission_id]
    ON [users_permissions]([permission_id]);
CREATE INDEX [idx_users_groups_user_id]
    ON [users_groups]([user_id]);
CREATE INDEX [idx_users_groups_group_id]
    ON [users_groups]([group_id]);
CREATE INDEX [idx_groups_permissions_group_id]
    ON [groups_permissions]([group_id]);
CREATE INDEX [idx_groups_permissions_permission_id]
    ON [groups_permissions]([permission_id]);
CREATE INDEX [idx_clients_permissions_client_id]
    ON [clients_permissions]([client_id]);
CREATE INDEX [idx_clients_permissions_permission_id]
    ON [clients_permissions]([permission_id]);
