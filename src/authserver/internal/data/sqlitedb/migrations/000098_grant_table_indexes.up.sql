-- Index both columns of the four grant tables (#944 decision 6, D1).
--
-- What reads them: access-token liveness checks read the administrative permissions a
-- user (directly and through groups) or client holds, and sign-in and refresh read the
-- same four tables. On SQLite, PostgreSQL and SQL Server these tables previously had
-- only a primary key, so reading one holder's grants scanned the table.
--
-- MySQL already has all eight indexes from InnoDB's inline foreign-key keys, and its
-- migration of this number renames them in place to these idx_<table>_<column> names
-- so all four engines end with the same indexes and names.
CREATE INDEX idx_users_permissions_user_id
    ON users_permissions(user_id);
CREATE INDEX idx_users_permissions_permission_id
    ON users_permissions(permission_id);
CREATE INDEX idx_users_groups_user_id
    ON users_groups(user_id);
CREATE INDEX idx_users_groups_group_id
    ON users_groups(group_id);
CREATE INDEX idx_groups_permissions_group_id
    ON groups_permissions(group_id);
CREATE INDEX idx_groups_permissions_permission_id
    ON groups_permissions(permission_id);
CREATE INDEX idx_clients_permissions_client_id
    ON clients_permissions(client_id);
CREATE INDEX idx_clients_permissions_permission_id
    ON clients_permissions(permission_id);
