-- Client memberships in groups (#1120 decision 2): a client belongs to a group at most once,
-- sharing groups with users. The table mirrors users_groups and the role join tables from 000104
-- with id, created_at, updated_at, client_id, group_id, a unique index over (client_id, group_id),
-- a non-unique idx_<table>_<column> index on each join column, and cascading foreign keys from
-- both clients and groups. Existing clients, groups and grants are left untouched; the table
-- starts empty.
--
-- This migration is the rollback floor (migrator.RollbackFloor = 108), so no .down.sql is kept:
-- stepping back would drop clients_groups and erase client group memberships.
CREATE TABLE clients_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    client_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL,
    CONSTRAINT fk_clients_groups_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE,
    CONSTRAINT fk_clients_groups_group FOREIGN KEY (group_id) REFERENCES groups (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_clients_groups_client_id_group_id ON clients_groups (client_id, group_id);
CREATE INDEX idx_clients_groups_client_id ON clients_groups (client_id);
CREATE INDEX idx_clients_groups_group_id ON clients_groups (group_id);
