-- Role visibility by client (#1119 decisions 9 and 11): whether a role's name is visible to all
-- clients (the default) or only to the clients listed in roles_visible_clients.
--
-- visible_to_all_clients is NOT NULL and defaults to true (1), so every existing role keeps its
-- token switches, permissions and holder assignments and starts visible to all clients. A role
-- with visible_to_all_clients = false and no rows in roles_visible_clients is visible to no
-- client; deleting its last selected client never widens visibility to all clients.
--
-- roles_visible_clients is separate from clients_roles (which records clients that directly hold
-- a role's permissions). Both foreign keys cascade on delete, the unique pair index leads with
-- role_id and serves per-role lookups, and idx_roles_visible_clients_client_id serves per-client
-- lookups and the cascade from clients.
--
-- BOOLEAN on visible_to_all_clients maps directly to parityBool with no schema parity allowlist
-- entry.
--
-- This migration is the rollback floor (migrator.RollbackFloor = 107), so no .down.sql is kept:
-- stepping back would drop visible_to_all_clients and roles_visible_clients and erase visibility
-- restrictions.
ALTER TABLE roles ADD COLUMN visible_to_all_clients BOOLEAN NOT NULL DEFAULT 1;

CREATE TABLE roles_visible_clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    role_id INTEGER NOT NULL,
    client_id INTEGER NOT NULL,
    CONSTRAINT fk_roles_visible_clients_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    CONSTRAINT fk_roles_visible_clients_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_roles_visible_clients_role_id_client_id ON roles_visible_clients (role_id, client_id);
CREATE INDEX idx_roles_visible_clients_client_id ON roles_visible_clients (client_id);
