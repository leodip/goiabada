-- Roles (#1116 decisions 2 and 5): named sets of permissions given to users, clients and groups.
--
-- Five tables: roles, roles_permissions, users_roles, clients_roles and groups_roles. Every join
-- table carries its own id and timestamps as users_groups does, a unique index over its pair, a
-- non-unique idx_<table>_<column> index on each join column, and cascading foreign keys on both.
-- Nothing is converted from existing grants or groups: every new table starts empty.
--
-- BOOLEAN on include_in_id_token and include_in_access_token maps directly to parityBool with no
-- schema parity allowlist entry, defaulting on (1).
--
-- This migration is the rollback floor (migrator.RollbackFloor = 104): no .down.sql is kept at or
-- below it because stepping back would drop roles and lock out administrators who hold
-- authserver:manage through a role.
CREATE TABLE roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    role_identifier TEXT NOT NULL,
    description TEXT NULL,
    include_in_id_token BOOLEAN NOT NULL DEFAULT 1,
    include_in_access_token BOOLEAN NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX idx_roles_role_identifier ON roles (role_identifier);

CREATE TABLE roles_permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    role_id INTEGER NOT NULL,
    permission_id INTEGER NOT NULL,
    CONSTRAINT fk_roles_permissions_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    CONSTRAINT fk_roles_permissions_permission FOREIGN KEY (permission_id) REFERENCES permissions (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_roles_permissions_role_id_permission_id ON roles_permissions (role_id, permission_id);
CREATE INDEX idx_roles_permissions_role_id ON roles_permissions (role_id);
CREATE INDEX idx_roles_permissions_permission_id ON roles_permissions (permission_id);

CREATE TABLE users_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    user_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    CONSTRAINT fk_users_roles_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_users_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_users_roles_user_id_role_id ON users_roles (user_id, role_id);
CREATE INDEX idx_users_roles_user_id ON users_roles (user_id);
CREATE INDEX idx_users_roles_role_id ON users_roles (role_id);

CREATE TABLE clients_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    client_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    CONSTRAINT fk_clients_roles_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE,
    CONSTRAINT fk_clients_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_clients_roles_client_id_role_id ON clients_roles (client_id, role_id);
CREATE INDEX idx_clients_roles_client_id ON clients_roles (client_id);
CREATE INDEX idx_clients_roles_role_id ON clients_roles (role_id);

CREATE TABLE groups_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    group_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    CONSTRAINT fk_groups_roles_group FOREIGN KEY (group_id) REFERENCES groups (id) ON DELETE CASCADE,
    CONSTRAINT fk_groups_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_groups_roles_group_id_role_id ON groups_roles (group_id, role_id);
CREATE INDEX idx_groups_roles_group_id ON groups_roles (group_id);
CREATE INDEX idx_groups_roles_role_id ON groups_roles (role_id);
