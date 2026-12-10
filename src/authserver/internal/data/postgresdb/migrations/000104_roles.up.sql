-- Roles (#1116 decisions 2 and 5). See the sqlite migration of the same number for the five tables,
-- why they start empty, and why this migration is the rollback floor.
CREATE TABLE roles (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP(6) NULL,
    updated_at TIMESTAMP(6) NULL,
    role_identifier VARCHAR(40) NOT NULL,
    description VARCHAR(128) NULL,
    include_in_id_token boolean NOT NULL DEFAULT true,
    include_in_access_token boolean NOT NULL DEFAULT true
);
CREATE UNIQUE INDEX idx_roles_role_identifier ON roles (role_identifier);

CREATE TABLE roles_permissions (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP(6) NULL,
    updated_at TIMESTAMP(6) NULL,
    role_id BIGINT NOT NULL,
    permission_id BIGINT NOT NULL,
    CONSTRAINT fk_roles_permissions_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    CONSTRAINT fk_roles_permissions_permission FOREIGN KEY (permission_id) REFERENCES permissions (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_roles_permissions_role_id_permission_id ON roles_permissions (role_id, permission_id);
CREATE INDEX idx_roles_permissions_role_id ON roles_permissions (role_id);
CREATE INDEX idx_roles_permissions_permission_id ON roles_permissions (permission_id);

CREATE TABLE users_roles (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP(6) NULL,
    updated_at TIMESTAMP(6) NULL,
    user_id BIGINT NOT NULL,
    role_id BIGINT NOT NULL,
    CONSTRAINT fk_users_roles_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_users_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_users_roles_user_id_role_id ON users_roles (user_id, role_id);
CREATE INDEX idx_users_roles_user_id ON users_roles (user_id);
CREATE INDEX idx_users_roles_role_id ON users_roles (role_id);

CREATE TABLE clients_roles (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP(6) NULL,
    updated_at TIMESTAMP(6) NULL,
    client_id BIGINT NOT NULL,
    role_id BIGINT NOT NULL,
    CONSTRAINT fk_clients_roles_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE,
    CONSTRAINT fk_clients_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_clients_roles_client_id_role_id ON clients_roles (client_id, role_id);
CREATE INDEX idx_clients_roles_client_id ON clients_roles (client_id);
CREATE INDEX idx_clients_roles_role_id ON clients_roles (role_id);

CREATE TABLE groups_roles (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP(6) NULL,
    updated_at TIMESTAMP(6) NULL,
    group_id BIGINT NOT NULL,
    role_id BIGINT NOT NULL,
    CONSTRAINT fk_groups_roles_group FOREIGN KEY (group_id) REFERENCES groups (id) ON DELETE CASCADE,
    CONSTRAINT fk_groups_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_groups_roles_group_id_role_id ON groups_roles (group_id, role_id);
CREATE INDEX idx_groups_roles_group_id ON groups_roles (group_id);
CREATE INDEX idx_groups_roles_role_id ON groups_roles (role_id);
