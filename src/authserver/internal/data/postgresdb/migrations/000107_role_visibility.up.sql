-- Role visibility by client (#1119 decisions 9 and 11). See the sqlite migration of the same
-- number for the visibility rule, why roles_visible_clients is separate from clients_roles, and
-- why this migration is the rollback floor.
ALTER TABLE roles ADD COLUMN visible_to_all_clients boolean NOT NULL DEFAULT true;

CREATE TABLE roles_visible_clients (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP(6) NULL,
    role_id BIGINT NOT NULL,
    client_id BIGINT NOT NULL,
    CONSTRAINT fk_roles_visible_clients_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    CONSTRAINT fk_roles_visible_clients_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_roles_visible_clients_role_id_client_id ON roles_visible_clients (role_id, client_id);
CREATE INDEX idx_roles_visible_clients_client_id ON roles_visible_clients (client_id);
