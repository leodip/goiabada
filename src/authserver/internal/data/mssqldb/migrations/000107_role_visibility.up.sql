-- Role visibility by client (#1119 decisions 9 and 11). See the sqlite migration of the same
-- number for the visibility rule, why roles_visible_clients is separate from clients_roles, and
-- why this migration is the rollback floor.
--
-- The default carries a named constraint, and roles and clients do not reach one another, so SQL
-- Server sees no cycle and no second cascade path to roles_visible_clients.
ALTER TABLE [roles] ADD [visible_to_all_clients] BIT NOT NULL
    CONSTRAINT [df_roles_visible_to_all_clients] DEFAULT 1;

CREATE TABLE [roles_visible_clients] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [role_id] BIGINT NOT NULL,
    [client_id] BIGINT NOT NULL,
    CONSTRAINT [fk_roles_visible_clients_role] FOREIGN KEY ([role_id])
        REFERENCES [roles] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_roles_visible_clients_client] FOREIGN KEY ([client_id])
        REFERENCES [clients] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_roles_visible_clients_role_id_client_id] ON [roles_visible_clients]([role_id], [client_id]);
CREATE INDEX [idx_roles_visible_clients_client_id] ON [roles_visible_clients]([client_id]);
