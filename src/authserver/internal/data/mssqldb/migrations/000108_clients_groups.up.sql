-- Client memberships in groups (#1120 decision 2). See the sqlite migration of the same number for
-- the table's purpose, why it starts empty, and why this migration is the rollback floor.
--
-- clients and groups do not reach one another, so SQL Server sees no cycle and no second cascade
-- path to clients_groups.
CREATE TABLE [clients_groups] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [client_id] BIGINT NOT NULL,
    [group_id] BIGINT NOT NULL,
    CONSTRAINT [fk_clients_groups_client] FOREIGN KEY ([client_id])
        REFERENCES [clients] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_clients_groups_group] FOREIGN KEY ([group_id])
        REFERENCES [groups] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_clients_groups_client_id_group_id] ON [clients_groups]([client_id], [group_id]);
CREATE INDEX [idx_clients_groups_client_id] ON [clients_groups]([client_id]);
CREATE INDEX [idx_clients_groups_group_id] ON [clients_groups]([group_id]);
