-- Roles (#1116 decisions 2 and 5). See the sqlite migration of the same number for the five tables,
-- why they start empty, and why this migration is the rollback floor.
--
-- Every string column is pinned to the case-sensitive collation per column (#283), and both
-- defaults carry named constraints. roles itself cascades from nothing, and permissions, users,
-- clients and groups do not reach one another, so SQL Server sees no cycle and no second cascade
-- path to any of the four join tables.
CREATE TABLE [roles] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [role_identifier] NVARCHAR(40) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [description] NVARCHAR(128) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NULL,
    [include_in_id_token] BIT NOT NULL CONSTRAINT [df_roles_include_in_id_token] DEFAULT 1,
    [include_in_access_token] BIT NOT NULL CONSTRAINT [df_roles_include_in_access_token] DEFAULT 1
);
CREATE UNIQUE INDEX [idx_roles_role_identifier] ON [roles]([role_identifier]);

CREATE TABLE [roles_permissions] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [role_id] BIGINT NOT NULL,
    [permission_id] BIGINT NOT NULL,
    CONSTRAINT [fk_roles_permissions_role] FOREIGN KEY ([role_id])
        REFERENCES [roles] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_roles_permissions_permission] FOREIGN KEY ([permission_id])
        REFERENCES [permissions] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_roles_permissions_role_id_permission_id] ON [roles_permissions]([role_id], [permission_id]);
CREATE INDEX [idx_roles_permissions_role_id] ON [roles_permissions]([role_id]);
CREATE INDEX [idx_roles_permissions_permission_id] ON [roles_permissions]([permission_id]);

CREATE TABLE [users_roles] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [user_id] BIGINT NOT NULL,
    [role_id] BIGINT NOT NULL,
    CONSTRAINT [fk_users_roles_user] FOREIGN KEY ([user_id])
        REFERENCES [users] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_users_roles_role] FOREIGN KEY ([role_id])
        REFERENCES [roles] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_users_roles_user_id_role_id] ON [users_roles]([user_id], [role_id]);
CREATE INDEX [idx_users_roles_user_id] ON [users_roles]([user_id]);
CREATE INDEX [idx_users_roles_role_id] ON [users_roles]([role_id]);

CREATE TABLE [clients_roles] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [client_id] BIGINT NOT NULL,
    [role_id] BIGINT NOT NULL,
    CONSTRAINT [fk_clients_roles_client] FOREIGN KEY ([client_id])
        REFERENCES [clients] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_clients_roles_role] FOREIGN KEY ([role_id])
        REFERENCES [roles] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_clients_roles_client_id_role_id] ON [clients_roles]([client_id], [role_id]);
CREATE INDEX [idx_clients_roles_client_id] ON [clients_roles]([client_id]);
CREATE INDEX [idx_clients_roles_role_id] ON [clients_roles]([role_id]);

CREATE TABLE [groups_roles] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [group_id] BIGINT NOT NULL,
    [role_id] BIGINT NOT NULL,
    CONSTRAINT [fk_groups_roles_group] FOREIGN KEY ([group_id])
        REFERENCES [groups] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_groups_roles_role] FOREIGN KEY ([role_id])
        REFERENCES [roles] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_groups_roles_group_id_role_id] ON [groups_roles]([group_id], [role_id]);
CREATE INDEX [idx_groups_roles_group_id] ON [groups_roles]([group_id]);
CREATE INDEX [idx_groups_roles_role_id] ON [groups_roles]([role_id]);
