-- New-user default roles and groups (#1122 decisions 1 and 3). See the sqlite migration of the
-- same number for the tables' purpose, why both start empty, why the stock manage-settings
-- description is updated only on exact match, and why this migration is the rollback floor.
--
-- settings does not reach roles or groups and neither reaches settings, so SQL Server sees no
-- cycle and no second cascade path to either join table. Wrapped in an explicit transaction with
-- XACT_ABORT ON so both tables and the permission update succeed or roll back together.
-- DATALENGTH preserves custom descriptions that differ only by trailing spaces.
SET XACT_ABORT ON;
BEGIN TRANSACTION;

CREATE TABLE [new_user_default_roles] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [settings_id] BIGINT NOT NULL,
    [role_id] BIGINT NOT NULL,
    CONSTRAINT [fk_new_user_default_roles_settings] FOREIGN KEY ([settings_id])
        REFERENCES [settings] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_new_user_default_roles_role] FOREIGN KEY ([role_id])
        REFERENCES [roles] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_new_user_default_roles_settings_id_role_id] ON [new_user_default_roles]([settings_id], [role_id]);
CREATE INDEX [idx_new_user_default_roles_settings_id] ON [new_user_default_roles]([settings_id]);
CREATE INDEX [idx_new_user_default_roles_role_id] ON [new_user_default_roles]([role_id]);

CREATE TABLE [new_user_default_groups] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [settings_id] BIGINT NOT NULL,
    [group_id] BIGINT NOT NULL,
    CONSTRAINT [fk_new_user_default_groups_settings] FOREIGN KEY ([settings_id])
        REFERENCES [settings] ([id]) ON DELETE CASCADE,
    CONSTRAINT [fk_new_user_default_groups_group] FOREIGN KEY ([group_id])
        REFERENCES [groups] ([id]) ON DELETE CASCADE
);
CREATE UNIQUE INDEX [idx_new_user_default_groups_settings_id_group_id] ON [new_user_default_groups]([settings_id], [group_id]);
CREATE INDEX [idx_new_user_default_groups_settings_id] ON [new_user_default_groups]([settings_id]);
CREATE INDEX [idx_new_user_default_groups_group_id] ON [new_user_default_groups]([group_id]);

UPDATE [permissions] SET [description] = N'Manage system settings and signing keys, except email, audit logging and new-user defaults', [updated_at] = SYSUTCDATETIME()
WHERE [permission_identifier] = N'manage-settings'
AND [description] = N'Manage system settings, except email and audit logging, and signing keys'
AND DATALENGTH([description]) = DATALENGTH(N'Manage system settings, except email and audit logging, and signing keys')
AND [resource_id] = (SELECT [id] FROM [resources] WHERE [resource_identifier] = N'authserver');

COMMIT TRANSACTION;
