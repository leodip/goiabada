-- New-user default roles and groups (#1122 decisions 1 and 3): two join tables linking the
-- singleton settings row to the roles and groups given to every newly created user, mirroring
-- clients_groups from 000108 with id, created_at, updated_at, settings_id, role_id/group_id,
-- unique composite indexes, non-unique idx_<table>_<column> indexes on each join column, and
-- cascading foreign keys on both parents. Existing users, roles, groups and grants are left
-- untouched; both tables start empty.
--
-- Also updates the stock description of authserver:manage-settings where it still carries the
-- exact wording from migration 000058/seed, preserving custom operator edits and lookalikes on
-- other resources (#1122 decision 1).
--
-- This migration is the rollback floor (migrator.RollbackFloor = 109), so no .down.sql is kept:
-- stepping back would drop new_user_default_roles and new_user_default_groups and discard the
-- registration policy.
CREATE TABLE new_user_default_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    settings_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    CONSTRAINT fk_new_user_default_roles_settings FOREIGN KEY (settings_id) REFERENCES settings (id) ON DELETE CASCADE,
    CONSTRAINT fk_new_user_default_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_new_user_default_roles_settings_id_role_id ON new_user_default_roles (settings_id, role_id);
CREATE INDEX idx_new_user_default_roles_settings_id ON new_user_default_roles (settings_id);
CREATE INDEX idx_new_user_default_roles_role_id ON new_user_default_roles (role_id);

CREATE TABLE new_user_default_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME NULL,
    updated_at DATETIME NULL,
    settings_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL,
    CONSTRAINT fk_new_user_default_groups_settings FOREIGN KEY (settings_id) REFERENCES settings (id) ON DELETE CASCADE,
    CONSTRAINT fk_new_user_default_groups_group FOREIGN KEY (group_id) REFERENCES groups (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_new_user_default_groups_settings_id_group_id ON new_user_default_groups (settings_id, group_id);
CREATE INDEX idx_new_user_default_groups_settings_id ON new_user_default_groups (settings_id);
CREATE INDEX idx_new_user_default_groups_group_id ON new_user_default_groups (group_id);

UPDATE permissions SET description = 'Manage system settings and signing keys, except email, audit logging and new-user defaults', updated_at = datetime('now')
WHERE permission_identifier = 'manage-settings' AND description = 'Manage system settings, except email and audit logging, and signing keys'
AND resource_id = (SELECT id FROM resources WHERE resource_identifier = 'authserver');
