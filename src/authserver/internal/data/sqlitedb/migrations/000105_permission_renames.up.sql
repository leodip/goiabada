-- Records operator permissions on the authserver resource that an upgrade renamed to make room for
-- new built-in permissions (#1126 decisions 16 and 17).
--
-- permission_id is deliberately not a foreign key: a renamed permission can be deleted by the
-- operator, and the record must remain so the access-token liveness check keeps refusing tokens
-- signed under the old scope before the rename.
--
-- Indexed on old_permission_identifier, which the access-token liveness check looks up by.
-- Below migrator.RollbackFloor (106), so no .down.sql is kept.
CREATE TABLE permission_renames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    permission_id INTEGER NOT NULL,
    old_permission_identifier TEXT NOT NULL,
    new_permission_identifier TEXT NOT NULL,
    renamed_at DATETIME NOT NULL
);
CREATE INDEX idx_permission_renames_old_permission_identifier ON permission_renames (old_permission_identifier);
