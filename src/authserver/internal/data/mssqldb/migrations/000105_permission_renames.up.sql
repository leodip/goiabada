-- Records operator permissions on the authserver resource that an upgrade renamed to make room for
-- new built-in permissions (#1126 decisions 16 and 17). See the sqlite migration of the same
-- number for why permission_id is not a foreign key and why no .down.sql is kept.
--
-- Both identifier columns are pinned to the case-sensitive collation per column (#283).
CREATE TABLE [permission_renames] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [permission_id] BIGINT NOT NULL,
    [old_permission_identifier] NVARCHAR(40) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [new_permission_identifier] NVARCHAR(40) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [renamed_at] DATETIME2(6) NOT NULL
);
CREATE INDEX [idx_permission_renames_old_permission_identifier] ON [permission_renames]([old_permission_identifier]);
