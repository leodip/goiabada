-- The "Account Hub" setting (#1276). See the sqlite migration of the same number for defaults and
-- rolling-upgrade behavior.
--
-- The default constraint is NAMED for the reason 000031 gives: SQL Server refuses to drop a
-- column while a default constraint depends on it, so the down migration drops the constraint
-- by name first.
ALTER TABLE [settings] ADD [account_hub_enabled] BIT NOT NULL
    CONSTRAINT [df_settings_account_hub_enabled] DEFAULT 1;
