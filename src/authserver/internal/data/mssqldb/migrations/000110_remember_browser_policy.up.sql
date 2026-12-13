-- Remembered-browser policy on settings and per-client participation on clients (#1168 decision 2).
-- See the sqlite migration of the same number for the defaults and rolling-upgrade behavior.
--
-- The default constraints are NAMED for the reason 000031 gives: SQL Server refuses to drop a
-- column while a default constraint depends on it, so the down migration drops each constraint
-- by name first.
ALTER TABLE [settings] ADD [remember_browser_enabled] BIT NOT NULL
    CONSTRAINT [df_settings_remember_browser_enabled] DEFAULT 1;
ALTER TABLE [settings] ADD [remember_browser_lifetime_days] INT NOT NULL
    CONSTRAINT [df_settings_remember_browser_lifetime_days] DEFAULT 30;
ALTER TABLE [clients] ADD [allow_remembered_browser] BIT NOT NULL
    CONSTRAINT [df_clients_allow_remembered_browser] DEFAULT 0;
