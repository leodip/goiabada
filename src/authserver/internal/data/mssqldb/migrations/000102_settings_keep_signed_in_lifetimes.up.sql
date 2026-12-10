-- Kept-session lifetimes on the settings row (#1107 decision 4). See the sqlite migration of the
-- same number for what the columns hold, why they default to 604800 and 2592000, and why an
-- existing row takes its own regular lifetimes.
--
-- The default constraints are NAMED for the reason 000031 gives: SQL Server refuses to drop a column
-- while a default constraint depends on it, so the down migration drops each constraint by name first.
ALTER TABLE [settings] ADD [keep_signed_in_idle_timeout_in_seconds] INT NOT NULL
    CONSTRAINT [df_settings_keep_signed_in_idle_timeout_in_seconds] DEFAULT 604800;
ALTER TABLE [settings] ADD [keep_signed_in_max_lifetime_in_seconds] INT NOT NULL
    CONSTRAINT [df_settings_keep_signed_in_max_lifetime_in_seconds] DEFAULT 2592000;

-- Inside EXEC because SQL Server compiles the whole batch before running any of it, so a statement
-- naming the columns just added fails with "Invalid column name": see 000029.
EXEC('UPDATE [settings] SET [keep_signed_in_idle_timeout_in_seconds] = [user_session_idle_timeout_in_seconds], [keep_signed_in_max_lifetime_in_seconds] = [user_session_max_lifetime_in_seconds]');
