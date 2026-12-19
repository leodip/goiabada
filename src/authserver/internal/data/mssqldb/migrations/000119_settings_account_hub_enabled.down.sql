-- Removes the account_hub_enabled column added by 000119, discarding the stored choice (#1276).
-- Default constraint is dropped by name before its column, as SQL Server requires.
ALTER TABLE [settings] DROP CONSTRAINT [df_settings_account_hub_enabled];
ALTER TABLE [settings] DROP COLUMN [account_hub_enabled];
