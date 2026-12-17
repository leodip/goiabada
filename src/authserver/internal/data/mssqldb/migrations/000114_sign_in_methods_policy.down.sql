-- Removes the sign-in methods policy columns added by 000114, discarding stored choices (#1110).
-- Default constraints are dropped by name before their columns, as SQL Server requires.
ALTER TABLE [settings] DROP CONSTRAINT [df_settings_sign_in_methods_level_2];
ALTER TABLE [settings] DROP COLUMN [sign_in_methods_level_2];
ALTER TABLE [settings] DROP CONSTRAINT [df_settings_sign_in_methods_level_1];
ALTER TABLE [settings] DROP COLUMN [sign_in_methods_level_1];
