-- Removes the remembered-browser policy columns added by 000110, discarding stored choices (#1168).
-- Default constraints are dropped by name before their columns, as SQL Server requires.
ALTER TABLE [clients] DROP CONSTRAINT [df_clients_allow_remembered_browser];
ALTER TABLE [clients] DROP COLUMN [allow_remembered_browser];
ALTER TABLE [settings] DROP CONSTRAINT [df_settings_remember_browser_lifetime_days];
ALTER TABLE [settings] DROP COLUMN [remember_browser_lifetime_days];
ALTER TABLE [settings] DROP CONSTRAINT [df_settings_remember_browser_enabled];
ALTER TABLE [settings] DROP COLUMN [remember_browser_enabled];
