-- Migration 000102 down: drop the two kept-lifetime columns. See the sqlite migration for what a
-- database migrated forward again reads. Constraints before columns: see the up migration for why.
ALTER TABLE [settings] DROP CONSTRAINT [df_settings_keep_signed_in_max_lifetime_in_seconds];
ALTER TABLE [settings] DROP COLUMN [keep_signed_in_max_lifetime_in_seconds];
ALTER TABLE [settings] DROP CONSTRAINT [df_settings_keep_signed_in_idle_timeout_in_seconds];
ALTER TABLE [settings] DROP COLUMN [keep_signed_in_idle_timeout_in_seconds];
