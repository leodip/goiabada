-- Removes the trusted_first_party column added by 000120, discarding the stored switch (#1278).
-- Default constraint is dropped by name before its column, as SQL Server requires.
ALTER TABLE [clients] DROP CONSTRAINT [df_clients_trusted_first_party];
ALTER TABLE [clients] DROP COLUMN [trusted_first_party];
