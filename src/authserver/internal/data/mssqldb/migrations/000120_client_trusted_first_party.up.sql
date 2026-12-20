-- The "Trusted First-Party" client switch (#1278). See the sqlite migration of the same number
-- for defaults and behavior.
--
-- The default constraint is NAMED for the reason 000031 gives: SQL Server refuses to drop a
-- column while a default constraint depends on it, so the down migration drops the constraint
-- by name first.
ALTER TABLE [clients] ADD [trusted_first_party] BIT NOT NULL
    CONSTRAINT [df_clients_trusted_first_party] DEFAULT 0;
