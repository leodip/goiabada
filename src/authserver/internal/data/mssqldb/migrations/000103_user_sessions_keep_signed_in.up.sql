-- Each password entry's Keep me signed in answer on user_sessions (#1107 decision 3). See the
-- sqlite migration of the same number for what the column holds and why existing rows start false.
--
-- The default constraint is NAMED for the reason 000031 gives: SQL Server refuses to drop a column
-- while a default constraint depends on it, so the down migration drops the constraint by name
-- first.
ALTER TABLE [user_sessions] ADD [keep_signed_in] BIT NOT NULL
    CONSTRAINT [df_user_sessions_keep_signed_in] DEFAULT 0;
