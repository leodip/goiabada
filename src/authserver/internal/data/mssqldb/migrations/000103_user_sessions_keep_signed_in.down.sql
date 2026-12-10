-- Migration 000103 down: drop user_sessions.keep_signed_in, and every recorded answer with it.
-- Constraint before column: see the up migration for why.
ALTER TABLE [user_sessions] DROP CONSTRAINT [df_user_sessions_keep_signed_in];
ALTER TABLE [user_sessions] DROP COLUMN [keep_signed_in];
