-- The pending email address a signed-in user asked to move to (#947 decision 3). See the sqlite
-- migration of the same number for why and for the six questions.
--
-- NVARCHAR(254) and the collation spelled out, matching users.email so comparisons are
-- case-sensitive here as on the other three engines (#283). Nullable with no default, so no
-- default constraint has to be dropped first on rollback; no index and not unique.
ALTER TABLE [users] ADD [pending_email] NVARCHAR(254) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NULL;
