-- Align stock authserver:support-users description with recovery-code revocation (#1272). See the
-- sqlite migration of the same number for the exact-match rule and why the matching .down.sql is
-- an intentional no-op.
--
-- DATALENGTH preserves custom descriptions that differ only by trailing spaces or
-- default-ignorable code points.
UPDATE [permissions]
SET [description] = N'Find, enable, disable users, set passwords, remove two-factor, recovery codes, sessions and browsers',
    [updated_at] = SYSUTCDATETIME()
WHERE [permission_identifier] = N'support-users'
  AND [description] = N'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers'
  AND DATALENGTH([description]) = DATALENGTH(N'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers')
  AND [resource_id] = (SELECT [id] FROM [resources] WHERE [resource_identifier] = N'authserver');
