-- Align stock authserver:read-users and authserver:support-users descriptions with remembered-browser
-- management (#1170 decision 14). See the sqlite migration of the same number for the exact-match
-- rule and why the matching .down.sql is an intentional no-op.
--
-- Wrapped in an explicit transaction with XACT_ABORT ON so both updates succeed or roll back
-- together. DATALENGTH preserves custom descriptions that differ only by trailing spaces.
SET XACT_ABORT ON;
BEGIN TRANSACTION;

UPDATE [permissions]
SET [description] = N'Read users, groups, memberships, attributes, sessions, remembered browsers and consents',
    [updated_at] = SYSUTCDATETIME()
WHERE [permission_identifier] = N'read-users'
  AND [description] = N'Read users, groups, memberships, attributes, sessions and consents'
  AND DATALENGTH([description]) = DATALENGTH(N'Read users, groups, memberships, attributes, sessions and consents')
  AND [resource_id] = (SELECT [id] FROM [resources] WHERE [resource_identifier] = N'authserver');

UPDATE [permissions]
SET [description] = N'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers',
    [updated_at] = SYSUTCDATETIME()
WHERE [permission_identifier] = N'support-users'
  AND [description] = N'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users'
  AND DATALENGTH([description]) = DATALENGTH(N'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users')
  AND [resource_id] = (SELECT [id] FROM [resources] WHERE [resource_identifier] = N'authserver');

COMMIT TRANSACTION;
