-- Align stock authserver:read-users and authserver:support-users descriptions with remembered-browser
-- management (#1170 decision 14). Updates only rows on the built-in authserver resource whose
-- description still matches the exact stock text from migration 000106, advancing updated_at only
-- on changed rows and preserving custom operator edits (including case and trailing-space
-- differences), lookalikes on other resources, identifiers, and grants.
--
-- The rollback floor stays at 000109; the matching .down.sql is an intentional no-op because
-- reversing the wording could overwrite an independent operator edit equal to the new text.
UPDATE permissions
SET description = 'Read users, groups, memberships, attributes, sessions, remembered browsers and consents',
    updated_at = datetime('now')
WHERE permission_identifier = 'read-users'
  AND description = 'Read users, groups, memberships, attributes, sessions and consents'
  AND resource_id = (SELECT id FROM resources WHERE resource_identifier = 'authserver');

UPDATE permissions
SET description = 'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers',
    updated_at = datetime('now')
WHERE permission_identifier = 'support-users'
  AND description = 'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users'
  AND resource_id = (SELECT id FROM resources WHERE resource_identifier = 'authserver');
