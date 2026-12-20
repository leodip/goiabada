-- Align stock authserver:support-users description with recovery-code revocation (#1272).
-- Updates only the support-users row on the built-in authserver resource whose description still
-- matches the exact stock text from migration 000112, advancing updated_at only on changed rows
-- and preserving custom operator edits (including case, trailing-space, and ignorable code point
-- differences), lookalikes on other resources, identifiers, and grants.
--
-- The rollback floor stays at 000109; the matching .down.sql is an intentional no-op because
-- reversing the wording could overwrite an independent operator edit equal to the new text.
UPDATE permissions
SET description = 'Find, enable, disable users, set passwords, remove two-factor, recovery codes, sessions and browsers',
    updated_at = datetime('now')
WHERE permission_identifier = 'support-users'
  AND description = 'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers'
  AND resource_id = (SELECT id FROM resources WHERE resource_identifier = 'authserver');
