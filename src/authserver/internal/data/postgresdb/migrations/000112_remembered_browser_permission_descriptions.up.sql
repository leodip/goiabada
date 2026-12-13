-- Align stock authserver:read-users and authserver:support-users descriptions with remembered-browser
-- management (#1170 decision 14). See the sqlite migration of the same number for the exact-match
-- rule and why the matching .down.sql is an intentional no-op.
UPDATE public.permissions
SET description = 'Read users, groups, memberships, attributes, sessions, remembered browsers and consents',
    updated_at = NOW() AT TIME ZONE 'UTC'
WHERE permission_identifier = 'read-users'
  AND description = 'Read users, groups, memberships, attributes, sessions and consents'
  AND resource_id = (SELECT id FROM public.resources WHERE resource_identifier = 'authserver');

UPDATE public.permissions
SET description = 'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers',
    updated_at = NOW() AT TIME ZONE 'UTC'
WHERE permission_identifier = 'support-users'
  AND description = 'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users'
  AND resource_id = (SELECT id FROM public.resources WHERE resource_identifier = 'authserver');
