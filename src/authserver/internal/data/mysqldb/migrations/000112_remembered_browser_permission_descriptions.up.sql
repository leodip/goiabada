-- Align stock authserver:read-users and authserver:support-users descriptions with remembered-browser
-- management (#1170 decision 14). See the sqlite migration of the same number for the exact-match
-- rule and why the matching .down.sql is an intentional no-op.
--
-- permissions.description is pinned to utf8mb4_0900_as_cs (NO PAD, case- and accent-sensitive),
-- so the description equality comparison is exact, including case and trailing spaces.
UPDATE `permissions`
SET `description` = 'Read users, groups, memberships, attributes, sessions, remembered browsers and consents',
    `updated_at` = UTC_TIMESTAMP(6)
WHERE `permission_identifier` = 'read-users'
  AND `description` = 'Read users, groups, memberships, attributes, sessions and consents'
  AND `resource_id` = (SELECT `id` FROM `resources` WHERE `resource_identifier` = 'authserver');

UPDATE `permissions`
SET `description` = 'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers',
    `updated_at` = UTC_TIMESTAMP(6)
WHERE `permission_identifier` = 'support-users'
  AND `description` = 'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users'
  AND `resource_id` = (SELECT `id` FROM `resources` WHERE `resource_identifier` = 'authserver');
