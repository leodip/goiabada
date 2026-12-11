-- Finer administrative permissions and standard administrator roles (#1126 decisions 2, 7, 9, 12,
-- 14, 16, 17, 18, 26). See the sqlite migration of the same number for the full specification.
--
-- Holds only data statements inside one explicit transaction. On failure before COMMIT the
-- migrator discards this connection so MySQL rolls back the open transaction (#1126 decision 26).

START TRANSACTION;

INSERT INTO `permission_renames` (`permission_id`, `old_permission_identifier`, `new_permission_identifier`, `renamed_at`)
WITH
colliding AS (
    SELECT
        p.`id`,
        p.`resource_id`,
        p.`permission_identifier` AS old_name,
        CONCAT(p.`permission_identifier`, '-custom') AS cand1,
        CONCAT(
            TRIM(TRAILING '-' FROM SUBSTRING(p.`permission_identifier`, 1, 30 - CHAR_LENGTH(CAST(p.`id` AS CHAR)))),
            '-custom-',
            CAST(p.`id` AS CHAR)
        ) AS cand2
    FROM `permissions` p
    INNER JOIN `resources` r ON r.`id` = p.`resource_id`
    WHERE r.`resource_identifier` = 'authserver'
      AND p.`permission_identifier` IN (
          'read-users',
          'read-clients',
          'read-settings',
          'read-audit-log',
          'support-users',
          'grant-permissions',
          'manage-branding',
          'manage-legal-documents',
          'manage-resources',
          'manage-keys',
          'manage-roles'
      )
),
need_fallback AS (
    SELECT
        c.`id`,
        c.`resource_id`,
        CONCAT('custom-', LOWER(CONV(c.`id`, 10, 36)), '-') AS prefix
    FROM colliding c
    WHERE EXISTS (
        SELECT 1 FROM `permissions` ep
        WHERE ep.`resource_id` = c.`resource_id` AND ep.`permission_identifier` = c.cand1
    )
      AND EXISTS (
        SELECT 1 FROM `permissions` ep
        WHERE ep.`resource_id` = c.`resource_id` AND ep.`permission_identifier` = c.cand2
    )
),
-- Generate 1..(K+1) without recursion (MySQL caps recursive CTEs at cte_max_recursion_depth,
-- default 1000): 1 plus ROW_NUMBER()+1 over the K existing rows sharing this fallback prefix.
counters AS (
    SELECT `id`, `resource_id`, prefix, 1 AS c
    FROM need_fallback
    UNION ALL
    SELECT
        nf.`id`,
        nf.`resource_id`,
        nf.prefix,
        ROW_NUMBER() OVER (PARTITION BY nf.`id` ORDER BY ep.`id`) + 1 AS c
    FROM need_fallback nf
    INNER JOIN `permissions` ep
        ON ep.`resource_id` = nf.`resource_id`
       AND LEFT(ep.`permission_identifier`, CHAR_LENGTH(nf.prefix)) = nf.prefix
),
fallback_candidates AS (
    SELECT
        cnt.`id`,
        cnt.c,
        CONCAT(cnt.prefix, LOWER(CONV(cnt.c, 10, 36))) AS cand
    FROM counters cnt
    WHERE NOT EXISTS (
        SELECT 1 FROM `permissions` ep
        WHERE ep.`resource_id` = cnt.`resource_id`
          AND ep.`permission_identifier` = CONCAT(cnt.prefix, LOWER(CONV(cnt.c, 10, 36)))
    )
),
fallback_choice AS (
    SELECT fc.`id`, fc.cand AS cand3
    FROM fallback_candidates fc
    INNER JOIN (
        SELECT `id`, MIN(c) AS min_c
        FROM fallback_candidates
        GROUP BY `id`
    ) m ON m.`id` = fc.`id` AND m.min_c = fc.c
)
SELECT
    c.`id`,
    c.old_name,
    CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM `permissions` ep
            WHERE ep.`resource_id` = c.`resource_id` AND ep.`permission_identifier` = c.cand1
        ) THEN c.cand1
        WHEN NOT EXISTS (
            SELECT 1 FROM `permissions` ep
            WHERE ep.`resource_id` = c.`resource_id` AND ep.`permission_identifier` = c.cand2
        ) THEN c.cand2
        ELSE fc.cand3
    END,
    UTC_TIMESTAMP(6)
FROM colliding c
LEFT JOIN fallback_choice fc ON fc.`id` = c.`id`;

UPDATE `permissions` p
INNER JOIN `permission_renames` pr
    ON pr.`permission_id` = p.`id`
   AND pr.`old_permission_identifier` = p.`permission_identifier`
SET
    p.`permission_identifier` = pr.`new_permission_identifier`,
    p.`updated_at` = pr.`renamed_at`;

DELETE FROM `refresh_tokens`
WHERE EXISTS (
    SELECT 1 FROM `permission_renames` pr
    WHERE LOCATE(CONCAT(' authserver:', pr.`old_permission_identifier`, ' '), CONCAT(' ', `refresh_tokens`.`scope`, ' ')) > 0
);

DELETE FROM `codes`
WHERE `used` = 0
  AND EXISTS (
      SELECT 1 FROM `permission_renames` pr
      WHERE LOCATE(CONCAT(' authserver:', pr.`old_permission_identifier`, ' '), CONCAT(' ', `codes`.`scope`, ' ')) > 0
  );

DELETE FROM `user_consents`
WHERE EXISTS (
    SELECT 1 FROM `permission_renames` pr
    WHERE LOCATE(CONCAT(' authserver:', pr.`old_permission_identifier`, ' '), CONCAT(' ', `user_consents`.`scope`, ' ')) > 0
);

DELETE FROM `parked_requests`
WHERE EXISTS (SELECT 1 FROM `permission_renames`);

INSERT INTO `permissions` (`created_at`, `updated_at`, `permission_identifier`, `description`, `resource_id`)
SELECT UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), np.permission_identifier, np.description, r.`id`
FROM `resources` r
INNER JOIN (
    SELECT 'read-users' AS permission_identifier, 'Read users, groups, memberships, attributes, sessions and consents' AS description
    UNION ALL SELECT 'read-clients', 'Read clients, without their secrets'
    UNION ALL SELECT 'read-settings', 'Read settings, brands, legal documents, resources and permissions, and signing keys'' public parts'
    UNION ALL SELECT 'read-audit-log', 'Read the audit log'
    UNION ALL SELECT 'support-users', 'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users'
    UNION ALL SELECT 'grant-permissions', 'Give and take away non-administrative permissions and roles of users and groups, and users in groups'
    UNION ALL SELECT 'manage-branding', 'Manage brands, their themes and assets, except the fields only authserver:manage changes'
    UNION ALL SELECT 'manage-legal-documents', 'Manage legal documents'
    UNION ALL SELECT 'manage-resources', 'Manage resources and their permissions, except what is protected on the authserver resource'
    UNION ALL SELECT 'manage-keys', 'Rotate and delete signing keys'
    UNION ALL SELECT 'manage-roles', 'Create, change and delete non-administrative roles: a wide right, reaching every holder, clients too'
) np ON 1 = 1
WHERE r.`resource_identifier` = 'authserver'
  AND NOT EXISTS (
      SELECT 1 FROM `permissions` ep
      WHERE ep.`resource_id` = r.`id` AND ep.`permission_identifier` = np.permission_identifier
  );

SET @m000106_max_role_id := COALESCE((SELECT MAX(`id`) FROM `roles`), 0);

INSERT INTO `roles` (`created_at`, `updated_at`, `role_identifier`, `description`, `include_in_id_token`, `include_in_access_token`)
SELECT UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), sr.role_identifier, sr.description, 0, 0
FROM (
    SELECT 'authserver-administrator' AS role_identifier, 'Holds authserver:manage' AS description
    UNION ALL SELECT 'authserver-read-only-administrator', 'Holds authserver:admin-read'
    UNION ALL SELECT 'authserver-user-administrator', 'Holds authserver:manage-users'
    UNION ALL SELECT 'authserver-client-administrator', 'Holds authserver:manage-clients'
    UNION ALL SELECT 'authserver-settings-administrator', 'Holds authserver:manage-settings'
) sr
WHERE EXISTS (SELECT 1 FROM `resources` WHERE `resource_identifier` = 'authserver')
  AND NOT EXISTS (SELECT 1 FROM `roles` r WHERE r.`role_identifier` = sr.role_identifier);

INSERT INTO `roles_permissions` (`created_at`, `updated_at`, `role_id`, `permission_id`)
SELECT UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), r.`id`, p.`id`
FROM (
    SELECT 'authserver-administrator' AS role_identifier, 'manage' AS permission_identifier
    UNION ALL SELECT 'authserver-read-only-administrator', 'admin-read'
    UNION ALL SELECT 'authserver-user-administrator', 'manage-users'
    UNION ALL SELECT 'authserver-client-administrator', 'manage-clients'
    UNION ALL SELECT 'authserver-settings-administrator', 'manage-settings'
) sr
INNER JOIN `roles` r ON r.`role_identifier` = sr.role_identifier
INNER JOIN `resources` res ON res.`resource_identifier` = 'authserver'
INNER JOIN `permissions` p ON p.`resource_id` = res.`id` AND p.`permission_identifier` = sr.permission_identifier
WHERE r.`id` > @m000106_max_role_id;

COMMIT;
