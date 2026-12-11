-- Finer administrative permissions and standard administrator roles (#1126 decisions 2, 7, 9, 12,
-- 14, 16, 17, 18).
--
-- Runs in one transaction (opened by the migrator on SQLite) and writes nothing when the
-- authserver resource does not exist (a new installation before bootstrap.Run seeds it).
--
-- Order of work:
--   1. Rename any operator permission on authserver colliding with one of the eleven new names
--      using <name>-custom, else <name>-custom-<decimal id> (shortening only <name> to fit 38
--      chars and trimming a trailing hyphen), else the first free custom-<id base 36>-<counter
--      base 36> from 1; record each rename in permission_renames with UTC time.
--   2. Delete refresh tokens, unredeemed codes and consents carrying a renamed authserver:<name>
--      as a whole case-sensitive space-separated scope entry (using INSTR rather than SQLite's
--      case-insensitive LIKE), and delete all parked requests when at least one permission was
--      renamed.
--   3. Insert the eleven new built-in permissions on authserver.
--   4. Insert the five standard administrator roles whose identifiers are free (both token
--      switches off), and link only the newly inserted standard roles in roles_permissions.
--
-- This migration is the rollback floor (migrator.RollbackFloor = 106), so no .down.sql is kept.

WITH RECURSIVE
colliding(id, resource_id, old_name, cand1, cand2) AS (
    SELECT
        p.id,
        p.resource_id,
        p.permission_identifier,
        p.permission_identifier || '-custom',
        RTRIM(SUBSTR(p.permission_identifier, 1, 30 - LENGTH(CAST(p.id AS TEXT))), '-') || '-custom-' || CAST(p.id AS TEXT)
    FROM permissions p
    INNER JOIN resources r ON r.id = p.resource_id
    WHERE r.resource_identifier = 'authserver'
      AND p.permission_identifier IN (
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
need_fallback(id, resource_id, old_name) AS (
    SELECT c.id, c.resource_id, c.old_name
    FROM colliding c
    WHERE EXISTS (
        SELECT 1 FROM permissions ep
        WHERE ep.resource_id = c.resource_id AND ep.permission_identifier = c.cand1
    )
      AND EXISTS (
        SELECT 1 FROM permissions ep
        WHERE ep.resource_id = c.resource_id AND ep.permission_identifier = c.cand2
    )
),
id_b36_steps(id, n, s) AS (
    SELECT id, id, '' FROM need_fallback
    UNION ALL
    SELECT id, n / 36, SUBSTR('0123456789abcdefghijklmnopqrstuvwxyz', (n % 36) + 1, 1) || s
    FROM id_b36_steps
    WHERE n > 0
),
id_b36(id, s) AS (
    SELECT id, s FROM id_b36_steps WHERE n = 0
),
fallback_bounds(id, resource_id, prefix, max_c) AS (
    SELECT
        nf.id,
        nf.resource_id,
        'custom-' || b.s || '-',
        (
            SELECT COUNT(*) + 1
            FROM permissions ep
            WHERE ep.resource_id = nf.resource_id
              AND SUBSTR(ep.permission_identifier, 1, LENGTH('custom-' || b.s || '-')) = 'custom-' || b.s || '-'
        )
    FROM need_fallback nf
    INNER JOIN id_b36 b ON b.id = nf.id
),
counters(id, resource_id, prefix, c, max_c) AS (
    SELECT id, resource_id, prefix, 1, max_c FROM fallback_bounds
    UNION ALL
    SELECT id, resource_id, prefix, c + 1, max_c
    FROM counters
    WHERE c < max_c
),
c_b36_steps(id, resource_id, prefix, c, n, s) AS (
    SELECT id, resource_id, prefix, c, c, '' FROM counters
    UNION ALL
    SELECT id, resource_id, prefix, c, n / 36, SUBSTR('0123456789abcdefghijklmnopqrstuvwxyz', (n % 36) + 1, 1) || s
    FROM c_b36_steps
    WHERE n > 0
),
fallback_candidates(id, c, cand) AS (
    SELECT s.id, s.c, s.prefix || s.s
    FROM c_b36_steps s
    WHERE s.n = 0
      AND NOT EXISTS (
          SELECT 1 FROM permissions ep
          WHERE ep.resource_id = s.resource_id AND ep.permission_identifier = s.prefix || s.s
      )
),
fallback_choice(id, cand3) AS (
    SELECT fc.id, fc.cand
    FROM fallback_candidates fc
    WHERE fc.c = (SELECT MIN(fc2.c) FROM fallback_candidates fc2 WHERE fc2.id = fc.id)
)
INSERT INTO permission_renames (permission_id, old_permission_identifier, new_permission_identifier, renamed_at)
SELECT
    c.id,
    c.old_name,
    CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM permissions ep
            WHERE ep.resource_id = c.resource_id AND ep.permission_identifier = c.cand1
        ) THEN c.cand1
        WHEN NOT EXISTS (
            SELECT 1 FROM permissions ep
            WHERE ep.resource_id = c.resource_id AND ep.permission_identifier = c.cand2
        ) THEN c.cand2
        ELSE fc.cand3
    END,
    datetime('now')
FROM colliding c
LEFT JOIN fallback_choice fc ON fc.id = c.id;

UPDATE permissions
SET
    permission_identifier = (
        SELECT pr.new_permission_identifier
        FROM permission_renames pr
        WHERE pr.permission_id = permissions.id
          AND pr.old_permission_identifier = permissions.permission_identifier
    ),
    updated_at = (
        SELECT pr.renamed_at
        FROM permission_renames pr
        WHERE pr.permission_id = permissions.id
          AND pr.old_permission_identifier = permissions.permission_identifier
    )
WHERE EXISTS (
    SELECT 1 FROM permission_renames pr
    WHERE pr.permission_id = permissions.id
      AND pr.old_permission_identifier = permissions.permission_identifier
);

DELETE FROM refresh_tokens
WHERE EXISTS (
    SELECT 1 FROM permission_renames pr
    WHERE INSTR(' ' || refresh_tokens.scope || ' ', ' authserver:' || pr.old_permission_identifier || ' ') > 0
);

DELETE FROM codes
WHERE used = 0
  AND EXISTS (
      SELECT 1 FROM permission_renames pr
      WHERE INSTR(' ' || codes.scope || ' ', ' authserver:' || pr.old_permission_identifier || ' ') > 0
  );

DELETE FROM user_consents
WHERE EXISTS (
    SELECT 1 FROM permission_renames pr
    WHERE INSTR(' ' || user_consents.scope || ' ', ' authserver:' || pr.old_permission_identifier || ' ') > 0
);

DELETE FROM parked_requests
WHERE EXISTS (SELECT 1 FROM permission_renames);

INSERT INTO permissions (created_at, updated_at, permission_identifier, description, resource_id)
SELECT datetime('now'), datetime('now'), np.permission_identifier, np.description, r.id
FROM resources r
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
WHERE r.resource_identifier = 'authserver'
  AND NOT EXISTS (
      SELECT 1 FROM permissions ep
      WHERE ep.resource_id = r.id AND ep.permission_identifier = np.permission_identifier
  );

CREATE TEMP TABLE _m000106_role_watermark (max_id INTEGER NOT NULL);
INSERT INTO _m000106_role_watermark (max_id)
SELECT COALESCE(MAX(id), 0) FROM roles;

INSERT INTO roles (created_at, updated_at, role_identifier, description, include_in_id_token, include_in_access_token)
SELECT datetime('now'), datetime('now'), sr.role_identifier, sr.description, 0, 0
FROM (
    SELECT 'authserver-administrator' AS role_identifier, 'Holds authserver:manage' AS description
    UNION ALL SELECT 'authserver-read-only-administrator', 'Holds authserver:admin-read'
    UNION ALL SELECT 'authserver-user-administrator', 'Holds authserver:manage-users'
    UNION ALL SELECT 'authserver-client-administrator', 'Holds authserver:manage-clients'
    UNION ALL SELECT 'authserver-settings-administrator', 'Holds authserver:manage-settings'
) sr
WHERE EXISTS (SELECT 1 FROM resources WHERE resource_identifier = 'authserver')
  AND NOT EXISTS (SELECT 1 FROM roles r WHERE r.role_identifier = sr.role_identifier);

INSERT INTO roles_permissions (created_at, updated_at, role_id, permission_id)
SELECT datetime('now'), datetime('now'), r.id, p.id
FROM (
    SELECT 'authserver-administrator' AS role_identifier, 'manage' AS permission_identifier
    UNION ALL SELECT 'authserver-read-only-administrator', 'admin-read'
    UNION ALL SELECT 'authserver-user-administrator', 'manage-users'
    UNION ALL SELECT 'authserver-client-administrator', 'manage-clients'
    UNION ALL SELECT 'authserver-settings-administrator', 'manage-settings'
) sr
INNER JOIN roles r ON r.role_identifier = sr.role_identifier
INNER JOIN resources res ON res.resource_identifier = 'authserver'
INNER JOIN permissions p ON p.resource_id = res.id AND p.permission_identifier = sr.permission_identifier
WHERE r.id > (SELECT max_id FROM _m000106_role_watermark);

DROP TABLE _m000106_role_watermark;
