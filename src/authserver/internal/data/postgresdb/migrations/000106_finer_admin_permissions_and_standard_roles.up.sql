-- Finer administrative permissions and standard administrator roles (#1126 decisions 2, 7, 9, 12,
-- 14, 16, 17, 18). See the sqlite migration of the same number for the full specification.
--
-- Holds only data statements; the migrator runs each PostgreSQL migration step in one
-- transaction (#1319).

WITH RECURSIVE
colliding(id, resource_id, old_name, cand1, cand2) AS (
    SELECT
        p.id,
        p.resource_id,
        p.permission_identifier,
        p.permission_identifier || '-custom',
        RTRIM(SUBSTRING(p.permission_identifier FROM 1 FOR 30 - CHAR_LENGTH(CAST(p.id AS TEXT))), '-') || '-custom-' || CAST(p.id AS TEXT)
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
    SELECT id, id, ''::text FROM need_fallback
    UNION ALL
    SELECT id, n / 36, SUBSTRING('0123456789abcdefghijklmnopqrstuvwxyz' FROM ((n % 36)::int + 1) FOR 1) || s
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
              AND LEFT(ep.permission_identifier, CHAR_LENGTH('custom-' || b.s || '-')) = 'custom-' || b.s || '-'
        )
    FROM need_fallback nf
    INNER JOIN id_b36 b ON b.id = nf.id
),
counters(id, resource_id, prefix, c, max_c) AS (
    SELECT id, resource_id, prefix, 1::bigint, max_c FROM fallback_bounds
    UNION ALL
    SELECT id, resource_id, prefix, c + 1, max_c
    FROM counters
    WHERE c < max_c
),
c_b36_steps(id, resource_id, prefix, c, n, s) AS (
    SELECT id, resource_id, prefix, c, c, ''::text FROM counters
    UNION ALL
    SELECT id, resource_id, prefix, c, n / 36, SUBSTRING('0123456789abcdefghijklmnopqrstuvwxyz' FROM ((n % 36)::int + 1) FOR 1) || s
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
    NOW() AT TIME ZONE 'UTC'
FROM colliding c
LEFT JOIN fallback_choice fc ON fc.id = c.id;

UPDATE permissions p
SET
    permission_identifier = pr.new_permission_identifier,
    updated_at = pr.renamed_at
FROM permission_renames pr
WHERE p.id = pr.permission_id
  AND p.permission_identifier = pr.old_permission_identifier;

DELETE FROM refresh_tokens
WHERE EXISTS (
    SELECT 1 FROM permission_renames pr
    WHERE STRPOS(' ' || refresh_tokens.scope || ' ', ' authserver:' || pr.old_permission_identifier || ' ') > 0
);

DELETE FROM codes
WHERE used = false
  AND EXISTS (
      SELECT 1 FROM permission_renames pr
      WHERE STRPOS(' ' || codes.scope || ' ', ' authserver:' || pr.old_permission_identifier || ' ') > 0
  );

DELETE FROM user_consents
WHERE EXISTS (
    SELECT 1 FROM permission_renames pr
    WHERE STRPOS(' ' || user_consents.scope || ' ', ' authserver:' || pr.old_permission_identifier || ' ') > 0
);

DELETE FROM parked_requests
WHERE EXISTS (SELECT 1 FROM permission_renames);

INSERT INTO permissions (created_at, updated_at, permission_identifier, description, resource_id)
SELECT NOW() AT TIME ZONE 'UTC', NOW() AT TIME ZONE 'UTC', np.permission_identifier, np.description, r.id
FROM resources r
CROSS JOIN (
    VALUES
        ('read-users', 'Read users, groups, memberships, attributes, sessions and consents'),
        ('read-clients', 'Read clients, without their secrets'),
        ('read-settings', 'Read settings, brands, legal documents, resources and permissions, and signing keys'' public parts'),
        ('read-audit-log', 'Read the audit log'),
        ('support-users', 'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users'),
        ('grant-permissions', 'Give and take away non-administrative permissions and roles of users and groups, and users in groups'),
        ('manage-branding', 'Manage brands, their themes and assets, except the fields only authserver:manage changes'),
        ('manage-legal-documents', 'Manage legal documents'),
        ('manage-resources', 'Manage resources and their permissions, except what is protected on the authserver resource'),
        ('manage-keys', 'Rotate and delete signing keys'),
        ('manage-roles', 'Create, change and delete non-administrative roles: a wide right, reaching every holder, clients too')
) AS np(permission_identifier, description)
WHERE r.resource_identifier = 'authserver'
  AND NOT EXISTS (
      SELECT 1 FROM permissions ep
      WHERE ep.resource_id = r.id AND ep.permission_identifier = np.permission_identifier
  );

WITH standard_roles(role_identifier, description, permission_identifier) AS (
    VALUES
        ('authserver-administrator', 'Holds authserver:manage', 'manage'),
        ('authserver-read-only-administrator', 'Holds authserver:admin-read', 'admin-read'),
        ('authserver-user-administrator', 'Holds authserver:manage-users', 'manage-users'),
        ('authserver-client-administrator', 'Holds authserver:manage-clients', 'manage-clients'),
        ('authserver-settings-administrator', 'Holds authserver:manage-settings', 'manage-settings')
),
inserted_roles AS (
    INSERT INTO roles (created_at, updated_at, role_identifier, description, include_in_id_token, include_in_access_token)
    SELECT NOW() AT TIME ZONE 'UTC', NOW() AT TIME ZONE 'UTC', sr.role_identifier, sr.description, false, false
    FROM standard_roles sr
    WHERE EXISTS (SELECT 1 FROM resources WHERE resource_identifier = 'authserver')
      AND NOT EXISTS (SELECT 1 FROM roles r WHERE r.role_identifier = sr.role_identifier)
    RETURNING id, role_identifier
)
INSERT INTO roles_permissions (created_at, updated_at, role_id, permission_id)
SELECT NOW() AT TIME ZONE 'UTC', NOW() AT TIME ZONE 'UTC', ir.id, p.id
FROM inserted_roles ir
INNER JOIN standard_roles sr ON sr.role_identifier = ir.role_identifier
INNER JOIN resources res ON res.resource_identifier = 'authserver'
INNER JOIN permissions p ON p.resource_id = res.id AND p.permission_identifier = sr.permission_identifier;
