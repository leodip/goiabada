-- Align stock authserver:support-users description with recovery-code revocation (#1272). See the
-- sqlite migration of the same number for the exact-match rule and why the matching .down.sql is
-- an intentional no-op.
UPDATE public.permissions
SET description = 'Find, enable, disable users, set passwords, remove two-factor, recovery codes, sessions and browsers',
    updated_at = NOW() AT TIME ZONE 'UTC'
WHERE permission_identifier = 'support-users'
  AND description = 'Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers'
  AND resource_id = (SELECT id FROM public.resources WHERE resource_identifier = 'authserver');
