-- Align stock authserver:support-users description with recovery-code revocation (#1272). See the
-- sqlite migration of the same number for the exact-match rule and why the matching .down.sql is
-- an intentional no-op.
--
-- Compare description bytes with CAST(... AS BINARY) rather than utf8mb4_0900_as_cs equality:
-- UCA 9.0.0 collations treat default-ignorable code points such as U+00AD (soft hyphen) as
-- zero-weight, which would overwrite customized descriptions containing them. Byte comparison
-- preserves every custom difference, including case, trailing spaces, and ignorable code points.
UPDATE `permissions`
SET `description` = 'Find, enable, disable users, set passwords, remove two-factor, recovery codes, sessions and browsers',
    `updated_at` = UTC_TIMESTAMP(6)
WHERE `permission_identifier` = 'support-users'
  AND CAST(`description` AS BINARY) = CAST('Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers' AS BINARY)
  AND `resource_id` = (SELECT `id` FROM `resources` WHERE `resource_identifier` = 'authserver');
