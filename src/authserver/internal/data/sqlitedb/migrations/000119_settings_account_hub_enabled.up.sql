-- The "Account Hub" setting (#1276): whether authserver's /account Account Hub and direct
-- (non-client-launched) account card visits are enabled. Client-launched cards and /account/deleted
-- remain available regardless of this setting.
--
-- Defaults to true so upgraded deployments match freshly seeded deployments and preserve end-user
-- entry points to account cards for off-the-shelf OIDC apps. BOOLEAN maps directly to parityBool
-- with no schema parity allowlist entry.
ALTER TABLE settings ADD COLUMN account_hub_enabled BOOLEAN NOT NULL DEFAULT 1;
