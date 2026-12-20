-- The "Trusted First-Party" client switch (#1278): opt-in switch authorizing a client to call
-- Tier-2 Account API endpoints on behalf of non-administrator users (and, for confidential clients,
-- exempting it from mandatory authserver:manage-account consent when ConsentRequired is off).
--
-- Defaults to false on every client (including admin-console-client, which no longer calls Tier-2
-- Account API routes). BOOLEAN maps directly to parityBool with no schema parity allowlist entry.
ALTER TABLE clients ADD COLUMN trusted_first_party BOOLEAN NOT NULL DEFAULT 0;
