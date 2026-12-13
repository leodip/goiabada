-- Remembered-browser policy on settings and per-client participation on clients (#1168 decision 2).
--
-- settings.remember_browser_enabled defaults to true and settings.remember_browser_lifetime_days
-- defaults to 30 so an upgraded deployment starts with the feature enabled at 30 days, matching a
-- freshly seeded deployment. Lifetime bounds (1-90 days) are validated in the application rather
-- than by a database constraint so existing low-level writers of zero-valued settings keep working.
--
-- clients.allow_remembered_browser defaults to false so every client present at upgrade, including
-- the admin console, stays strict until an administrator opts it in, and any older writer omitting
-- the column never opts a client in. Fresh bootstrap seeds the admin console with true, and Admin
-- API client creation defaults to true.
--
-- BOOLEAN maps directly to parityBool with no schema parity allowlist entry. The down migration
-- removes only these three columns and discards any stored policy choices.
ALTER TABLE settings ADD COLUMN remember_browser_enabled BOOLEAN NOT NULL DEFAULT 1;
ALTER TABLE settings ADD COLUMN remember_browser_lifetime_days INTEGER NOT NULL DEFAULT 30;
ALTER TABLE clients ADD COLUMN allow_remembered_browser BOOLEAN NOT NULL DEFAULT 0;
