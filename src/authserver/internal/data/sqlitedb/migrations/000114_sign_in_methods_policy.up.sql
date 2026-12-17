-- Deployment-wide ordered sign-in method choices per authentication level (#1110 decision 2).
--
-- Both columns hold a JSON array of primary method identifiers in priority order, defaulting to
-- `["pwd"]` at level 1 and `["otp"]` at level 2 so upgraded installations keep their existing
-- sign-in behavior and older rolling-upgrade writers omitting these columns take the same defaults.
-- Unbounded TEXT matches brands.footer_links and brands.custom_css. The down migration drops only
-- these two columns and discards any stored choices.
ALTER TABLE settings ADD COLUMN sign_in_methods_level_1 TEXT NOT NULL DEFAULT '["pwd"]';
ALTER TABLE settings ADD COLUMN sign_in_methods_level_2 TEXT NOT NULL DEFAULT '["otp"]';
