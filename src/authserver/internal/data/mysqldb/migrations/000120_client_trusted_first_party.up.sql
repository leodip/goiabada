-- The "Trusted First-Party" client switch (#1278). See the sqlite migration of the same number
-- for defaults and behavior.
ALTER TABLE `clients` ADD COLUMN `trusted_first_party` tinyint(1) NOT NULL DEFAULT 0;
