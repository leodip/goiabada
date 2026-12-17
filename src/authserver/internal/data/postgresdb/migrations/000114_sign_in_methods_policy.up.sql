-- Deployment-wide ordered sign-in method choices per authentication level (#1110 decision 2).
-- See the sqlite migration of the same number for defaults and rolling-upgrade behavior.
ALTER TABLE settings ADD COLUMN sign_in_methods_level_1 TEXT NOT NULL DEFAULT '["pwd"]';
ALTER TABLE settings ADD COLUMN sign_in_methods_level_2 TEXT NOT NULL DEFAULT '["otp"]';
