-- Kept-session lifetimes on the settings row (#1107 decision 4): the idle timeout and maximum
-- lifetime for sessions whose user ticked Keep me signed in under Let each user choose.
--
-- A new deployment is seeded with 604800 (7 days) and 2592000 (30 days), which are the columns'
-- defaults. An upgraded deployment's existing row takes its own regular idle timeout and maximum
-- lifetime, so upgrading never lengthens sessions an operator shortened on purpose.
--
-- During a rolling upgrade, the previous release saves settings naming neither column, which
-- leaves both as stored.
ALTER TABLE settings ADD COLUMN keep_signed_in_idle_timeout_in_seconds INTEGER NOT NULL DEFAULT 604800;
ALTER TABLE settings ADD COLUMN keep_signed_in_max_lifetime_in_seconds INTEGER NOT NULL DEFAULT 2592000;

UPDATE settings SET
    keep_signed_in_idle_timeout_in_seconds = user_session_idle_timeout_in_seconds,
    keep_signed_in_max_lifetime_in_seconds = user_session_max_lifetime_in_seconds;
