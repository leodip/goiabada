-- Migration 000102 down: drop the two kept-lifetime columns. A database migrated forward again
-- copies its regular idle timeout and maximum lifetime again, whatever an administrator had chosen.
ALTER TABLE settings DROP COLUMN keep_signed_in_max_lifetime_in_seconds;
ALTER TABLE settings DROP COLUMN keep_signed_in_idle_timeout_in_seconds;
