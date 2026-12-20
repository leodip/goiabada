-- Removes the trusted_first_party column added by 000120, discarding the stored switch (#1278).
ALTER TABLE `clients` DROP COLUMN `trusted_first_party`;
