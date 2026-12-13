-- Roll back remembered_browsers and the user_sessions association snapshot (#1169 decision 3).
-- Existing user_sessions rows are preserved.
SET XACT_ABORT ON;
BEGIN TRANSACTION;

ALTER TABLE [user_sessions] DROP COLUMN [remembered_browser_management_id];
DROP TABLE [remembered_browsers];

COMMIT TRANSACTION;
