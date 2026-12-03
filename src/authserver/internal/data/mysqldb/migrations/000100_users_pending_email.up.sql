-- The pending email address a signed-in user asked to move to (#947 decision 3). See the sqlite
-- migration of the same number for why and for the six questions.
--
-- No COLLATE clause: users is declared utf8mb4_0900_as_cs and a column added without one inherits
-- the table's case-sensitive collation (#283), matching users.email. 254 wide, nullable with no
-- default, no index and not unique.
ALTER TABLE `users` ADD COLUMN `pending_email` varchar(254) NULL;
