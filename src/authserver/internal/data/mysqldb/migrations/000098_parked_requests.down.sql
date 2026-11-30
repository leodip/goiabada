-- Reverses migration 000098 (#948 decision 2). See the sqlite migration of the same number for
-- what is lost: every parked request in flight, each of which lives five minutes at most.
CREATE TABLE `authorize_requests` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `updated_at` datetime(6) DEFAULT NULL,
    `handle_hash` varchar(64) NOT NULL,
    `request_form` longtext NOT NULL,
    `expires_at` datetime(6) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_authorize_requests_handle_hash` (`handle_hash`),
    KEY `idx_authorize_requests_expires_at` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;
DROP TABLE `parked_requests`;
