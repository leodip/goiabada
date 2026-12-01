-- Parked requests for POST-to-GET redirects (#948 decision 2), replacing authorize_requests. See
-- the sqlite migration of the same number for why and for the six questions.
--
-- request_form is LONGTEXT, not TEXT, so a combined query and body past 65,535 bytes fits. The
-- table is pinned to the case- and accent-sensitive collation every table here carries (#283), so
-- endpoint and handle_hash comparisons mean what they say.
CREATE TABLE `parked_requests` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `updated_at` datetime(6) DEFAULT NULL,
    `endpoint` varchar(32) NOT NULL,
    `handle_hash` varchar(64) NOT NULL,
    `request_form` longtext NOT NULL,
    `expires_at` datetime(6) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_parked_requests_handle_hash` (`handle_hash`),
    KEY `idx_parked_requests_expires_at` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;
DROP TABLE `authorize_requests`;
