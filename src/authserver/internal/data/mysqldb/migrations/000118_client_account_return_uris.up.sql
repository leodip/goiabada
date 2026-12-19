-- A client's Account return URIs (#1275). Mirrors post_logout_redirect_uris (migration 000071):
-- uri is varchar(2048) with case- and accent-sensitive collation, and client_id carries the
-- foreign key's own index.
CREATE TABLE `client_account_return_uris` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `created_at` datetime(6) DEFAULT NULL,
    `uri` varchar(2048) NOT NULL,
    `client_id` bigint unsigned NOT NULL,
    PRIMARY KEY (`id`),
    KEY `fk_clients_account_return_uris` (`client_id`),
    CONSTRAINT `fk_clients_account_return_uris` FOREIGN KEY (`client_id`) REFERENCES `clients` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_as_cs;
