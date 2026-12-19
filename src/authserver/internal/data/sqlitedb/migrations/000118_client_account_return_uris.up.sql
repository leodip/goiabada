-- A client's Account return URIs (#1275): the addresses an authserver-hosted account card may send
-- the browser back to after completion or cancellation. Kept apart from redirect_uris (so
-- authorization codes can never be sent to settings pages) and post_logout_redirect_uris.
--
-- Mirrors post_logout_redirect_uris (migration 000071) on every engine: id, created_at, 2048-wide
-- case-sensitive uri, NOT NULL client_id cascading from clients(id), and no unique index (the list
-- save refuses duplicates).
CREATE TABLE client_account_return_uris (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME,
    uri TEXT NOT NULL,
    client_id INTEGER NOT NULL,
    CONSTRAINT fk_clients_account_return_uris FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
);
