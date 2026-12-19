-- A client's Account return URIs (#1275). Mirrors post_logout_redirect_uris (migration 000071).
CREATE TABLE client_account_return_uris (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP(6),
    uri VARCHAR(2048) NOT NULL,
    client_id BIGINT NOT NULL,
    CONSTRAINT fk_clients_account_return_uris FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
);
