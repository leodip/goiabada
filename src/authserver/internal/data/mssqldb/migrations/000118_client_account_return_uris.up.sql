-- A client's Account return URIs (#1275). Mirrors post_logout_redirect_uris (migration 000071):
-- uri is NVARCHAR(2048) pinned to the case-sensitive collation per column.
CREATE TABLE [client_account_return_uris] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [uri] NVARCHAR(2048) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [client_id] BIGINT NOT NULL,
    CONSTRAINT [fk_clients_account_return_uris] FOREIGN KEY ([client_id])
        REFERENCES [clients] ([id]) ON DELETE CASCADE
);
