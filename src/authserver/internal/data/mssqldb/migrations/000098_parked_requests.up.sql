-- Parked requests for POST-to-GET redirects (#948 decision 2), replacing authorize_requests. See
-- the sqlite migration of the same number for why and for the six questions.
--
-- Every string column is pinned to the case-sensitive collation per column, as every string column
-- is: the database's own default is whatever an operator pre-created it with (#283).
CREATE TABLE [parked_requests] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [endpoint] NVARCHAR(32) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [handle_hash] NVARCHAR(64) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [request_form] NVARCHAR(MAX) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [expires_at] DATETIME2(6) NOT NULL
);
CREATE UNIQUE INDEX [idx_parked_requests_handle_hash] ON [parked_requests]([handle_hash]);
CREATE INDEX [idx_parked_requests_expires_at] ON [parked_requests]([expires_at]);
DROP TABLE [authorize_requests];
