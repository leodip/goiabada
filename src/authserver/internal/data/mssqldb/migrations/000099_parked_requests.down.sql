-- Reverses migration 000099 (#948 decision 2). See the sqlite migration of the same number for
-- what is lost: every parked request in flight, each of which lives five minutes at most.
CREATE TABLE [authorize_requests] (
    [id] BIGINT IDENTITY(1,1) PRIMARY KEY,
    [created_at] DATETIME2(6) NULL,
    [updated_at] DATETIME2(6) NULL,
    [handle_hash] NVARCHAR(64) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [request_form] NVARCHAR(MAX) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL,
    [expires_at] DATETIME2(6) NOT NULL
);
CREATE UNIQUE INDEX [idx_authorize_requests_handle_hash] ON [authorize_requests]([handle_hash]);
CREATE INDEX [idx_authorize_requests_expires_at] ON [authorize_requests]([expires_at]);
DROP TABLE [parked_requests];
