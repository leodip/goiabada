-- Reverses migration 000098 (#948 decision 2): restores authorize_requests in its 000053 shape
-- and drops parked_requests.
--
-- Every parked request in flight is lost. Each lives five minutes at most and is consumed within
-- a second by the browser following the 303 redirect, so nothing durable is lost on rollback.
CREATE TABLE authorize_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME,
    updated_at DATETIME,
    handle_hash TEXT NOT NULL,
    request_form TEXT NOT NULL,
    expires_at DATETIME NOT NULL
);
CREATE UNIQUE INDEX idx_authorize_requests_handle_hash ON authorize_requests(handle_hash);
CREATE INDEX idx_authorize_requests_expires_at ON authorize_requests(expires_at);
DROP TABLE parked_requests;
