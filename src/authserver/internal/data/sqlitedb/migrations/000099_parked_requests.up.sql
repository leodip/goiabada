-- Parked requests for POST-to-GET redirects (#948 decision 2), replacing authorize_requests.
--
-- Both /auth/authorize (#246, #437) and /auth/logout (#948) park a POST under a one-time handle
-- and answer 303 to a GET carrying ?request_handle=<handle> so the browser sends its SameSite=Lax
-- session cookie on the GET. One table serves both endpoints, with an endpoint column ('authorize'
-- or 'logout') scoping every handle to the endpoint that issued it.
--
-- The six questions a migration answers: (1) all four engines. (2) endpoint is the short ASCII
-- name of the endpoint that parked the request, handle_hash is the unsalted SHA-256 hex digest of
-- the 256-bit handle, request_form is the form-encoded parameters and unbounded (the query and
-- body together can exceed MySQL's 65,535-byte TEXT ceiling), and expires_at is the request-time
-- deadline; every string column is pinned case-sensitive on MySQL and SQL Server. (3) Lookup is by
-- handle_hash and endpoint with = (rechecked in Go against SQL Server trailing-space padding) and
-- expires_at > now. (4) handle_hash is unique across the table, and expires_at carries a plain
-- index for the background worker's sweep. (5) authorize_requests is dropped: parked rows live
-- five minutes at most and are not copied across the rename; with several replicas, in-flight
-- POSTs to /auth/authorize can fail until old replicas stop serving. (6) Each schema.golden swaps
-- authorize_requests for parked_requests.
CREATE TABLE parked_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at DATETIME,
    updated_at DATETIME,
    endpoint TEXT NOT NULL,
    handle_hash TEXT NOT NULL,
    request_form TEXT NOT NULL,
    expires_at DATETIME NOT NULL
);
CREATE UNIQUE INDEX idx_parked_requests_handle_hash ON parked_requests(handle_hash);
CREATE INDEX idx_parked_requests_expires_at ON parked_requests(expires_at);
DROP TABLE authorize_requests;
