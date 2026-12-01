-- Parked requests for POST-to-GET redirects (#948 decision 2), replacing authorize_requests. See
-- the sqlite migration of the same number for why and for the six questions. PostgreSQL compares
-- strings byte-wise, so no string column needs a collation pin.
CREATE TABLE parked_requests (
    id BIGSERIAL PRIMARY KEY,
    created_at timestamp(6) without time zone,
    updated_at timestamp(6) without time zone,
    endpoint character varying(32) NOT NULL,
    handle_hash character varying(64) NOT NULL,
    request_form TEXT NOT NULL,
    expires_at timestamp(6) without time zone NOT NULL
);
CREATE UNIQUE INDEX idx_parked_requests_handle_hash ON parked_requests(handle_hash);
CREATE INDEX idx_parked_requests_expires_at ON parked_requests(expires_at);
DROP TABLE authorize_requests;
