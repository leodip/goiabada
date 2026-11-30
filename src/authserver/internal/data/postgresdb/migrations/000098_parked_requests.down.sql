-- Reverses migration 000098 (#948 decision 2). See the sqlite migration of the same number for
-- what is lost: every parked request in flight, each of which lives five minutes at most.
CREATE TABLE authorize_requests (
    id BIGSERIAL PRIMARY KEY,
    created_at timestamp(6) without time zone,
    updated_at timestamp(6) without time zone,
    handle_hash character varying(64) NOT NULL,
    request_form TEXT NOT NULL,
    expires_at timestamp(6) without time zone NOT NULL
);
CREATE UNIQUE INDEX idx_authorize_requests_handle_hash ON authorize_requests(handle_hash);
CREATE INDEX idx_authorize_requests_expires_at ON authorize_requests(expires_at);
DROP TABLE parked_requests;
