package record

import "time"

// InstanceClockSkewAllowance is how long a sweep-controlled record is kept past the last moment
// the writing or sweeping instance's clock says its proof or token could still be accepted (#42
// decision 9, #949 decision 6). Another instance's clock may run behind the sweeper's: deleting a
// DPoP replay record or a revoked access token's jti the moment it expires by one clock could let
// an instance whose clock reads earlier still accept the proof (RFC 9449 section 11.1) or the
// revoked access token.
//
// It is five times the minute of skew the DPoP nonce and iat windows allow an instance's clock.
// The DPoP replay store adds it when writing dpop_proofs.expires_at, while revoked_access_tokens
// keeps the token's own exp and the cleanup worker subtracts it when sweeping. One definition
// serves both so they cannot drift. It is fixed, not a setting.
const InstanceClockSkewAllowance = 5 * time.Minute
