// Package revocation invalidates what the auth server issued. Callers enter through eight *Tx
// operations, each of which opens its own transaction through RunInTransaction or, where a
// family record can lose its key to a concurrent containment, RunInTransactionRetryingConflict:
// RevokeUserAuthStateTx, which advances a user's authentication generation, purges the user's
// remembered browsers before session work (#1170 decision 4), and sweeps the sessions, codes and
// refresh tokens it authorized, at every credential change;
// TerminateUserSessionTx (and TerminateUserSessionWithHooksTx for callers that lock and re-check
// policy on the same transaction), which ends one session and the grants issued under it;
// EndClientPartTx, which takes one client off a session at a hinted sign-out and revokes that
// client's session-bound grants from it;
// RevokeOnAuthCodeReuseTx, the answer to a redeemed code presented again;
// RevokeClientGrantsTx, for a client that no longer has to authenticate;
// DisconnectClientTx (and DisconnectClientWithHooksTx for callers that lock and re-check policy
// before recipient reads and writes), which a consent withdrawal or connected-client removal runs,
// for one user and one client: it deletes
// the user's consent to the client when the caller asks, marks the user's unused codes with it
// revoked, and revokes the user's refresh grants with it, recording each grant's rotation family.
// Implicit-flow access tokens belong to no grant, so it leaves them to their own expiry and
// session rules (#622, #135 decision 8);
// RevokeGrantTx, which ends one grant at its client's request at /auth/revoke (#676); and
// RevokePasswordGrantsTx, through which every level-2 credential enrollment runs its write and
// revokes the user's live password-grant grants across clients in one conflict-retrying
// transaction (#949 decision 5, #1109 decision 7).
// RevokeAccessToken, beside them, stores the jti of an access token without a grant revoked at
// /auth/revoke, on no transaction: a lookup, then an insert (#676).
// RevokeUserAuthState, RevokeOnAuthCodeReuse, RevokeClientGrants and RevokePasswordGrants are the
// operations on a transaction the caller owns, which they require, and RevokeRefreshTokens, beneath
// them, runs on the caller's transaction or, given nil, on none. The Reason* constants are the
// reasons a revocation records (#106, #129, #245, #387, #622, #676, #135, #949, #1109).
//
// Each operation reports what it actually did, the sessions it ended and only the tokens it moved
// from live to revoked. On an error each *Tx operation reports nothing, the zero result, so a
// caller cannot audit a partial or rolled-back revocation; an operation on the caller's
// transaction may return a partly filled result beside its error, which the caller discards with
// the transaction. The audit event is the caller's, written through the Log* helpers after the
// commit, because an audit record takes no transaction and one written before a rollback would be
// false.
package revocation
