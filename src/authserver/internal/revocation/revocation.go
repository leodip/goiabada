package revocation

import (
	"context"
	"database/sql"
	"log/slog"
	"sort"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// Database is what the revocation service needs: the generation counters it advances,
// and the sessions, codes and refresh tokens the advance invalidates, the session row a
// termination takes first (#139), and the apps an ended session served, which its logout tokens
// go to (#784).
//
// Exported, unlike the per-file ports #386 left in the handler packages, because it is this
// package's own port and eight consumer ports across handlers and apihandlers embed it to hand
// the capability on (#387).
type Database interface {
	backchannel.SessionDatabase

	AcquireUserSessionRow(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (bool, error)
	DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	DeleteUserSession(ctx context.Context, tx *sql.Tx, userSessionID int64) error
	GetRefreshTokensByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]*record.RefreshToken, error)
	GetRefreshTokensByCodeID(ctx context.Context, tx *sql.Tx, codeID int64) ([]*record.RefreshToken, error)
	GetRefreshTokensByFirstRefreshTokenJTI(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) ([]*record.RefreshToken, error)
	GetRefreshTokensBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) ([]*record.RefreshToken, error)
	GetRefreshTokensByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]*record.RefreshToken, error)
	GetRefreshTokensByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) ([]*record.RefreshToken, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	GetUserSessionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserSession, error)
	GetUserSessionClientsByUserSessionIDs(ctx context.Context, tx *sql.Tx, userSessionIDs []int64) ([]record.UserSessionClient, error)
	GetUsableRefreshTokenClientIDsByUserID(ctx context.Context, tx *sql.Tx, userID int64, now time.Time) ([]int64, error)
	GetClientsByIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.Client, error)
	IncrementUserAuthStateGeneration(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	MarkRefreshTokenAsRevoked(ctx context.Context, tx *sql.Tx, refreshTokenID int64) (bool, error)
	PromoteRefreshTokenGenerations(ctx context.Context, tx *sql.Tx, refreshTokenIDs []int64, generation int64) error
	PromoteUserSessionGeneration(ctx context.Context, tx *sql.Tx, userSessionID int64, generation int64) error
	RecordRefreshTokenFamilyRevoked(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string, reason string) (bool, error)
	RevokeCodesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (int64, error)
	RevokeCodesBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (int64, error)
	RevokeUnusedCodesByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (int64, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateRefreshToken(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
}

// RevokeRefreshTokens marks the given refresh tokens revoked and returns the JTIs this call
// transitioned from live to revoked. Already-revoked tokens are skipped and NOT reported:
// callers rely on "we actually revoked something" to distinguish a real revocation from a
// no-op, which is what makes concurrent auth-code redemption safe (#77, see
// RevokeOnAuthCodeReuse). That invariant used to exist only as an unremarked `continue`
// inside a loop; extracting it is how it gets a name (#106 decision 8).
//
// Exported, where it was package-private inside handlers, because the token endpoint's reuse arm
// calls it directly and now sits one package away (#387).
//
// The caller owns the transaction. Passing a nil tx is permitted and means no transaction,
// following the data layer's convention, but every caller here supplies one.
func RevokeRefreshTokens(ctx context.Context, db refreshTokenWriter, tx *sql.Tx, tokens []*record.RefreshToken) ([]string, error) {
	revokedJTIs := make([]string, 0, len(tokens))
	for _, rt := range tokens {
		if rt.Revoked {
			continue
		}
		rt.Revoked = true
		if err := db.UpdateRefreshToken(ctx, tx, rt); err != nil {
			return nil, err
		}
		revokedJTIs = append(revokedJTIs, rt.RefreshTokenJTI)
	}
	return revokedJTIs, nil
}

// refreshTokenWriter is the one write RevokeRefreshTokens makes.
type refreshTokenWriter interface {
	UpdateRefreshToken(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
}

// markRefreshTokensRevoked revokes the given refresh tokens with the conditional write,
// MarkRefreshTokenAsRevoked, and returns the JTIs of the rows THIS call moved from live to revoked,
// never nil. A row read live that another transaction revoked and committed before this one's write
// reached it is not reported: the write matches no live row, on every engine, whatever snapshot
// the read answered. That is what lets a disconnect and a hinted sign-out answer from what their own
// transaction committed, so two overlapping calls never both report or audit one token (#135
// decision 2). RevokeRefreshTokens writes the row it read whole, so it would report that token
// again. A row read revoked already is skipped without a statement.
func markRefreshTokensRevoked(ctx context.Context, db refreshTokenMarker, tx *sql.Tx,
	tokens []*record.RefreshToken) ([]string, error) {

	revokedJTIs := make([]string, 0, len(tokens))
	for _, rt := range tokens {
		if rt.Revoked {
			continue
		}
		marked, err := db.MarkRefreshTokenAsRevoked(ctx, tx, rt.ID)
		if err != nil {
			return nil, err
		}
		if marked {
			rt.Revoked = true
			revokedJTIs = append(revokedJTIs, rt.RefreshTokenJTI)
		}
	}
	return revokedJTIs, nil
}

// refreshTokenMarker is the one write markRefreshTokensRevoked makes, so a port narrower than
// Database, EndClientPartTx's, can sweep with it.
type refreshTokenMarker interface {
	MarkRefreshTokenAsRevoked(ctx context.Context, tx *sql.Tx, refreshTokenID int64) (bool, error)
}

// familyRecorder is the one write recordFamilies makes, for the reason refreshTokenWriter is apart.
type familyRecorder interface {
	RecordRefreshTokenFamilyRevoked(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string, reason string) (bool, error)
}

// UserAuthStateResult reports what revoking a user's authentication state actually did. Its
// fields map one-to-one onto the audit payload of #106 decision 7, so a caller spreads the result
// rather than threading values separately, and a later field does not change every signature.
//
// The two slices are always non-nil, so a JSON audit payload carries [] rather than null.
type UserAuthStateResult struct {
	// TerminatedSessionIdentifiers lists the sessions deleted, excluding any preserved one.
	TerminatedSessionIdentifiers []string
	// RevokedRefreshTokenJTIs lists only the tokens this call transitioned, per
	// RevokeRefreshTokens. A token already revoked before the call is absent.
	RevokedRefreshTokenJTIs []string
	// PreservedSessionIdentifier is the session identifier the preservation exception was
	// applied to, or "" when the sweep was unconditional. It identifies the GRANT ORIGIN that
	// was exempted, and does not assert that a session row still existed: the background
	// worker reaps idle sessions while offline refresh tokens outlive them, so tokens can be
	// exempted with no session left to promote. Reading it as "a session survived" is wrong;
	// what it means is "these are the tokens the audit event does not list as revoked".
	// Never null.
	PreservedSessionIdentifier string
	// OldGeneration and NewGeneration bracket the increment. Both are reported because an
	// audit reader needs to know which generation was invalidated, not only the new one.
	OldGeneration int64
	NewGeneration int64
	// ForgottenRememberedBrowserCount is the number of remembered_browsers rows (active and stale
	// alike) physically deleted for the user in the committing transaction (#1170 decision 4).
	// Callers pass it to rememberedbrowser.LogOwnerForgotten after commit so a summary event is
	// emitted only when rows were actually removed. It is no part of EventRevokedUserAuthState.
	ForgottenRememberedBrowserCount int64
	// LogoutDeliveries is the logout tokens the revocation's LogoutNotice asked for, collected inside
	// its transaction before the sweep deleted the sessions and revoked the grants they are read
	// from; nil when there is nobody to tell. The caller hands it to the back-channel sender after
	// the commit, beside the audit events (#784). It is no part of the audit payload.
	LogoutDeliveries []backchannel.Delivery
}

// LogoutNotice is whom revoking a user's authentication state tells that their sessions ended, in
// one of #784 decision 3's two shapes. The zero value tells nobody.
type LogoutNotice struct {
	// Subject is the user's sub, which every logout token names. Empty tells nobody.
	Subject string
	// UserWide is an end of every session of the user with none kept: deleting or disabling the user,
	// a password reset, an administrator setting the password. Each app that was on any of the user's
	// stored sessions, valid or not, or holds one of the user's unrevoked, unexpired refresh tokens,
	// is sent one token naming sub alone, which asks it to end every session of the user
	// (Back-Channel Logout 1.0 section 2.4). An app that registered
	// backchannel_logout_session_required is instead sent a sub+sid token for each valid session it
	// was on, and nothing for a grant alone.
	//
	// Otherwise the end is session-specific, as the user's own password change is: each app on each
	// ended session that was still valid is sent a sub+sid token for it, and the kept session's apps
	// and the grants are told nothing (#784 decision 1).
	UserWide bool
	// Live judges whether an ended session was still valid when it ended; nil judges none valid.
	Live SessionLive
}

// live reports whether the notice judges session valid.
func (n LogoutNotice) live(session *record.UserSession) bool {
	return n.Live != nil && n.Live(session)
}

// RevokeUserAuthState invalidates every credential a user authenticated under before this
// call, by advancing their authentication generation and then sweeping the state that
// generation authorized (#106).
//
// The generation increment is the durable part and the sweep is the cleanup. A transaction
// around the sweep alone would not be a boundary: a refresh that validated before the sweep
// began inserts its replacement outside any transaction and would survive it. Advancing the
// generation is what invalidates that replacement too, because it inherits its parent's
// generation rather than the user's current one.
//
// exceptSid preserves one session and its refresh tokens, promoting them to the new
// generation so the caller's own session keeps working; empty revokes everything
// (decision 4). The caller owns the transaction, which is REQUIRED here rather than
// optional, because IncrementUserAuthStateGeneration cannot read back its own increment
// safely without one.
//
// notice says which apps are told that their sessions ended, and how; the deliveries are collected
// under each session's row before the sweep deletes it (see LogoutNotice).
func RevokeUserAuthState(ctx context.Context, db Database, tx *sql.Tx, userID int64, exceptSid string,
	notice LogoutNotice) (UserAuthStateResult, error) {
	result := UserAuthStateResult{
		TerminatedSessionIdentifiers: []string{},
		RevokedRefreshTokenJTIs:      []string{},
	}

	// A nil tx is rejected HERE rather than being left to the first data method that happens
	// to check. This function's contract is atomicity across an increment and a multi-table
	// sweep, so the transaction is a precondition of the whole operation, not an argument that
	// one nested call cares about. Checking at entry also keeps the unit tests honest: without
	// it they would pass nil and exercise a shape production never runs.
	if tx == nil {
		return result, errs.New("revoking a user's auth state requires a transaction: the increment and the sweep must not be separable")
	}

	// Increment first, then derive the old generation as new-1. Reading the stored value
	// beforehand looks more honest and is in fact racier: an ordinary SELECT is not a locking
	// read, so a concurrent revocation can commit between the read and the increment, and this
	// call would then report an old generation it did not actually move away from. Deriving it
	// is exact because the operation is defined as exactly +1, and new-1 is by construction
	// the generation THIS increment invalidated.
	//
	// An unknown user needs no separate lookup either: IncrementUserAuthStateGeneration
	// requires exactly one affected row and errors otherwise.
	newGeneration, err := db.IncrementUserAuthStateGeneration(ctx, tx, userID)
	if err != nil {
		return result, err
	}
	result.NewGeneration = newGeneration
	result.OldGeneration = newGeneration - 1

	// Purge the user's remembered browsers inside the same transaction, under the owner row lock
	// taken above and before any session or token work (#1170 decision 4). Generation checks remain
	// authoritative; immediate deletion prevents stale rows from being recounted later and ensures
	// a purge failure rolls the whole credential change and generation advance back.
	forgottenBrowsers, err := db.DeleteRememberedBrowsersByUserID(ctx, tx, userID)
	if err != nil {
		return result, err
	}
	result.ForgottenRememberedBrowserCount = forgottenBrowsers

	// THE SESSION ROWS BEFORE THE TOKEN SWEEP, so that this transaction and a termination of
	// one of these sessions, which deletes the session row as its first statement, serialize
	// on that row rather than each holding half of what the other wants and reaching the retry
	// (#139). The same holds against an authorization ceremony, which also takes the session
	// row before any grant.
	//
	// The two refresh-token reads below are unaffected by running after these deletes.
	// GetRefreshTokensByUserID unions a codes join with refresh_tokens.user_id and
	// GetRefreshTokensBySessionIdentifier joins refresh_tokens to codes; neither reads
	// user_sessions, and codes carries no foreign key to it.
	//
	// IncrementUserAuthStateGeneration stays above this because it is the durable half of the
	// operation: the codes carry auth_state_generation, so advancing it is what invalidates
	// them, and a sweep that ran first would leave a gap in which a code issued under the old
	// generation is still valid.
	sessions, err := db.GetUserSessionsByUserID(ctx, tx, userID)
	if err != nil {
		return result, err
	}

	// Ordered by id so several sessions are always taken in the same sequence. The query
	// carries no ORDER BY of its own, so two transactions of this shape could otherwise take
	// the same two rows in opposite orders and deadlock on nothing but the order the engine
	// returned them in (#139).
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })

	// The apps to tell, read before the deletions below cascade the sessions' apps away and before the
	// token sweep revokes the grants. Each session's row is taken in the same id order the deletions
	// would take it, so the order this transaction locks in is unchanged.
	if notice.Subject != "" {
		var deliveries []backchannel.Delivery
		if notice.UserWide {
			deliveries, err = userWideDeliveries(ctx, db, tx, userID, sessions, exceptSid, notice)
		} else {
			deliveries, err = endedSessionDeliveries(ctx, db, tx, sessions, exceptSid, notice)
		}
		if err != nil {
			return result, err
		}
		result.LogoutDeliveries = deliveries
	}

	preservedSessionFound := false
	for i := range sessions {
		session := sessions[i]
		if exceptSid != "" && session.SessionIdentifier == exceptSid {
			if promoteErr := db.PromoteUserSessionGeneration(ctx, tx, session.ID, newGeneration); promoteErr != nil {
				return result, promoteErr
			}
			preservedSessionFound = true
			continue
		}
		if deleteUserSessionErr := db.DeleteUserSession(ctx, tx, session.ID); deleteUserSessionErr != nil {
			return result, deleteUserSessionErr
		}
		result.TerminatedSessionIdentifiers = append(result.TerminatedSessionIdentifiers,
			session.SessionIdentifier)
	}

	// User-scoped, so it covers both linkage shapes: auth-code tokens through codes.user_id
	// and ROPC tokens through refresh_tokens.user_id.
	//
	// The session block sits above BOTH refresh-token reads, and the two reads sit together, so
	// the reasoning that follows about their relative order is untouched by it (#139).
	//
	// Deliberately queried BEFORE the preserved set below, though the benefit is
	// engine-dependent. Where each statement sees current committed rows (PostgreSQL and SQL
	// Server default to READ COMMITTED, and MySQL's GetRefreshTokensBySessionIdentifier is a FOR
	// UPDATE locking read), a child token committed by a refresh racing this sweep is absent here
	// so it is never swept, and present in the sid-scoped query below so it gets promoted; the
	// reverse order revokes the user's own newly issued token. This order does NOT by itself close
	// the race (a child committed outside this transaction's view keeps the old generation and is
	// rejected on next use; #131 serializes rotations on the user row).
	tokens, err := db.GetRefreshTokensByUserID(ctx, tx, userID)
	if err != nil {
		return result, err
	}

	// The preserved set must come from a SEPARATE, sid-scoped query and cannot be derived
	// from the user-scoped rows above. An offline refresh token's own session_identifier is
	// empty, and the sid its grant came from lives only on the joined codes row, which the
	// model does not expose. GetRefreshTokensBySessionIdentifier matches
	// codes.session_identifier, so it does return the preserved session's offline tokens.
	// Deriving the set from the user-scoped rows instead revokes exactly those, which is the
	// bug decision 4 exists to prevent.
	preservedIDs := make(map[int64]bool)
	promoteIDs := []int64{}
	if exceptSid != "" {
		result.PreservedSessionIdentifier = exceptSid
		preservedTokens, getRefreshTokensErr := db.GetRefreshTokensBySessionIdentifier(ctx, tx, exceptSid)
		if getRefreshTokensErr != nil {
			return result, getRefreshTokensErr
		}
		for _, rt := range preservedTokens {
			preservedIDs[rt.ID] = true
			// Promote from THIS query's rows, not from the intersection with the
			// user-scoped ones. A child committed between the two queries appears only
			// here, and promoting it is the whole point of querying in this order.
			promoteIDs = append(promoteIDs, rt.ID)
		}
	}

	toRevoke := make([]*record.RefreshToken, 0, len(tokens))
	for _, rt := range tokens {
		if preservedIDs[rt.ID] {
			continue
		}
		toRevoke = append(toRevoke, rt)
	}

	revokedJTIs, err := RevokeRefreshTokens(ctx, db, tx, toRevoke)
	if err != nil {
		return result, err
	}
	result.RevokedRefreshTokenJTIs = revokedJTIs

	// Promotion keeps the preserved session usable and its replay detection intact: every named
	// token of the preserved session — retired ones of any earlier generation included — moves
	// to the new generation, and PromoteRefreshTokenGenerations leaves revoked unchanged so a
	// carried-over retired token stays retired and still reaches replay handling (#106, #910).
	if err := db.PromoteRefreshTokenGenerations(ctx, tx, promoteIDs, newGeneration); err != nil {
		return result, err
	}

	// exceptSid was asked for but no session row matched. Legitimate rather than an error: the
	// background worker reaps idle sessions while offline refresh tokens outlive them, so the
	// caller's tokens are still exempted above with no session left to promote.
	//
	// PreservedSessionIdentifier still reports exceptSid in that case, because the exemption
	// WAS applied: tokens were withheld from the sweep, and a result claiming otherwise would
	// leave the audit record unable to explain why those JTIs are missing from the revoked
	// list. The field names the exempted grant origin, not a surviving session row.
	if exceptSid != "" && !preservedSessionFound {
		slog.WarnContext(ctx, "revocation exempted a grant origin whose session row no longer exists",
			"user_id", userID, "except_session_identifier", exceptSid)
	}

	return result, nil
}

// Reasons a revocation records. The first five are recorded on EventRevokedUserAuthState, one
// per credential site (#106 decision 7), the fourth naming the recovery command that holds the
// database credentials rather than a signed-in administrator (#498). ReasonClientBecamePublic
// and ReasonClientIdentifierChanged are recorded on EventRevokedClientGrants, one per cause of a
// client's revocation, and each is also the reason a family's revocation record carries when
// RevokeClientGrants wrote it for that cause (#245, #259, #710). ReasonClientDisconnected is the
// reason a family's revocation record carries when a disconnect's sweep wrote it, a consent
// withdrawal's included (#622, #135 decision 6; records written before #135 carry
// consent_withdrawn, and nothing reads the reason to decide anything),
// ReasonClientRevoked the one it carries when a client revoked the grant at /auth/revoke (#676),
// and ReasonSessionTerminated and ReasonAuthCodeReuse the ones it carries when a session's
// termination or the response to a reused authorization code wrote it (#676).
// ReasonClientSignedOut is the one it carries when a sign-out with a confirmed id_token_hint revoked
// the departing client's session-bound grants (#135 decision 9), and ReasonTwoFactorEnabled the one
// it carries when turning two-factor authentication on revoked the user's password-grant grants
// (#949 decision 5).
// Constants rather than inline strings so the sites cannot drift and a log consumer has
// something to match against, and one block so the next site's reason has one place to go.
// Every value is stored data: renaming a constant is free, changing its string is not.
//
// This is the list's only home. Another, constants.RevocationReasonEmailCollisionBackfill, was
// declared in core because the site emitting it was the startup pass that disabled the losers of
// an email case collision (#283), and core cannot import this package. #351 replaced that pass
// with migration 000047 and a pre-flight that refuses to migrate a colliding database instead of
// disabling an account, so nothing in core revokes anything any more.
const (
	ReasonPasswordReset           = "password_reset"
	ReasonPasswordChange          = "password_change"
	ReasonAdminPasswordSet        = "admin_password_set"
	ReasonRecoveryCommand         = "recovery_command"
	ReasonAccountDisabled         = "account_disabled"
	ReasonClientBecamePublic      = "client_became_public"
	ReasonClientIdentifierChanged = "client_identifier_changed"
	ReasonClientDisconnected      = "client_disconnected"
	ReasonClientRevoked           = "client_revoked"
	ReasonSessionTerminated       = "session_terminated"
	ReasonClientSignedOut         = "client_signed_out"
	ReasonAuthCodeReuse           = "auth_code_reuse"
	ReasonTwoFactorEnabled        = "two_factor_enabled"
)

// RevokeUserAuthStateTx runs a narrow credential write and the revocation sweep inside ONE
// transaction and commits it, returning the result for the caller to audit AFTER the commit.
//
// It exists so the five credential sites cannot each get the transaction discipline subtly
// wrong. Three properties are easy to lose when this is open-coded five times, and all three
// are what the tests assert:
//
//   - the credential write and the sweep are in the same transaction, so a user can never end
//     up with a new password while their old sessions survive, nor a bumped generation with an
//     unchanged password;
//   - any failure BEFORE the commit is rolled back atomically, via the helper's rollback;
//   - the audit event is the CALLER's job and happens after this returns successfully, because
//     AuditLogger.Log takes no transaction and a logged revocation that then rolled back would
//     be a false record (decision 5).
//
// On any error the returned result is the zero value rather than a partially populated one, so
// a caller that mistakenly audits on the error path cannot emit half-truthful lists.
//
// WHAT A COMMIT FAILURE DOES AND DOES NOT GUARANTEE. The helper's rollback covers failures
// before the commit only. `database/sql` gives no guarantee about a Commit that returns an
// error: the transaction is finished either way, and the error can mean the server committed
// and the client never learned of it, for instance a connection lost after the server's commit
// succeeded. A rollback afterwards cannot undo that. So the honest contract is:
//
//   - a reported commit failure returns 500 to the caller and emits NO success audit event;
//   - the durable outcome of that commit is INDETERMINATE, and may in fact have applied.
//
// A caller must therefore not read "500" as "nothing happened". The consequence is bounded: the
// user may be left revoked without an audit record of it, which is fail-closed on the security
// side and a gap on the forensic side. Closing that gap needs a transactional outbox or a
// distinct "commit outcome unknown" event, not a rollback, and neither is in scope for #106
// (decision 5, finding 36).
func RevokeUserAuthStateTx(ctx context.Context, db Database, userID int64, exceptSid string,
	notice LogoutNotice, write func(tx *sql.Tx) error) (UserAuthStateResult, error) {

	// The write and the sweep in one transaction opened through RunInTransaction, so a deadlock
	// reruns both together (#301). The body is safe to rerun: every write callback is a
	// compare-and-set or an idempotent column write, the sweep reads the sessions and tokens
	// afresh on each attempt, and result is whatever the attempt that committed produced.
	var result UserAuthStateResult
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		result = UserAuthStateResult{}
		if err := write(tx); err != nil {
			return err
		}

		var err error
		result, err = RevokeUserAuthState(ctx, db, tx, userID, exceptSid, notice)
		return err
	})
	if err != nil {
		return UserAuthStateResult{}, err
	}
	return result, nil
}

// UserWideDeliveries is the logout tokens a user-wide end of #784 decision 3 sends for the user
// userID, whose sub is subject, read on the end's own transaction before it deletes the user's
// sessions and grants: one sub-only token to each app that was on any of the user's stored sessions
// or holds one of the user's unrevoked, unexpired refresh tokens, and a sub+sid token for each
// session live judges valid to each app requiring sid (see LogoutNotice). It takes each session's
// row, in id order, as it reads that session's apps.
//
// It exists for an end that is not a revocation of the user's authentication state, the deletion of
// the user, whose cascade takes the sessions and grants it reads: every deletion of a user, the
// administrator's and the user's own, calls it inside the deletion's transaction, holding the user's
// row, before the deletion. A revocation collects the same through RevokeUserAuthState's notice.
func UserWideDeliveries(ctx context.Context, db Database, tx *sql.Tx, userID int64, subject string,
	live SessionLive) ([]backchannel.Delivery, error) {

	if subject == "" {
		return nil, nil
	}
	sessions, err := db.GetUserSessionsByUserID(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	return userWideDeliveries(ctx, db, tx, userID, sessions, "", LogoutNotice{Subject: subject, UserWide: true, Live: live})
}

// userWideDeliveries is UserWideDeliveries over the user's sessions, already read and in id order,
// leaving out exceptSid's.
func userWideDeliveries(ctx context.Context, db Database, tx *sql.Tx, userID int64, sessions []record.UserSession,
	exceptSid string, notice LogoutNotice) ([]backchannel.Delivery, error) {

	var deliveries []backchannel.Delivery
	// Each app told sub alone, by client id: once, whatever number of sessions and grants it has.
	subOnly := map[int64]record.Client{}

	for i := range sessions {
		session := &sessions[i]
		if exceptSid != "" && session.SessionIdentifier == exceptSid {
			continue
		}
		sessionClients, err := heldSessionClients(ctx, db, tx, session)
		if err != nil {
			return nil, err
		}
		for _, sessionClient := range sessionClients {
			client := sessionClient.Client
			if client.BackchannelLogoutURI == "" {
				continue
			}
			if !client.BackchannelLogoutSessionRequired {
				subOnly[client.ID] = client
				continue
			}
			// An app requiring sid is told of each session it was on that was still valid, and of
			// nothing else (#784 decisions 1 and 3).
			if notice.live(session) {
				if delivery, tells := backchannel.SessionClientDelivery(&client, session, notice.Subject); tells {
					deliveries = append(deliveries, delivery)
				}
			}
		}
	}

	// The apps holding a grant that still works, read before the sweep revokes it. A grant alone tells
	// an app requiring sid nothing, since no session of its ended.
	holderIDs, err := db.GetUsableRefreshTokenClientIDsByUserID(ctx, tx, userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	var unread []int64
	for _, clientID := range holderIDs {
		if _, read := subOnly[clientID]; !read {
			unread = append(unread, clientID)
		}
	}
	if len(unread) > 0 {
		holders, err := db.GetClientsByIDs(ctx, tx, unread)
		if err != nil {
			return nil, err
		}
		for _, client := range holders {
			if client.BackchannelLogoutURI != "" && !client.BackchannelLogoutSessionRequired {
				subOnly[client.ID] = client
			}
		}
	}

	clientIDs := make([]int64, 0, len(subOnly))
	for clientID := range subOnly {
		clientIDs = append(clientIDs, clientID)
	}
	sort.Slice(clientIDs, func(i, j int) bool { return clientIDs[i] < clientIDs[j] })
	for _, clientID := range clientIDs {
		client := subOnly[clientID]
		deliveries = append(deliveries, backchannel.Delivery{
			ClientID:         client.ID,
			ClientIdentifier: client.ClientIdentifier,
			URI:              client.BackchannelLogoutURI,
			IsPublic:         client.IsPublic,
			CreatedViaDCR:    client.CreatedViaDCR,
			UserID:           userID,
			Subject:          notice.Subject,
		})
	}
	return deliveries, nil
}

// endedSessionDeliveries is the logout tokens of a session-specific end: a sub+sid token to each app
// on each of sessions, but exceptSid's, that the notice judges still valid. It takes each such
// session's row, in the order given, which is id order, as it reads that session's apps.
func endedSessionDeliveries(ctx context.Context, db Database, tx *sql.Tx, sessions []record.UserSession,
	exceptSid string, notice LogoutNotice) ([]backchannel.Delivery, error) {

	var deliveries []backchannel.Delivery
	for i := range sessions {
		session := &sessions[i]
		if (exceptSid != "" && session.SessionIdentifier == exceptSid) || !notice.live(session) {
			continue
		}
		held, err := db.AcquireUserSessionRow(ctx, tx, session.SessionIdentifier)
		if err != nil {
			return nil, err
		}
		if !held {
			continue
		}
		sessionDeliveries, err := backchannel.SessionDeliveries(ctx, db, tx, session, notice.Subject)
		if err != nil {
			return nil, err
		}
		deliveries = append(deliveries, sessionDeliveries...)
	}
	return deliveries, nil
}

// heldSessionClients takes session's row and answers the apps it served, with their clients, or none
// when the row is already gone: another end took it, and told its apps.
func heldSessionClients(ctx context.Context, db Database, tx *sql.Tx, session *record.UserSession) ([]record.UserSessionClient, error) {
	held, err := db.AcquireUserSessionRow(ctx, tx, session.SessionIdentifier)
	if err != nil || !held {
		return nil, err
	}
	// As last committed: on MySQL an ordinary read answers the snapshot from before the row was
	// taken, without an app a sign-in added to the session meanwhile.
	return db.GetCommittedUserSessionClients(ctx, tx, session.ID)
}

// TerminationResult reports what terminating one session actually did. It carries exactly what
// the terminated_user_session audit payload needs beyond the caller's own inputs (#129
// decision 9); the user id, the session id and the session identifier stay out because the
// caller already holds the session row, and restating them here would let a result and its
// payload disagree.
type TerminationResult struct {
	// RevokedCodeCount is how many codes this call TRANSITIONED from live to revoked, not how
	// many the session has. A second termination of the same session reports 0, which is what
	// makes the audit event answer the only question an auditor asks of it, whether this action
	// revoked anything.
	RevokedCodeCount int64
	// RevokedRefreshTokenJTIs lists only the tokens this call transitioned, per
	// RevokeRefreshTokens. A token already revoked before the call is absent. Non-nil on the
	// success path, so a JSON audit payload carries [] rather than null.
	RevokedRefreshTokenJTIs []string
	// LogoutDeliveries is a logout token for each app on the session with a back-channel logout URI,
	// collected under the session's row before its deletion, when the caller said the session was
	// still live; nil otherwise. The caller hands it to the back-channel sender after the commit,
	// beside the audit events (#784 decisions 1 and 3). It is no part of any audit payload.
	LogoutDeliveries []backchannel.Delivery
}

// TerminateUserSessionTx ends one session as a security action: it writes the durable fact that
// the grants of that session are revoked, sweeps the tokens those grants issued, and deletes the
// session row, in ONE transaction it owns and commits (#129 decision 5).
//
// The writes, in the order this transaction issues them. #129 decision 5 put the code sweep
// first; #139 moved the deletion ahead of it, and the reason is the whole of step 1 below.
//
//  1. DeleteUserSession, FIRST because it is the statement that TAKES THE SESSION ROW, unless the
//     row was taken already by AcquireUserSessionRow (to read logout recipients when live, or
//     unconditionally in TerminateUserSessionWithHooksTx). An
//     authorization ceremony about to mint a code writes that same row before it inserts, so one
//     of the two transactions waits for the other: either this one waits and the code sweep below
//     then runs after the insert committed, so the new code is marked, or the ceremony waits and
//     its acquisition matches no rows, so it refuses and no code is written at all. Without this
//     statement leading, the two transactions touch no common row and nothing makes either wait,
//     and a code inserted after the sweep below and before this commit escapes both that sweep
//     and any compensating read, because such a read still sees the uncommitted-deleted session
//     (#139). The deletion is also what makes the effect immediate for session-bound tokens: they
//     stop validating once the row is gone.
//  2. RevokeCodesBySessionIdentifier marks every code issued through this session revoked. This
//     is the durable boundary for refresh grants: a refresh token can only descend from a code and
//     a rotated child inherits its parent's code_id, so marking the code rejects every present and
//     future descendant of the grant at the refresh grant — a child inserted after this commit is
//     born already rejected, because the fact predates its existence.
//  3. The sid-scoped refresh-token sweep. GetRefreshTokensBySessionIdentifier matches
//     codes.session_identifier through a join (a FOR UPDATE locking read on MySQL so it sees
//     tokens committed after an earlier ordinary read such as an administrative policy check fixed
//     InnoDB's snapshot), and that join is the ONLY thing that reaches an
//     offline grant's tokens, because an offline refresh token's own session_identifier is empty
//     and the sid its grant came from lives on the codes row. Filtering these rows by
//     rt.SessionIdentifier would therefore drop exactly the offline tokens decision 2 exists to
//     revoke. Before it flips a row, recordFamilies writes the revocation record of every family
//     the sweep read, for the reason RevokeClientGrants states (#259): a rotation that claimed its
//     parent before this transaction read the rows inserts its child after the read, so the sweep
//     never reaches the child. The revoked code refuses that child at the refresh grant, but the
//     access token the rotation minted names only its grant, and the access-token check reads the
//     family, not the code: the record is what ends that token at once (#676 decision 1).
//
// Neither sweep is affected by running after the deletion: RevokeCodesBySessionIdentifier keys on
// codes.session_identifier and the refresh sweep joins refresh_tokens to codes, so neither reads
// user_sessions, and codes carries no foreign key to it.
//
// Deleting the session row (step 1) and revoking the individual refresh-token rows at the end of
// step 3 are not the durable revocation boundary for offline grants: absence of a session row is
// never read as termination anywhere, because the background worker reaps idle and expired
// sessions routinely while an offline grant is designed to outlive that (decision 4). The durable
// facts written down positively are the revoked codes in step 2 (for refresh grants) and the
// family revocation records in step 3 (for grant access-token validation, #676 decision 1).
//
// It deliberately does NOT advance the user's authentication generation, and must not: that would
// invalidate every other device the user has, which is the opposite of what ending one session
// means and the whole reason #129 exists separately from #106.
//
// All of these steps share one transaction so the durable facts and the deletion cannot land
// separately. On any error the returned result is the zero value rather than a partially
// populated one: the code sweep can succeed and the transaction still roll back, and a caller
// auditing that count would record a revocation that never happened.
//
// The audit events are the CALLER's job, after this returns successfully, because AuditLogger.Log
// takes no transaction and a logged termination that then rolled back would be a false record
// (decision 9, following RevokeUserAuthStateTx).
//
// live is whether the session was still valid, within its idle timeout and maximum lifetime, when
// the caller decided to end it. Only then are its apps told (#784 decision 1): before write 1 the
// transaction takes the session's row (AcquireUserSessionRow) and reads the apps the session
// served, since the deletion takes their rows with it. A ceremony adding an app to the session takes
// that row first too, so the app is either read here or the ceremony finds the session gone. A row
// already gone, ended by someone else in the meantime, names no app: that end tells them. The user's
// subject, which never changes, is read before the transaction opens, so the transaction reads no
// users row while it holds a session's. The logout tokens are the CALLER's to send after the commit,
// as the audit events are.
//
// WHAT A COMMIT FAILURE DOES AND DOES NOT GUARANTEE is the contract RevokeUserAuthStateTx
// documents at length and this shares: the helper's rollback covers failures before the commit
// only, and `database/sql` promises nothing about a Commit that returns an error. So a 500 from a
// caller here must not be read as "nothing happened"; the durable outcome of a reported commit
// failure is indeterminate, and the bounded consequence is a termination with no audit record of
// it, which is fail-closed on the security side and a gap on the forensic side.
func TerminateUserSessionTx(ctx context.Context, db Database, userSession *record.UserSession, live bool) (TerminationResult, error) {
	return terminateUserSessionTx(ctx, db, userSession, live, false, TerminationHooks{})
}

// TerminationHooks are the optional transaction callbacks of TerminateUserSessionWithHooksTx.
// Each runs on every transaction attempt, including deadlock and unique-key retries, on that
// attempt's transaction. Returning an error rolls the attempt back and reports the zero result.
type TerminationHooks struct {
	// BeforeSessionLock runs first on the transaction, before AcquireUserSessionRow.
	BeforeSessionLock func(tx *sql.Tx) error
	// AfterSessionLock runs immediately after AcquireUserSessionRow — which
	// TerminateUserSessionWithHooksTx always takes, even without a subject or when the row is
	// already gone — and before reading logout recipients or deleting the session and sweeping
	// its grants.
	AfterSessionLock func(tx *sql.Tx) error
}

// TerminateUserSessionWithHooksTx is TerminateUserSessionTx with transaction hooks for callers
// that must serialize against a shared lock and re-check policy inside the same retrying
// transaction (#1135 decision 6). It reads the user's subject outside the transaction when live
// is true, runs hooks.BeforeSessionLock first on each attempt, always acquires the session row
// even when there is no subject so MySQL's REPEATABLE READ snapshot is not fixed before the
// session wait, then runs hooks.AfterSessionLock before reading logout recipients or performing
// any destructive work. Both entry points share one sweep implementation.
func TerminateUserSessionWithHooksTx(ctx context.Context, db Database, userSession *record.UserSession, live bool,
	hooks TerminationHooks) (TerminationResult, error) {
	return terminateUserSessionTx(ctx, db, userSession, live, true, hooks)
}

func terminateUserSessionTx(ctx context.Context, db Database, userSession *record.UserSession, live bool,
	alwaysAcquireSessionRow bool, hooks TerminationHooks) (TerminationResult, error) {
	// Both sweeps key on the session identifier and the delete keys on the id, so this takes the
	// loaded row rather than two loose values: from one row they cannot describe two different
	// sessions, and every call site already holds it: the two endpoints load it for their own
	// not-found and ownership checks, and /auth/completed is ending the session it arrived with.
	if userSession == nil {
		return TerminationResult{}, errs.New("terminating a user session requires the session to terminate")
	}

	// Refused at entry rather than three statements later. RevokeCodesBySessionIdentifier rejects
	// an empty identifier itself, so the outcome is the same either way, but reaching it means
	// opening a transaction first and surfacing a bad argument as a database failure.
	if userSession.SessionIdentifier == "" {
		return TerminationResult{}, errs.New("terminating a user session requires a session identifier")
	}

	subject := ""
	if live {
		user, err := db.GetUserByID(ctx, nil, userSession.UserID)
		if err != nil {
			return TerminationResult{}, err
		}
		// No user is a session whose user is being deleted, which takes its sessions with it.
		if user != nil {
			subject = user.Subject
		}
	}

	// Opened through RunInTransactionRetryingConflict, so a deadlock reruns the writes together
	// (#301), and so does a family record lost to a containment of the same family that overlaps
	// this transaction, as RevokeClientGrantsTx states. The body is safe to rerun: it captures
	// only the session it was handed, the immutable user subject read before the transaction, and
	// any TerminationHooks (which re-run on each attempt's transaction), the family records are
	// written or found already written, and the counts and deliveries it reports are the
	// committing attempt's.
	var result TerminationResult
	err := data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		result = TerminationResult{}

		if hooks.BeforeSessionLock != nil {
			if err := hooks.BeforeSessionLock(tx); err != nil {
				return err
			}
		}

		held := false
		if alwaysAcquireSessionRow || subject != "" {
			var err error
			held, err = db.AcquireUserSessionRow(ctx, tx, userSession.SessionIdentifier)
			if err != nil {
				return err
			}
		}

		if hooks.AfterSessionLock != nil {
			if err := hooks.AfterSessionLock(tx); err != nil {
				return err
			}
		}

		// The apps to tell, under the session's row and before the deletion below takes their rows.
		var deliveries []backchannel.Delivery
		if subject != "" && held {
			var err error
			deliveries, err = backchannel.SessionDeliveries(ctx, db, tx, userSession, subject)
			if err != nil {
				return err
			}
		}

		// Write 1 of the doc comment above, and the reason it comes before the sweeps: it takes the
		// session row, when the read above has not, which is what orders this transaction against
		// a ceremony minting a code for the session it is ending (#139).
		if err := db.DeleteUserSession(ctx, tx, userSession.ID); err != nil {
			return err
		}

		revokedCodeCount, err := db.RevokeCodesBySessionIdentifier(ctx, tx, userSession.SessionIdentifier)
		if err != nil {
			return err
		}

		tokens, err := db.GetRefreshTokensBySessionIdentifier(ctx, tx, userSession.SessionIdentifier)
		if err != nil {
			return err
		}

		err = recordFamilies(ctx, db, tx, tokens, ReasonSessionTerminated)
		if err != nil {
			return err
		}

		revokedJTIs, err := RevokeRefreshTokens(ctx, db, tx, tokens)
		if err != nil {
			return err
		}

		result = TerminationResult{
			RevokedCodeCount:        revokedCodeCount,
			RevokedRefreshTokenJTIs: revokedJTIs,
			LogoutDeliveries:        deliveries,
		}
		return nil
	})
	if err != nil {
		return TerminationResult{}, err
	}
	return result, nil
}

// ClientPartDatabase is what EndClientPartTx reads and writes: the session's row and its apps, and
// the departing app's session-bound grants it revokes (#135 decision 9).
type ClientPartDatabase interface {
	familyRecorder
	refreshTokenMarker

	AcquireUserSessionRow(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (bool, error)
	DeleteUserSession(ctx context.Context, tx *sql.Tx, userSessionID int64) error
	DeleteUserSessionClient(ctx context.Context, tx *sql.Tx, userSessionClientID int64) error
	GetCommittedUserSessionClients(ctx context.Context, tx *sql.Tx, userSessionID int64) ([]record.UserSessionClient, error)
	GetSessionBoundRefreshTokensBySessionIdentifierAndClientID(ctx context.Context, tx *sql.Tx, sessionIdentifier string,
		clientID int64) ([]*record.RefreshToken, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	RevokeUnusedCodesBySessionIdentifierAndClientID(ctx context.Context, tx *sql.Tx, sessionIdentifier string,
		clientID int64) (int64, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// ClientPartEnd reports what EndClientPartTx did.
type ClientPartEnd struct {
	// Session is the session sessionIdentifier named, as read before the transaction; nil when there
	// was none, which is nothing to end.
	Session *record.UserSession
	// Ended is the app's row on the session, with its client, read under the session's row and
	// deleted; nil when the app had no part in the session, or the session was ended meanwhile.
	Ended *record.UserSessionClient
	// SessionDeleted is true when that app was the session's last, so the session went with it.
	SessionDeleted bool
	// RevokedCodeCount is how many of the app's codes from the session not yet redeemed this call
	// TRANSITIONED from live to revoked (#135 decision 9).
	RevokedCodeCount int64
	// RevokedRefreshTokenJTIs lists the app's session-bound refresh tokens from the session this
	// call transitioned, per markRefreshTokensRevoked. Non-nil when the app's part ended, so a JSON audit
	// payload carries [] rather than null.
	RevokedRefreshTokenJTIs []string
}

// EndClientPartTx ends one app's part of a session, the teardown a confirmed id_token_hint earns at
// /auth/logout: the app's row on the session, and the session itself when that app was its last.
// Per-app rather than whole-session, because logging one app out must not stop the session-bound
// tokens of the other apps sharing the session (#129).
//
// Whether the app was the last is read under the session's row, with GetCommittedUserSessionClients,
// as every other end reads a session's apps. Issuance takes that row before it adds an app to the
// session, so an app a sign-in binds after the session was read, and before this takes its row, is
// seen here and keeps the session: its part did not end, and deleting the session would take its row
// with it untold. A session ended meanwhile is held by nothing: that end told its apps.
//
// In the same transaction, once the app's row is gone, it revokes the app's session-bound grants from
// the session (#135 decision 9): it marks the app's codes from the session not yet redeemed revoked,
// records the rotation family of each session-bound refresh token the app holds from the session
// under ReasonClientSignedOut, and revokes those tokens. It does so whether or not other apps share
// the session, so a client's sign-out no longer leaves its token working only while another client
// is on the session. Their access tokens are refused at once, since each names its grant and the
// family is recorded (#676 decision 1). The app's offline tokens, which Back-Channel Logout 1.0
// section 2.7 says "normally SHOULD NOT be" revoked, its grants from other sessions and every other
// app's grants are untouched. The sweep follows the session's row and its deletion, the order
// TerminateUserSessionTx writes in: a ceremony minting a code for the session takes that row first,
// so its code is either marked here or never written. A code already being exchanged when this
// commits may still yield its grant (#135 decision 11).
//
// The audit events and the app's logout token are the caller's, after the commit. On any error the
// result is the zero value, so a caller cannot audit a sign-out that rolled back.
func EndClientPartTx(ctx context.Context, db ClientPartDatabase, sessionIdentifier string,
	clientIdentifier string) (ClientPartEnd, error) {

	session, err := db.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
	if err != nil {
		return ClientPartEnd{}, err
	}
	if session == nil {
		return ClientPartEnd{}, nil
	}

	// Opened through RunInTransactionRetryingConflict, so a family record lost to a containment of
	// the same family that overlaps this transaction runs the body again, as RevokeClientGrantsTx
	// states. The body is safe to rerun: it reads what it ends afresh on each attempt and resets what
	// it reports, so the result is the committing attempt's.
	var ended *record.UserSessionClient
	sessionDeleted := false
	var revokedCodeCount int64
	var revokedJTIs []string
	err = data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		ended, sessionDeleted, revokedCodeCount, revokedJTIs = nil, false, 0, nil
		held, acquireErr := db.AcquireUserSessionRow(ctx, tx, sessionIdentifier)
		if acquireErr != nil {
			return acquireErr
		}
		if !held {
			return nil
		}
		sessionClients, readErr := db.GetCommittedUserSessionClients(ctx, tx, session.ID)
		if readErr != nil {
			return readErr
		}
		for i := range sessionClients {
			if sessionClients[i].Client.ClientIdentifier != clientIdentifier {
				continue
			}
			if deleteErr := db.DeleteUserSessionClient(ctx, tx, sessionClients[i].ID); deleteErr != nil {
				return deleteErr
			}
			if len(sessionClients) == 1 {
				if deleteErr := db.DeleteUserSession(ctx, tx, session.ID); deleteErr != nil {
					return deleteErr
				}
				sessionDeleted = true
			}
			found := sessionClients[i]

			var sweepErr error
			revokedCodeCount, revokedJTIs, sweepErr = revokeSignOutGrants(ctx, db, tx, sessionIdentifier, found.Client.ID)
			if sweepErr != nil {
				return sweepErr
			}
			ended = &found
			return nil
		}
		return nil
	})
	if err != nil {
		return ClientPartEnd{}, err
	}
	return ClientPartEnd{Session: session, Ended: ended, SessionDeleted: sessionDeleted,
		RevokedCodeCount: revokedCodeCount, RevokedRefreshTokenJTIs: revokedJTIs}, nil
}

// revokeSignOutGrants is EndClientPartTx's sweep of the client clientID's session-bound grants from
// the session sessionIdentifier, on the sign-out's transaction. The code mark comes first, as in
// every other sweep, and each family is recorded before its tokens are flipped (#259). It answers
// the codes it marked and the tokens it moved from live to revoked, never a nil list.
func revokeSignOutGrants(ctx context.Context, db ClientPartDatabase, tx *sql.Tx, sessionIdentifier string,
	clientID int64) (int64, []string, error) {

	revokedCodeCount, err := db.RevokeUnusedCodesBySessionIdentifierAndClientID(ctx, tx, sessionIdentifier, clientID)
	if err != nil {
		return 0, nil, err
	}
	tokens, err := db.GetSessionBoundRefreshTokensBySessionIdentifierAndClientID(ctx, tx, sessionIdentifier, clientID)
	if err != nil {
		return 0, nil, err
	}
	err = recordFamilies(ctx, db, tx, tokens, ReasonClientSignedOut)
	if err != nil {
		return 0, nil, err
	}
	revokedJTIs, err := markRefreshTokensRevoked(ctx, db, tx, tokens)
	if err != nil {
		return 0, nil, err
	}
	return revokedCodeCount, revokedJTIs, nil
}

// AuthCodeReuseResult reports what the response to a reused authorization code actually did. It
// carries what the auth_code_reuse_detected payload needs beyond the code the caller already holds.
type AuthCodeReuseResult struct {
	// RevokedRefreshTokenJTIs lists only the tokens this call transitioned, per
	// RevokeRefreshTokens. A token already revoked before the call is absent, and a duplicate
	// exchange that reads before the first refresh token is stored transitions none (#77, #949
	// decision 3). Non-nil on the success path, so a JSON audit payload carries [] rather than
	// null.
	RevokedRefreshTokenJTIs []string
}

// SessionLive reports whether a session was still valid, within its idle timeout and maximum
// lifetime, when an end took it: only then are its apps told (#784 decision 1). The caller builds it
// over its settings; nil says no session is live, which tells nobody.
type SessionLive func(session *record.UserSession) bool

// LiveUnder is the SessionLive of a session's two lifetimes under settings, judged at the moment
// it is asked: within the session's idle timeout and maximum lifetime, whatever max_age any client
// asked for. Nil settings judge no session live.
func LiveUnder(settings *record.Settings) SessionLive {
	return func(session *record.UserSession) bool {
		if session == nil || settings == nil {
			return false
		}
		idleTimeout, maxLifetime := settings.UserSessionLifetimes(session)
		return session.IsValid(time.Now().UTC(), idleTimeout, maxLifetime, nil)
	}
}

// RevokeOnAuthCodeReuse is the RFC 6749 sections 4.1.2 and 10.5 response to a reused authorization
// code, on the caller's transaction: it reads the refresh tokens descended from that code alone,
// records that grant's family revoked under ReasonAuthCodeReuse, and revokes those tokens (#949
// decisions 1, 2 and 7).
//
// It takes no session row, deletes no session and sends no back-channel logout token: only the
// grant the replayed code produced ends. Without the session row, this response and a termination
// of the same session can both read the family record absent and collide on its key; the caller's
// transaction boundary (RevokeOnAuthCodeReuseTx, through RunInTransactionRetryingConflict) answers
// that by running the loser again (#949 decision 7).
//
// The caller owns the transaction, which is REQUIRED so that recording the family and revoking its
// tokens commit or roll back together. RevokeOnAuthCodeReuseTx is the caller that opens one; this
// form exists so the data tier's ordering test can hold the transaction open across a termination's
// arrival and still run the statements that ship.
func RevokeOnAuthCodeReuse(ctx context.Context, db Database, tx *sql.Tx, code *record.Code) (AuthCodeReuseResult, error) {
	if tx == nil {
		return AuthCodeReuseResult{}, errs.New("the response to a reused authorization code requires a transaction: recording the family and revoking its tokens must not be separable")
	}
	if code == nil {
		return AuthCodeReuseResult{}, errs.New("the response to a reused authorization code requires the reused code")
	}

	refreshTokens, err := db.GetRefreshTokensByCodeID(ctx, tx, code.ID)
	if err != nil {
		return AuthCodeReuseResult{}, err
	}

	// A record for the family the sweep read, before it flips a row, for the reason
	// TerminateUserSessionTx states: a rotation of this family that claimed its parent before the
	// read inserts a child the sweep never reaches, and the access token it minted would otherwise
	// stay live under a grant this response ended (#676 decision 1). A duplicate exchange that reads
	// before the first refresh token is stored reads no committed token, so it records nothing and
	// revokes nothing (#949 decision 3).
	err = recordFamilies(ctx, db, tx, refreshTokens, ReasonAuthCodeReuse)
	if err != nil {
		return AuthCodeReuseResult{}, err
	}

	revokedJTIs, err := RevokeRefreshTokens(ctx, db, tx, refreshTokens)
	if err != nil {
		return AuthCodeReuseResult{}, err
	}

	return AuthCodeReuseResult{RevokedRefreshTokenJTIs: revokedJTIs}, nil
}

// RevokeOnAuthCodeReuseTx runs RevokeOnAuthCodeReuse in one transaction it opens and commits, so
// any failure rolls the whole response back rather than leaving partial state. The response to a
// replay must NOT look successful when revocation fails, so a caller answers an error with a 500.
//
// On any error the returned result is the zero value, for the reason TerminateUserSessionTx
// gives. The audit event is the CALLER's, through LogAuthCodeReuse after this returns, and that
// order is not optional: AuditLogger.Log writes on a nil transaction, and on SQLite the whole
// process shares the one connection this transaction holds, so an audit written inside it would
// wait on itself. A logged response that then rolled back would also be a false record.
func RevokeOnAuthCodeReuseTx(ctx context.Context, db Database, code *record.Code) (AuthCodeReuseResult, error) {
	// Refused before a transaction is opened, so a bad argument is not reported as a database
	// failure after a round trip.
	if code == nil {
		return AuthCodeReuseResult{}, errs.New("the response to a reused authorization code requires the reused code")
	}

	// Opened through RunInTransactionRetryingConflict, so a deadlock reruns the body (#301), and so
	// does a family record lost to an overlapping containment or session termination of the same
	// family (#949 decision 7), as RevokeClientGrantsTx states. It is safe to rerun: every read is
	// inside the closure, the family record is written or found already written, and result is
	// whatever the attempt that committed revoked.
	var result AuthCodeReuseResult
	err := data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		var err error
		result, err = RevokeOnAuthCodeReuse(ctx, db, tx, code)
		return err
	})
	if err != nil {
		return AuthCodeReuseResult{}, err
	}
	return result, nil
}

// DisconnectClientTx ends everything one user holds with one client, on every session and
// device: it deletes the stored consent when the caller asks, marks the unused codes that user
// holds with that client revoked, and sweeps the refresh tokens that user holds with that
// client, session-bound, offline and password-grant alike, in ONE transaction it opens and
// commits (#622, #135 decision 1). Withdrawing a consent is this operation for that consent's
// client, with the consent's deletion as deleteConsent; a disconnect of a client the user holds
// no consent with passes nil.
//
// Deleting the consent row alone leaves grants usable whenever refresh skips the consent
// check. Disconnecting revokes those grants too (#622).
//
// The four writes, in the order this transaction issues them:
//
//  1. deleteConsent, the caller's own deletion of the consent row, FIRST because it is the
//     write that decides. The sweep exists to enforce it, not the other way round, and a
//     caller must not be able to end up revoked without the withdrawal that asked for it
//     (RevokeUserAuthStateTx's write-then-sweep shape). It reports whether it deleted the
//     row, which another request may have deleted first.
//  2. RevokeUnusedCodesByUserIDAndClientID, before the sweep as RevokeClientGrants marks
//     its codes first. A code issued before the disconnect can still be redeemed for its
//     60 seconds, redemption consults no stored consent, and the grant it would start has
//     no refresh token yet for the sweep to reach. Marked, it is refused at redemption.
//     Used codes are left alone: their grants are the tokens the sweep revokes, and a
//     marked code would make the refresh arm answer those tokens with the
//     session-terminated description instead of "This refresh token has been revoked.".
//     That leaves one window open, narrower than the code's lifetime: a redemption that
//     claimed its code before this transaction and inserts its refresh token after it
//     commits, since the claim and the insert are two autocommit statements.
//  3. The family records, before the sweep for the reason RevokeClientGrants states (#259):
//     rotation claims its parent and inserts its child in two separate statements, so a
//     refresh that validated before this transaction began can insert a live child after
//     it commits. The family record is the fact that outlives the sweep: the validator
//     refuses a token whose family has one, and rotation re-checks it inside its own
//     transaction, so the child is refused at its next refresh or never inserted.
//  4. markRefreshTokensRevoked over the user-and-client-scoped rows, which flips what stands
//     now. Scoped by BOTH, because the disconnect ends one app's access, not what the
//     user holds with every other client and not the session they are signed in with.
//
// The consent the caller deletes and the refresh tokens the sweep reads must be what is
// committed when they are read, not what the transaction's first read saw: on MySQL that first
// read, of the client below, fixes the REPEATABLE READ snapshot every later ordinary read
// answers, and a grant or a consent committed in between would be left in place by a
// disconnect that reported success. So the caller reads the consent with
// GetConsentByUserIDAndClientIDForUpdate, and GetRefreshTokensByUserIDAndClientID is a locking
// read on MySQL; the code mark is an UPDATE, which reads current rows on every engine. The
// tokens are flipped by a conditional write, so a token an overlapping disconnect revoked first
// is not reported twice.
//
// It deliberately does NOT advance the user's authentication generation and does NOT
// touch any session: both are user-scoped, for the reason RevokeClientGrants states about
// its own sweep, and the user disconnecting one app is signed in with a session that may be
// serving every other app. The client's row on each session stays too, so the Sessions pages
// list it until that session ends. A later authorization to the same client succeeds: a
// disconnect is not a ban.
//
// It tells the client (#135 decision 3): before those writes the transaction reads the logout
// tokens disconnectDeliveries describes, live judging which of the user's sessions are still
// valid for a client that requires sid, and the result carries them when the call changed
// something. They are the CALLER's to send after the commit, as the audit events are; delivery
// is attempted and can fail.
//
// The access tokens those grants issued are refused at once, exactly as under
// RevokeClientGrants: each names its grant, and liveness.AccessToken, which the bearer guard
// and introspection share, refuses a grant whose family is recorded (#676 decision 1). An API
// that checks tokens by their signature alone accepts them until they expire.
//
// Opened through RunInTransactionRetryingConflict, so a deadlock reruns the body together
// (#301), and so does a family record lost to a containment of the same family that
// overlaps this transaction, as RevokeClientGrantsTx states: the second attempt reads the
// record the containment committed and leaves it as it is. The body is safe to rerun: the
// deletion of an already-deleted row matches nothing, the code mark rolls back with
// the attempt that made it and is made again by the next, the family records are written or
// found already written, the sweep reads its rows afresh on each attempt, and result is
// the committing attempt's.
//
// It returns what its own transaction changed, for the caller to answer from and to audit
// AFTER the commit (#135 decision 2): whether it deleted the consent, the codes it marked, the
// refresh tokens it moved from live to revoked and the families it newly recorded. A change
// another request committed first is not counted, so two overlapping calls never both report
// it, and a call whose result reports no change has nothing to audit. Its record is
// LogDisconnectedClient, beside and not instead of EventDeletedOwnUserConsent or
// EventDeletedUserConsent, which the caller writes only when the consent was deleted and whose
// payloads stay as they were. That is #129 decision 9's shape: TerminateUserSessionTx added
// EventTerminatedUserSession beside EventDeletedUserSession, one a lifecycle fact and one the
// security action. On any error the result is the zero value, so a caller cannot audit a
// rolled-back revocation.
func DisconnectClientTx(ctx context.Context, db Database, userID int64, clientID int64, live SessionLive,
	deleteConsent func(tx *sql.Tx) (bool, error)) (DisconnectResult, error) {
	return DisconnectClientWithHooksTx(ctx, db, userID, clientID, live, DisconnectHooks{
		DeleteConsent: deleteConsent,
	})
}

// DisconnectHooks are the optional transaction callbacks of DisconnectClientWithHooksTx.
// Each runs on every transaction attempt, including deadlock and unique-key retries, on that
// attempt's transaction. Returning an error rolls the attempt back and reports the zero result.
type DisconnectHooks struct {
	// BeforeDisconnect runs first on the transaction, before collecting logout recipients,
	// deleting any stored consent, or sweeping codes and refresh tokens, even when DeleteConsent
	// is nil.
	BeforeDisconnect func(tx *sql.Tx) error
	// DeleteConsent deletes the user's stored consent to the client after logout recipients are
	// read and before codes and refresh tokens are swept, reporting whether it deleted a row.
	// Nil skips consent deletion.
	DeleteConsent func(tx *sql.Tx) (bool, error)
}

// DisconnectClientWithHooksTx is DisconnectClientTx with an additional BeforeDisconnect hook for
// callers that must serialize against a shared lock and re-check policy inside the same retrying
// transaction before reading logout recipients or mutating anything (#1135 decision 6). Both entry
// points share this one sweep implementation.
func DisconnectClientWithHooksTx(ctx context.Context, db Database, userID int64, clientID int64, live SessionLive,
	hooks DisconnectHooks) (DisconnectResult, error) {

	var result DisconnectResult
	err := data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		result = DisconnectResult{}

		if hooks.BeforeDisconnect != nil {
			if err := hooks.BeforeDisconnect(tx); err != nil {
				return err
			}
		}

		// The logout tokens, read after any BeforeDisconnect lock and policy checks and before
		// consent and grant writes, so these reads do not run while this transaction holds
		// consent, code or refresh-token rows (see disconnectDeliveries).
		deliveries, err := disconnectDeliveries(ctx, db, tx, userID, clientID, live)
		if err != nil {
			return err
		}

		consentDeleted := false
		if hooks.DeleteConsent != nil {
			deleted, deleteErr := hooks.DeleteConsent(tx)
			if deleteErr != nil {
				return deleteErr
			}
			consentDeleted = deleted
		}

		revokedCodeCount, err := db.RevokeUnusedCodesByUserIDAndClientID(ctx, tx, userID, clientID)
		if err != nil {
			return err
		}

		tokens, err := db.GetRefreshTokensByUserIDAndClientID(ctx, tx, userID, clientID)
		if err != nil {
			return err
		}

		recordedFamilyCount, err := recordNewFamilies(ctx, db, tx, tokens, ReasonClientDisconnected)
		if err != nil {
			return err
		}

		revokedJTIs, err := markRefreshTokensRevoked(ctx, db, tx, tokens)
		if err != nil {
			return err
		}
		result = DisconnectResult{
			ConsentDeleted:          consentDeleted,
			RevokedCodeCount:        revokedCodeCount,
			RevokedRefreshTokenJTIs: revokedJTIs,
			RecordedFamilyCount:     recordedFamilyCount,
		}
		// A call that changed nothing had nothing to end, and tells nobody (#135 decision 2).
		if result.Changed() {
			result.LogoutDeliveries = deliveries
		}
		return nil
	})
	if err != nil {
		return DisconnectResult{}, err
	}
	return result, nil
}

// DisconnectResult reports what a disconnect's own transaction changed (#622, #135 decision 2).
// It is a type of its own rather than ClientGrantResult because its code count is of unused
// codes alone, one user's with one client, where ClientGrantResult's is of every code the client
// has, and because it also reports the consent and the families, which decide whether the call
// changed anything.
type DisconnectResult struct {
	// ConsentDeleted is whether this call deleted the stored consent: false when the caller
	// asked for no deletion, and when another request deleted the row first.
	ConsentDeleted bool
	// RevokedCodeCount is how many unused codes this call TRANSITIONED from live to revoked.
	RevokedCodeCount int64
	// RevokedRefreshTokenJTIs lists only the tokens this call transitioned, per
	// markRefreshTokensRevoked. A token already revoked before the call, or revoked by an
	// overlapping call that committed first, is absent. Non-nil on the success path, so a JSON
	// audit payload carries [] rather than null.
	RevokedRefreshTokenJTIs []string
	// RecordedFamilyCount is how many rotation families this call newly recorded revoked. A
	// family whose members were all revoked already and that had no record yet counts: the record
	// is what refuses a child that a rotation in flight inserts after the commit (#259).
	RecordedFamilyCount int
	// LogoutDeliveries is the logout tokens that tell the client, collected inside the transaction
	// (#135 decision 3, see disconnectDeliveries); nil when there is nobody to tell, and when the
	// call changed nothing. The caller hands it to the back-channel sender after the commit, beside
	// the audit events. It is no part of the audit payload and does not decide Changed.
	LogoutDeliveries []backchannel.Delivery
}

// disconnectDeliveries is the logout tokens a disconnect of the client clientID from the user
// userID sends, read on the disconnect's own transaction (#135 decision 3). A client with a
// back-channel logout URI is sent one token naming the user alone, which asks it to end every
// session it has for the user (Back-Channel Logout 1.0 section 2.4). A client that registered
// backchannel_logout_session_required is instead sent a sub+sid token for each of the user's
// sessions it is on that live judges still valid, and nothing when it is on none: the rule of a
// user-wide end (LogoutNotice), narrowed to one client. A client without a URI, a client or a
// user already gone, is sent nothing. nil live judges no session valid.
//
// It runs after any BeforeDisconnect lock and policy reads and before consent and grant writes,
// and takes no session row: the sessions and their apps stay as they are, so there is nothing to
// hold them for. Keeping these ordinary reads ahead of the consent, code and refresh-token writes
// preserves session-before-token ordering: on SQL Server a read of a session row held by a
// termination, made after the sweep, would wait for the termination while the termination waits
// for the refresh tokens the sweep holds. (An administrative disconnect already holds the
// administrators' row from BeforeDisconnect, which an administrative termination also takes
// first.) A sign-in that adds the client to a session meanwhile is a grant the sweep may not reach
// either, the code exchange already under way of decision 11.
func disconnectDeliveries(ctx context.Context, db Database, tx *sql.Tx, userID int64, clientID int64,
	live SessionLive) ([]backchannel.Delivery, error) {

	clients, err := db.GetClientsByIDs(ctx, tx, []int64{clientID})
	if err != nil {
		return nil, err
	}
	if len(clients) == 0 || clients[0].BackchannelLogoutURI == "" {
		return nil, nil
	}
	client := &clients[0]

	// The user's sub, which every logout token names. A user being deleted tells their apps itself.
	user, err := db.GetUserByID(ctx, tx, userID)
	if err != nil || user == nil {
		return nil, err
	}

	if !client.BackchannelLogoutSessionRequired {
		return []backchannel.Delivery{{
			ClientID:         client.ID,
			ClientIdentifier: client.ClientIdentifier,
			URI:              client.BackchannelLogoutURI,
			IsPublic:         client.IsPublic,
			CreatedViaDCR:    client.CreatedViaDCR,
			UserID:           userID,
			Subject:          user.Subject,
		}}, nil
	}

	if live == nil {
		return nil, nil
	}
	sessions, err := db.GetUserSessionsByUserID(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	liveSessionIDs := make([]int64, 0, len(sessions))
	for i := range sessions {
		if live(&sessions[i]) {
			liveSessionIDs = append(liveSessionIDs, sessions[i].ID)
		}
	}
	if len(liveSessionIDs) == 0 {
		return nil, nil
	}
	sessionClients, err := db.GetUserSessionClientsByUserSessionIDs(ctx, tx, liveSessionIDs)
	if err != nil {
		return nil, err
	}
	onSession := map[int64]bool{}
	for _, sessionClient := range sessionClients {
		if sessionClient.ClientID == clientID {
			onSession[sessionClient.UserSessionID] = true
		}
	}

	var deliveries []backchannel.Delivery
	for i := range sessions {
		session := &sessions[i]
		if !onSession[session.ID] {
			continue
		}
		if delivery, tells := backchannel.SessionClientDelivery(client, session, user.Subject); tells {
			deliveries = append(deliveries, delivery)
		}
	}
	return deliveries, nil
}

// Changed reports whether the disconnect's transaction changed anything: deleted the consent,
// marked a code, revoked a refresh token or recorded a family. A call that changed nothing had
// nothing to end, and its caller answers 404 and writes no audit entry (#135 decision 2).
func (r DisconnectResult) Changed() bool {
	return r.ConsentDeleted || r.RevokedCodeCount > 0 || len(r.RevokedRefreshTokenJTIs) > 0 ||
		r.RecordedFamilyCount > 0
}

// ClientGrantResult reports what revoking one client's grants actually did. It is
// TerminationResult's two fields under a name that does not assert a session ended, and that
// distinction is the whole reason it is a separate type (#245 decision 16): flipping a client to
// public revokes the client's grants and deliberately leaves every session alone, so a result
// carrying UserAuthStateResult's terminated-sessions, preserved-session and generation fields would
// have three fields that can never fill, and an audit payload built from it would imply an action
// this one does not take.
type ClientGrantResult struct {
	// RevokedCodeCount is how many codes this call TRANSITIONED from live to revoked, not how
	// many the client has. A second flip of the same client reports 0, which is what makes the
	// audit event answer the only question an auditor asks of it, whether this action revoked
	// anything.
	RevokedCodeCount int64
	// RevokedRefreshTokenJTIs lists only the tokens this call transitioned, per
	// RevokeRefreshTokens. A token already revoked before the call is absent. Non-nil on the
	// success path, so a JSON audit payload carries [] rather than null.
	RevokedRefreshTokenJTIs []string
}

// RevokeClientGrants cuts off every grant one client holds: it writes the durable fact that the
// client's authorization codes are revoked, then sweeps the refresh tokens those codes and the
// client's ROPC grants issued (#245 decision 16). reason is its caller's, the cause the families it
// records carry and the audit event names.
//
// It has two callers. The confidential-to-public flip revokes, under ReasonClientBecamePublic, when
// the change REMOVES the requirement for the client to authenticate, not when it adds or replaces
// one: public to confidential closes a window rather than opening one, and rotating a confidential
// client's secret leaves the requirement in place; either would sign real users out to protect
// against nothing. A change of the client's identifier revokes, under ReasonClientIdentifierChanged,
// because a refresh token names its client by row, so a grant refreshed after a rename would get an
// ID token whose aud is not the one its sign-in got (OpenID Connect Core 1.0 section 12.2, #710
// decision 5).
//
// The two writes, in this order:
//
//  1. RevokeCodesByClientID marks every not-yet-revoked code of the client revoked. This is the
//     write that SURVIVES, and the only one that is a boundary. A sweep on its own is
//     point-in-time: rotation claims the presented token and inserts its replacement in two
//     separate autocommit operations, so a refresh that validated before this transaction began
//     can insert a live child AFTER it commits. A rotated child inherits its parent's code_id, so
//     marking the code rejects every present and future descendant at the refresh arm's
//     revoked-code check, and that child is born already rejected because the fact predates its
//     existence.
//  2. The client-scoped refresh-token sweep. Still owed rather than redundant, for two reasons:
//     GetRefreshTokensByClientID reaches the ROPC linkage shape, which has no code for step 1 to
//     mark, and it is what gives the audit event actual JTIs rather than a count.
//
// It deliberately does NOT advance any user's authentication generation and does NOT delete any
// session. Both are user-scoped: deleting the sessions of everyone who ever used this client would
// sign each of them out of every OTHER client they hold, which is the collateral damage a
// client-scoped action exists to avoid. The access tokens the client's grants issued are refused
// at once by liveness.AccessToken, which the bearer guard and introspection share, since each names
// its grant and the grant's family is recorded below (#676 decision 1). Its client credentials
// tokens have no grant for this sweep to record, though liveness.AccessToken still refuses them
// after both callers' changes (FlowDisabled when the client becomes public, and ClientNotFound when
// its identifier changes). An API that checks tokens by their signature alone accepts them until
// they expire.
//
// No compensating "revoke a code that landed after the sweep" pass exists or is owed, and that is
// deliberate rather than an omission. A code inserted after this commits belongs to a client that
// is public NOW, so either it carries no challenge and the redemption rule refuses it, or it
// carries one and is a legitimate new grant under the new rules. Fail-closed either way.
//
// The caller owns the transaction, which is REQUIRED here rather than optional, for the reason
// RevokeUserAuthState states about its own: the contract is atomicity across a marker and a
// multi-row sweep, so the transaction is a precondition of the whole operation rather than an
// argument one nested call happens to care about.
func RevokeClientGrants(ctx context.Context, db Database, tx *sql.Tx, clientID int64, reason string) (ClientGrantResult, error) {
	result := ClientGrantResult{RevokedRefreshTokenJTIs: []string{}}

	if tx == nil {
		return result, errs.New("revoking a client's grants requires a transaction: the code marker and the sweep must not be separable")
	}

	revokedCodeCount, err := db.RevokeCodesByClientID(ctx, tx, clientID)
	if err != nil {
		return ClientGrantResult{}, err
	}

	tokens, err := db.GetRefreshTokensByClientID(ctx, tx, clientID)
	if err != nil {
		return ClientGrantResult{}, err
	}

	// A record for every family the client holds a token of, live or not, written before the
	// sweep and in the same transaction. The sweep below reaches only the rows that exist now, and
	// a rotation that claimed its parent and has not inserted its child has no live row to reach:
	// that child then commits live into a family the operator believes is revoked (#259). The record
	// outlives the sweep, the validator refuses a token whose family has one, and the rotation checks
	// it again inside its own transaction, so the child is refused at the next refresh or never
	// inserted. A revoked member counts too: its sibling may be the one mid-rotation.
	err = recordFamilies(ctx, db, tx, tokens, reason)
	if err != nil {
		return ClientGrantResult{}, err
	}

	revokedJTIs, err := RevokeRefreshTokens(ctx, db, tx, tokens)
	if err != nil {
		return ClientGrantResult{}, err
	}

	return ClientGrantResult{
		RevokedCodeCount:        revokedCodeCount,
		RevokedRefreshTokenJTIs: revokedJTIs,
	}, nil
}

// recordFamilies writes the revocation record of every distinct rotation family among the
// given refresh tokens, each once, under the reason this sweep revokes them for. A token
// with no family identifier carries no family to record: no issuer writes one, and
// RecordRefreshTokenFamilyRevoked refuses an empty jti as a caller bug.
func recordFamilies(ctx context.Context, db familyRecorder, tx *sql.Tx, tokens []*record.RefreshToken, reason string) error {
	_, err := recordNewFamilies(ctx, db, tx, tokens, reason)
	return err
}

// recordNewFamilies is recordFamilies reporting how many of the records THIS call wrote, as
// RecordRefreshTokenFamilyRevoked reports each: a family already recorded, by an earlier
// revocation or by a containment that committed first, is not counted.
func recordNewFamilies(ctx context.Context, db familyRecorder, tx *sql.Tx, tokens []*record.RefreshToken,
	reason string) (int, error) {

	recorded := 0
	seen := make(map[string]struct{}, len(tokens))
	for _, rt := range tokens {
		jti := rt.FirstRefreshTokenJTI
		if jti == "" {
			continue
		}
		if _, done := seen[jti]; done {
			continue
		}
		seen[jti] = struct{}{}
		wrote, err := db.RecordRefreshTokenFamilyRevoked(ctx, tx, jti, reason)
		if err != nil {
			return 0, err
		}
		if wrote {
			recorded++
		}
	}
	return recorded, nil
}

// RevokeClientGrantsTx runs a narrow client write and RevokeClientGrants inside ONE transaction
// and commits it, returning the result for the caller to audit AFTER the commit. It is
// RevokeUserAuthStateTx's shape applied to a client-scoped action, and it exists for the same
// reason: the transaction discipline is written once, here, rather than open-coded at the call
// site.
//
// The properties it owns, and what each one prevents:
//
//   - the client write and the revocation are in the same transaction, so a client can never end
//     up public with its secret deleted while the grants that secret was protecting survive, nor
//     renamed while the grants issued under its earlier identifier survive;
//   - the write DECIDES, inside that transaction, whether the grants must go, and reports it in
//     its bool return. Classifying outside cannot establish the guarantee above: a caller
//     comparing against a client it loaded before the transaction opened is comparing against a
//     row another request may already have changed, and a write that turns out to remove the
//     authentication requirement would then commit with the grants left alive (#245, final review
//     finding 1). Nothing else may decide this, which is why the signal is a return value here
//     rather than an argument the caller computes;
//   - any failure BEFORE the commit is rolled back atomically, via the helper's rollback;
//   - the audit event is the CALLER's job and happens after this returns successfully, because
//     AuditLogger.Log takes no transaction and a logged revocation that then rolled back would be
//     a false record (#106 decision 5).
//
// A write reporting false commits on its own and revokes nothing, so the same discipline covers
// the save that turns out not to be a transition. The caller can tell the two apart by what its
// own write function observed, and must only audit a revocation when it reported true.
//
// On any error the returned result is the zero value rather than a partially populated one, so a
// caller that mistakenly audits on the error path cannot emit half-truthful lists.
//
// WHAT A COMMIT FAILURE DOES AND DOES NOT GUARANTEE is the contract RevokeUserAuthStateTx
// documents at length and this shares: the helper's rollback covers failures before the commit
// only, and `database/sql` promises nothing about a Commit that returns an error. So a 500 from a
// caller here must not be read as "nothing happened"; the durable outcome of a reported commit
// failure is indeterminate, and the bounded consequence is a client left flipped and revoked with
// no audit record of it, which is fail-closed on the security side and a gap on the forensic side.
func RevokeClientGrantsTx(ctx context.Context, db Database, clientID int64, reason string,
	write func(tx *sql.Tx) (bool, error)) (ClientGrantResult, error) {

	// The write and the conditional sweep in one transaction opened through RunInTransaction, so
	// a deadlock reruns both together (#301). Safe to rerun: each caller's write is a
	// compare-and-set, SetClientPublic or SetClientIdentifier, beside writes of fixed values, its
	// answer is asked again on every attempt, and result is the committing attempt's.
	//
	// A family's record is written by a read-then-insert, so a containment of the same family that
	// overlaps this transaction can win the key first. The helper reruns the body once, which then
	// reads the record the containment committed and leaves it as it is.
	var result ClientGrantResult
	err := data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		revoke, err := write(tx)
		if err != nil {
			return err
		}

		result = ClientGrantResult{RevokedRefreshTokenJTIs: []string{}}
		if revoke {
			result, err = RevokeClientGrants(ctx, db, tx, clientID, reason)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return ClientGrantResult{}, err
	}
	return result, nil
}

// GrantRevocationResult reports what a client's revocation of one grant actually did (#676).
type GrantRevocationResult struct {
	// RevokedRefreshTokenJTIs lists only the members this call transitioned, per
	// RevokeRefreshTokens. A member already revoked before the call, by a rotation or an earlier
	// revocation, is absent. Non-nil on the success path, so a JSON audit payload carries [] rather
	// than null.
	RevokedRefreshTokenJTIs []string
}

// RevokeGrantTx ends one grant at its client's request, the revocation endpoint's operation (RFC
// 7009, #676 decision 1): it records the grant's refresh token family revoked under
// ReasonClientRevoked and revokes every member of it, in ONE transaction it opens and commits. The
// grant is named by its family's identifier, the first refresh token's jti, which a refresh token's
// row carries and an access token names as grant_id.
//
// The two writes, in this order:
//
//  1. RecordRefreshTokenFamilyRevoked, first for the reason RevokeClientGrants states (#259): a
//     rotation claims its parent and inserts its child in separate statements, so a refresh that
//     validated before this transaction can insert a live child after it commits. The record
//     outlives the sweep, and the refresh validator and the rotation's own transaction refuse a
//     token of a recorded family, so that child is refused at its next refresh or never inserted. It
//     is also what ends the grant's access tokens: the access-token check refuses a grant_id whose
//     family is recorded. A family another path recorded first keeps its reason.
//  2. The family's members, read afresh and swept, which flips what stands now and gives the audit
//     record the jtis it moved.
//
// It ends the grant and nothing else: no session, no generation, no other grant of the user or the
// client, since the client asked to be done with this one grant (decision 12).
//
// Opened through RunInTransactionRetryingConflict, so a deadlock reruns the body, and so does a
// family record lost to a containment of the same family that overlaps this transaction, as
// RevokeClientGrantsTx states. The body is safe to rerun: the record is written or found already
// written, the members are read afresh on each attempt, and result is the committing attempt's.
//
// The audit event is the CALLER's, through LogRevokedGrant after this returns. On any error the
// result is the zero value, so a caller cannot audit a rolled-back revocation, and the commit
// contract RevokeUserAuthStateTx documents holds: a reported commit failure's outcome is
// indeterminate, and the caller answers it as a fault, never as a revocation.
func RevokeGrantTx(ctx context.Context, db Database, grantID string) (GrantRevocationResult, error) {
	// Refused before a transaction is opened, so a caller bug is not reported as a database failure
	// after a round trip.
	if grantID == "" {
		return GrantRevocationResult{}, errs.New("revoking a grant requires its family identifier")
	}

	var result GrantRevocationResult
	err := data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		if _, err := db.RecordRefreshTokenFamilyRevoked(ctx, tx, grantID, ReasonClientRevoked); err != nil {
			return err
		}

		members, err := db.GetRefreshTokensByFirstRefreshTokenJTI(ctx, tx, grantID)
		if err != nil {
			return err
		}

		revokedJTIs, err := RevokeRefreshTokens(ctx, db, tx, members)
		if err != nil {
			return err
		}
		result = GrantRevocationResult{RevokedRefreshTokenJTIs: revokedJTIs}
		return nil
	})
	if err != nil {
		return GrantRevocationResult{}, err
	}
	return result, nil
}

// PasswordGrantDatabase is what RevokePasswordGrants reads and writes: the user's password-grant
// refresh tokens across every client, each family's revocation record, and the conditional revoke
// write. Exported so level-2 credential packages (such as otpcredential.Database) can embed it
// (#949 decision 5, #1109 decision 7).
type PasswordGrantDatabase interface {
	familyRecorder
	refreshTokenMarker

	GetPasswordGrantRefreshTokensByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]*record.RefreshToken, error)
}

// PasswordGrantTxDatabase is what RevokePasswordGrantsTx needs: the transaction runner and
// PasswordGrantDatabase's sweep reads and writes (#949 decision 5, #1109 decision 7).
type PasswordGrantTxDatabase interface {
	PasswordGrantDatabase

	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// RevokePasswordGrantsTx runs a level-2 credential enrollment write and, when write reports that
// enrollment landed, revokes every live password-grant refresh token the user holds across all
// clients under reason in one conflict-retrying transaction (#949 decision 5, #1109 decision 7).
//
// Every level-2 credential enrollment enters through this helper (with ReasonTwoFactorEnabled), so
// no enrollment site can forget the conflict-retrying transaction boundary, the sweep across
// clients, or the zero-result rollback contract:
//
//   - opened through data.RunInTransactionRetryingConflict, so a family record lost to an
//     overlapping revocation (such as /auth/revoke or a disconnect) reruns write and the sweep
//     together cleanly, leaving the earlier revocation's reason and time untouched;
//   - when write returns (false, nil), nothing is revoked and the zero PasswordGrantResult is
//     returned;
//   - when afterRevoke is non-nil and enrollment landed, it runs on the same transaction after
//     RevokePasswordGrants succeeds (for example, to read back the locked user row for an
//     account notice);
//   - on any error before or at commit, the zero PasswordGrantResult is returned so the caller
//     cannot audit a rolled-back or indeterminate revocation.
//
// Browser sign-in grants are untouched and no back-channel logout token is sent. Removing a
// level-2 credential later never revives grants revoked here.
func RevokePasswordGrantsTx(ctx context.Context, db PasswordGrantTxDatabase, userID int64,
	reason string, write func(tx *sql.Tx) (bool, error),
	afterRevoke func(tx *sql.Tx) error) (PasswordGrantResult, error) {

	if write == nil {
		return PasswordGrantResult{}, errs.New("revoking password grants transactionally requires an enrollment write")
	}

	var result PasswordGrantResult
	err := data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		result = PasswordGrantResult{}
		revoke, err := write(tx)
		if err != nil {
			return err
		}
		if !revoke {
			return nil
		}
		revoked, err := RevokePasswordGrants(ctx, db, tx, userID, reason)
		if err != nil {
			return err
		}
		if afterRevoke != nil {
			if err := afterRevoke(tx); err != nil {
				return err
			}
		}
		result = revoked
		return nil
	})
	if err != nil {
		return PasswordGrantResult{}, err
	}
	return result, nil
}

// PasswordGrantResult reports what revoking a user's password-grant grants actually did (#949
// decision 5).
type PasswordGrantResult struct {
	// RevokedRefreshTokenJTIs lists only the tokens that were live immediately before this call
	// and that this call moved to revoked. A token already marked revoked, a token revoked by an
	// overlapping revocation that committed first, an unmarked child row in a family already
	// recorded revoked earlier, and an already-expired unswept token are all absent. Non-nil on
	// the success path, so a JSON audit payload carries [] rather than null.
	RevokedRefreshTokenJTIs []string
}

// RevokePasswordGrants revokes every live password-grant refresh token the user holds, at every
// client, and records their rotation families revoked under reason, on the caller's transaction
// (#949 decision 5). Browser sign-in tokens (descended from an authorization code) are untouched,
// and no back-channel logout token is sent because no session ends.
//
// The caller owns the transaction, which is REQUIRED so that recording the families and revoking
// their tokens commit or roll back with the caller's own write (enrolling a level-2 credential).
// Level-2 enrollment callers enter through RevokePasswordGrantsTx, which opens its transaction
// through data.RunInTransactionRetryingConflict so a family record lost to an overlapping
// revocation runs the whole transaction again (#1109 decision 7).
//
// A family already recorded revoked, by /auth/revoke for one, keeps its first reason and time.
// Any unmarked row in such a family, or any expired unswept row, is still marked revoked in
// storage while being excluded from RevokedRefreshTokenJTIs so the audit entry names only tokens
// that were actually live before this call.
func RevokePasswordGrants(ctx context.Context, db PasswordGrantDatabase, tx *sql.Tx, userID int64,
	reason string) (PasswordGrantResult, error) {

	if tx == nil {
		return PasswordGrantResult{}, errs.New("revoking a user's password grants requires a transaction: recording the families and revoking their tokens must not be separable")
	}

	now := time.Now().UTC()

	tokens, err := db.GetPasswordGrantRefreshTokensByUserID(ctx, tx, userID)
	if err != nil {
		return PasswordGrantResult{}, err
	}

	// Record each family before flipping its tokens, as every other grant revocation does (#259,
	// #676 decision 1): liveness.AccessToken refuses the grant's access tokens at once at the auth
	// server's own endpoints and at introspection. Track which families this call newly recorded
	// so an unmarked child row in a family already recorded revoked earlier is still marked
	// revoked without being attributed to two-factor enrolment (#949 decision 5).
	newlyRecordedFamilies := make(map[string]bool, len(tokens))
	for _, rt := range tokens {
		jti := rt.FirstRefreshTokenJTI
		if jti == "" {
			continue
		}
		if _, seen := newlyRecordedFamilies[jti]; seen {
			continue
		}
		wrote, err := db.RecordRefreshTokenFamilyRevoked(ctx, tx, jti, reason)
		if err != nil {
			return PasswordGrantResult{}, err
		}
		newlyRecordedFamilies[jti] = wrote
	}

	revokedJTIs := make([]string, 0, len(tokens))
	for _, rt := range tokens {
		if rt.Revoked {
			continue
		}
		marked, err := db.MarkRefreshTokenAsRevoked(ctx, tx, rt.ID)
		if err != nil {
			return PasswordGrantResult{}, err
		}
		if !marked {
			continue
		}
		rt.Revoked = true
		if rt.FirstRefreshTokenJTI != "" && !newlyRecordedFamilies[rt.FirstRefreshTokenJTI] {
			continue
		}
		if passwordGrantRefreshTokenExpired(rt, now) {
			continue
		}
		revokedJTIs = append(revokedJTIs, rt.RefreshTokenJTI)
	}

	return PasswordGrantResult{RevokedRefreshTokenJTIs: revokedJTIs}, nil
}

// passwordGrantRefreshTokenExpired reports whether a stored password-grant refresh token is past
// its idle timeout (expires_at) or absolute cap (max_lifetime) at now. A NULL timestamp is not
// treated as expired, matching DeleteExpiredRefreshTokens for legacy rows without expiry columns.
func passwordGrantRefreshTokenExpired(rt *record.RefreshToken, now time.Time) bool {
	if rt.ExpiresAt.Valid && !rt.ExpiresAt.Time.After(now) {
		return true
	}
	if rt.MaxLifetime.Valid && !rt.MaxLifetime.Time.After(now) {
		return true
	}
	return false
}

// LogRevokedPasswordGrants emits EventRevokedPasswordGrants, the security record of password-grant
// grants revoked when a user turned two-factor authentication on (#949 decision 5). One function
// beside the other Log* helpers so both enrolment sites write one payload shape.
//
// Call this only after the committing transaction returned without error AND only when
// len(result.RevokedRefreshTokenJTIs) > 0: a user with no live password-grant token, or holding
// only families already revoked earlier, gets no entry. loggedInUser is the caller's subject on
// the Account API and "" on the sign-in setup step.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogRevokedPasswordGrants(ctx context.Context, auditLogger AuditLogger, userID int64, reason string,
	loggedInUser string, result PasswordGrantResult) {

	auditLogger.Log(ctx, audit.EventRevokedPasswordGrants, map[string]interface{}{
		"user_id":                    userID,
		"reason":                     reason,
		"logged_in_user":             loggedInUser,
		"revoked_refresh_token_jtis": result.RevokedRefreshTokenJTIs,
	})
}

// AuditLogger records one security event. This package declares only the shape its Log*
// helpers need rather than depending on the audit implementation that satisfies it, and rather
// than importing a handler package to borrow the declaration: the context is first because every
// audit event raised while serving a request is correlated to that request, so the console record
// joins the request's own log line and the persisted row carries the same id, which is why
// .golangci.yml's request-path context forbidigo rule refuses context.Background() here (#328). The
// shape is kept identical to handlers.AuditLogger, which the same concrete *audit.Logger satisfies,
// exactly as middleware's own copy already does (#387).
type AuditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// LogRevokedClientGrants emits EventRevokedClientGrants. One function rather than a literal at the
// call site, following LogRevokedUserAuthState and LogTerminatedUserSession: the payload cannot
// then differ between sites, and there is a single place to assert its shape field by field.
//
// Call this only after RevokeClientGrantsTx returned without error.
//
// ctx is the request's, taken as a parameter rather than reached for because this helper has
// neither an *http.Request nor a context of its own and the event it raises has to be correlated
// to the request that caused the revocation (#328). All of its callers are handlers.
func LogRevokedClientGrants(ctx context.Context, auditLogger AuditLogger, clientID int64, reason string,
	loggedInUser string, result ClientGrantResult) {

	auditLogger.Log(ctx, audit.EventRevokedClientGrants, map[string]interface{}{
		"client_id":      clientID,
		"reason":         reason,
		"logged_in_user": loggedInUser,
		// What this call TRANSITIONED, not what the client had. A second flip reports 0 and an
		// empty list, which is the honest answer to the only question an auditor asks of this
		// event.
		"revoked_code_count": result.RevokedCodeCount,
		// Always a list rather than null: the success path initialises it.
		"revoked_refresh_token_jtis": result.RevokedRefreshTokenJTIs,
	})
}

// LogDisconnectedClient emits EventDisconnectedClient, the security record of what a disconnect
// revoked (#622, #135 decision 6). One function rather than a literal at each call site, every
// endpoint that disconnects a client, a consent DELETE included, following
// LogTerminatedUserSession: the payload cannot then differ between sites, and there is a single
// place to assert its shape field by field.
//
// Call this only after DisconnectClientTx returned without error and reported a change, and
// beside rather than instead of EventDeletedOwnUserConsent or EventDeletedUserConsent, whose
// fields stay as they were.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogDisconnectedClient(ctx context.Context, auditLogger AuditLogger, userID int64, clientID int64,
	loggedInUser string, result DisconnectResult) {

	auditLogger.Log(ctx, audit.EventDisconnectedClient, map[string]interface{}{
		"user_id":        userID,
		"client_id":      clientID,
		"logged_in_user": loggedInUser,
		// The unused codes this call TRANSITIONED, for the reason LogRevokedClientGrants gives.
		"revoked_code_count": result.RevokedCodeCount,
		// What this call TRANSITIONED, not what the user held. Always a list rather than null:
		// the success path fills it from RevokeRefreshTokens.
		"revoked_refresh_token_jtis": result.RevokedRefreshTokenJTIs,
	})
}

// LogRevokedSignOutGrants emits EventRevokedSignOutGrants, the security record of what a sign-out
// with a confirmed id_token_hint revoked (#135 decision 9). One function beside the operation,
// following the other Log* helpers: the payload has one place to be asserted field by field.
//
// Call this only after EndClientPartTx returned without error and ended the client's part, beside
// EventDeletedUserSessionClient. logged_in_user is "": no bearer token reaches /auth/logout, and the
// actor is the event's own user_id, as on the sign-out's other entries (#385).
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogRevokedSignOutGrants(ctx context.Context, auditLogger AuditLogger, end ClientPartEnd) {
	auditLogger.Log(ctx, audit.EventRevokedSignOutGrants, map[string]interface{}{
		"user_id":            end.Session.UserID,
		"client_id":          end.Ended.Client.ID,
		"user_session_id":    end.Session.ID,
		"session_identifier": end.Session.SessionIdentifier,
		"logged_in_user":     "",
		// What this call TRANSITIONED, for the reason LogRevokedClientGrants gives.
		"revoked_code_count": end.RevokedCodeCount,
		// Always a list rather than null: EndClientPartTx fills it from RevokeRefreshTokens.
		"revoked_refresh_token_jtis": end.RevokedRefreshTokenJTIs,
	})
}

// LogRevokedUserAuthState emits EventRevokedUserAuthState. One function rather than four
// literals, so the payload cannot differ between sites and there is a single place to assert
// its shape field by field.
//
// Call this only after RevokeUserAuthStateTx returned without error.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogRevokedUserAuthState(ctx context.Context, auditLogger AuditLogger, userID int64, reason string,
	loggedInUser string, result UserAuthStateResult) {

	auditLogger.Log(ctx, audit.EventRevokedUserAuthState, revokedUserAuthStateDetails(userID, reason,
		loggedInUser, result))
}

// LogRevokedUserAuthStateByCommand is LogRevokedUserAuthState for a site no token makes, the
// `recover` subcommand: logged_in_user is empty, as at the sign-in sites, and the command is
// named under `command`, the key the recovery's other entries name it under, so one recovery
// names its actor under one key (#498).
func LogRevokedUserAuthStateByCommand(ctx context.Context, auditLogger AuditLogger, userID int64, reason string,
	command string, result UserAuthStateResult) {

	details := revokedUserAuthStateDetails(userID, reason, "", result)
	details["command"] = command
	auditLogger.Log(ctx, audit.EventRevokedUserAuthState, details)
}

// revokedUserAuthStateDetails is EventRevokedUserAuthState's payload, the one shape both of its
// writers log.
func revokedUserAuthStateDetails(userID int64, reason string, loggedInUser string,
	result UserAuthStateResult) map[string]interface{} {

	return map[string]interface{}{
		"user_id":        userID,
		"reason":         reason,
		"logged_in_user": loggedInUser,
		// Always present, and always a list rather than null: UserAuthStateResult initialises
		// both slices, so an action that swept nothing logs [] (finding 8).
		"terminated_session_identifiers": result.TerminatedSessionIdentifiers,
		"revoked_refresh_token_jtis":     result.RevokedRefreshTokenJTIs,
		// "" on the three sites that preserve nothing, never absent.
		"preserved_session_identifier": result.PreservedSessionIdentifier,
		"old_generation":               result.OldGeneration,
		"new_generation":               result.NewGeneration,
	}
}

// LogAuthCodeReuse emits EventAuthCodeReuseDetected, the security record of the RFC 6749 section
// 10.5 response to a replayed authorization code. One function beside the other Log* helpers, so
// the payload has one place to be asserted field by field.
//
// Call this only after RevokeOnAuthCodeReuseTx returned without error, so the event lists JTIs
// that were really revoked.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogAuthCodeReuse(ctx context.Context, auditLogger AuditLogger, code *record.Code, result AuthCodeReuseResult) {
	auditLogger.Log(ctx, audit.EventAuthCodeReuseDetected, map[string]interface{}{
		"client_id":          code.ClientID,
		"user_id":            code.UserID,
		"code_id":            code.ID,
		"session_identifier": code.SessionIdentifier,
		// Always a list rather than null: AuthCodeReuseResult initialises it on the success path.
		"revoked_refresh_token_jtis": result.RevokedRefreshTokenJTIs,
	})
}

// LogTerminatedUserSession emits EventTerminatedUserSession, the security record of an explicit
// "end this session" action (#129 decision 9). One function rather than a literal at each of its
// three call sites, the two session-termination endpoints and /auth/completed's handover (#133),
// following LogRevokedUserAuthState: the payload cannot then differ between sites, and there is a
// single place to assert its shape field by field.
//
// It takes the loaded session row for the same reason TerminateUserSessionTx does. userId,
// userSessionId and sessionIdentifier all come off that one row, so they cannot end up describing
// two different sessions, and every call site already holds it.
//
// Call this only after TerminateUserSessionTx returned without error, and beside rather than
// instead of EventDeletedUserSession, whose fields decision 9 leaves as they were.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogTerminatedUserSession(ctx context.Context, auditLogger AuditLogger, userSession *record.UserSession,
	loggedInUser string, result TerminationResult) {

	auditLogger.Log(ctx, audit.EventTerminatedUserSession, map[string]interface{}{
		"user_id":            userSession.UserID,
		"user_session_id":    userSession.ID,
		"session_identifier": userSession.SessionIdentifier,
		"logged_in_user":     loggedInUser,
		// What this call TRANSITIONED, not what the session had. A second termination of the same
		// session reports 0 and an empty list, which is the honest answer to the only question an
		// auditor asks of this event.
		"revoked_code_count": result.RevokedCodeCount,
		// Always a list rather than null: TerminationResult initialises it on the success path.
		"revoked_refresh_token_jtis": result.RevokedRefreshTokenJTIs,
	})
}

// The type of token a client sent to the revocation endpoint, as its audit records name it: RFC
// 7009 section 2.1's token_type_hint values, read from the token itself, never from the hint.
const (
	TokenTypeAccessToken  = "access_token"
	TokenTypeRefreshToken = "refresh_token"
)

// LogRevokedGrant emits EventRevokedGrant, the security record of a client ending one grant at the
// revocation endpoint (#676 decision 11). One function, beside the operation, following the other
// Log* helpers: the payload has one place to be asserted field by field.
//
// clientID is the client that revoked, which is the grant's own, since another client's token is
// refused; userID is the grant's user; tokenType is TokenTypeAccessToken or TokenTypeRefreshToken.
//
// Call this only after RevokeGrantTx returned without error.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogRevokedGrant(ctx context.Context, auditLogger AuditLogger, clientID int64, userID int64, grantID string,
	tokenType string, result GrantRevocationResult) {

	auditLogger.Log(ctx, audit.EventRevokedGrant, map[string]interface{}{
		"client_id":  clientID,
		"user_id":    userID,
		"grant_id":   grantID,
		"token_type": tokenType,
		// What this call TRANSITIONED, not what the family had. Always a list rather than null:
		// the success path fills it from RevokeRefreshTokens.
		"revoked_refresh_token_jtis": result.RevokedRefreshTokenJTIs,
	})
}

// LogTokenRevocationRefused emits EventTokenRevocationRefused, the record of a client that sent the
// revocation endpoint another client's token and was refused (#676 decisions 8 and 11, #949
// decision 4). Nothing is revoked, so there is no operation to wait for. clientID is the client
// that called, which client authentication proved; tokenClientID the client the token was issued
// to, which the token's signature or row proves; tokenType is TokenTypeAccessToken or
// TokenTypeRefreshToken.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogTokenRevocationRefused(ctx context.Context, auditLogger AuditLogger, clientID int64, tokenClientID int64,
	tokenType string) {

	auditLogger.Log(ctx, audit.EventTokenRevocationRefused, map[string]interface{}{
		"client_id":       clientID,
		"token_client_id": tokenClientID,
		"token_type":      tokenType,
	})
}

// AccessTokenDatabase is what RevokeAccessToken writes: the stored jtis of revoked access tokens
// without a grant. A port of its own rather than a method on Database, since no other operation
// here touches them.
type AccessTokenDatabase interface {
	RecordAccessTokenRevoked(ctx context.Context, tx *sql.Tx, jti string, expiresAt time.Time) (bool, error)
}

// RevokeAccessToken revokes one access token without a grant at its client's request, the
// revocation endpoint's operation for a token of the client credentials grant or the implicit flow
// (#676 decision 1). Such a token carries no grant_id, so no refresh token family stands behind it
// for RevokeGrantTx to end; its jti is stored with its expiry instead, and the access-token liveness
// check refuses it while the row exists. The cleanup job deletes the row once the token has expired.
//
// It reports whether this call stored the jti. A token whose jti another revocation stored first is
// not stored again and reports false: the token is revoked either way, and the event is the other
// call's. It runs on no transaction: a lookup, then an insert that a row another call stored in
// between refuses as a duplicate, which also reports false.
//
// A token without a jti or an expiry is one the auth server never signs, and is an error.
//
// The audit event is the CALLER's, through LogRevokedAccessToken after this returns true.
func RevokeAccessToken(ctx context.Context, db AccessTokenDatabase, jti string, expiresAt time.Time) (bool, error) {
	if jti == "" {
		return false, errs.New("revoking an access token requires its jti")
	}
	if expiresAt.IsZero() {
		return false, errs.New("revoking an access token requires its expiry")
	}

	stored, err := db.RecordAccessTokenRevoked(ctx, nil, jti, expiresAt)
	if err != nil {
		return false, err
	}
	return stored, nil
}

// LogRevokedAccessToken emits EventRevokedAccessToken, the security record of a client revoking one
// of its access tokens without a grant at the revocation endpoint (#676 decision 11). One function,
// beside the operation, following the other Log* helpers: the payload has one place to be asserted
// field by field.
//
// clientID is the client that revoked, which is the token's own, since another client's token is
// refused; userID is the token's user, for a token of the implicit flow, and 0 for a client
// credentials token, which has none and records none; jti is the token's.
//
// Call this only after RevokeAccessToken returned true.
//
// ctx is the request's, for the reason LogRevokedClientGrants states (#328).
func LogRevokedAccessToken(ctx context.Context, auditLogger AuditLogger, clientID int64, userID int64, jti string) {
	details := map[string]interface{}{
		"client_id": clientID,
		"jti":       jti,
	}
	if userID != 0 {
		details["user_id"] = userID
	}
	auditLogger.Log(ctx, audit.EventRevokedAccessToken, details)
}
