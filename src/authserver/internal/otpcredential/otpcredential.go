// Package otpcredential owns the stored TOTP authenticator: establishing one, removing one,
// verifying a passcode against one, and the seed's encryption at rest. Four operations, the
// ones that are identical on every path a user can enrol or authenticate through -- the browser
// ceremony at /auth/otp, the account API at PUT /api/v1/account/otp, and the admin API at
// PUT /api/v1/admin/users/{id}/otp (#387 decision 4).
//
// Nothing here takes an http.ResponseWriter, a *http.Request, template data or a status code, and
// nothing here imports a handler package: the operations sit below every handler that calls them,
// and the seed's cipher sits here rather than on record.User, which is a persistence record (#387).
//
// **The audit call stays at the caller**, as revocation requires of its own callers and for the
// same reason: the two verification sites raise deliberately different event sets. The browser,
// which verifies a stored authenticator or one being enrolled, raises EventAuthFailedOTP on a
// wrong code and EventAuthSuccessOTP on a good one; the account API raises neither, because
// enabling an authenticator is not an authentication ceremony; both raise
// EventOTPCodeReplayDetected. That is what VerifyResult reports an outcome for instead of deciding
// anything itself.
//
// Deliberately outside it (#387 decision 4), the account API's pending-enrolment mint, its
// compare-and-set install and its expiry read stay in apihandlers: one caller, one storage shape,
// and a capability carrying an operation only one caller can ever reach is not one cohesive
// responsibility. The browser ceremony's seed, which lives on AuthContext rather than on the
// users table, and its regenerate-on-unparseable arm stay in handlers for the same reason.
//
// internal/otp is the stateless TOTP primitive below this one -- key URL generation,
// SecretFromKeyURL, RenderQRCodeImage, MatchStep. This package sits above it and owns the stored
// credential.
package otpcredential

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// Database is what the OTP credential lifecycle needs: the authenticator's two compare-and-sets on
// the user row, the generation counter every session compares itself against, the pending enrolment an establish clears, the consumed-step
// marker a verification claims and a removal resets, the consecutive-failure count a refused
// verification advances and a fresh enrolment clears, the remembered browsers a removal purges,
// the sessions a removal lowers, the recovery codes an establish creates and a removal deletes,
// and the transaction they share.
//
// Exported, unlike the per-file ports #386 left in the handler packages, because it is this
// package's own port and the two consumer ports embed it to hand the capability on (#387).
//
// One port for all four operations rather than one per operation, following revocation.Database:
// the browser's port therefore names ResetUserOTPStep, which only Remove calls and the browser
// ceremony never reaches. Three ports in a package this small would name the same six methods
// between them and leave each consumer choosing which to embed.
type Database interface {
	revocation.PasswordGrantDatabase

	ClearPendingOTPEnrollment(ctx context.Context, tx *sql.Tx, userID int64) error
	DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	// GetUserByIDForUpdate reads the user's row, which the operation's own write already holds,
	// after that write: the account as the change commits it, which a caller notifying the user
	// addresses (#724).
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	IncrementUserLevel2Generation(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	LowerUserSessions(ctx context.Context, tx *sql.Tx, userID int64, remainingAuthMethods string, reachableACRLevel record.ACRLevel) error
	ResetUserOTPStep(ctx context.Context, tx *sql.Tx, userID int64) error
	IncrementUserOTPConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64,
		expectedGeneration int64) (bool, error)
	ClearUserOTPConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	TryConsumeEnrolledUserOTPStep(ctx context.Context, tx *sql.Tx, userID int64, step int64,
		expectedGeneration int64) (bool, error)
	TryConsumeUserOTPStep(ctx context.Context, tx *sql.Tx, userID int64, step int64) (bool, error)
	TryEstablishUserOTP(ctx context.Context, tx *sql.Tx, userID int64, expectedGeneration int64,
		secretEncrypted []byte) (bool, error)
	TryRemoveUserOTP(ctx context.Context, tx *sql.Tx, userID int64, expectedGeneration int64) (bool, error)
	ReplaceUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, codeHashes []string) error
	DeleteUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) error
}

// VerifyOutcome is what a passcode check concluded. The first three values are the three arms
// every verification site already had, and they are distinguished because the audit sets differ: a
// replay raises an event of its own at both sites, where a wrong code raises one at the browser
// and nothing at the account API. The fourth, a code from the next step, lets setup sites show the
// clock message without charging, while stored-authenticator sites answer, charge and count it as a
// wrong code and still audit reason clock_ahead (#142, #950).
type VerifyOutcome int

const (
	// OutcomeWrong is the zero value on purpose: a VerifyResult nobody filled in is a refusal,
	// not an acceptance, so a caller that drops an error and reads the result anyway refuses
	// the passcode rather than authenticating on it.
	OutcomeWrong VerifyOutcome = iota
	// OutcomeMatched means the passcode matched a step inside the acceptance window AND that
	// step was claimed by this call. It is the only outcome a caller may treat as a verified
	// second factor.
	OutcomeMatched
	// OutcomeReplayed means the passcode matched, and the step it matched was already spent.
	// Indistinguishable from a wrong code to the person submitting it, by design (#111), which
	// is why the two arms write the same body at every caller.
	OutcomeReplayed
	// OutcomeClockAhead means the passcode is the code of the step after the server's current
	// one and of no accepted step (#142). No step is claimed. Against a stored authenticator
	// (VerifyStored), it counts toward consecutive failures like any other wrong code, and callers
	// answer and charge it as a wrong code while auditing auth_failed_otp with reason clock_ahead
	// (#950). Against a supplied seed during setup (VerifySupplied), nothing is counted and callers
	// show the clock message without spending failed-code or failed-password budget.
	OutcomeClockAhead
)

// VerifyResult is the outcome and the time step it was decided on, following
// revocation.UserAuthStateResult's shape rather than returning a bare bool the callers would each
// interpret. Step is the matched step, which the replay audit record at both sites carries;
// it is zero when no step inside the window matched, since there is no step to name.
//
// Disabled is true on the one refusal that moved the consecutive-failure count to
// record.OTPConsecutiveFailureLimit, disabling the authenticator until it is rebound, so the
// caller audits the disable exactly once (#489). It never changes what the submitter is told.
// Current, beside it, is the user's row as the disabling transaction read it under the lock its
// write holds, which the lockout notice addresses (#724 decision 7); nil otherwise.
type VerifyResult struct {
	Outcome  VerifyOutcome
	Step     int64
	Disabled bool
	Current  *record.User
}

// EstablishResult reports what Establish committed.
type EstablishResult struct {
	// Established is true when this call installed the authenticator; false when the user's
	// authenticator state had already moved past the generation read before the transaction.
	Established bool
	// Generation is the otp_config_generation that landed.
	Generation int64
	// RecoveryCodes is the set of recovery codes created with the authenticator, shown once.
	RecoveryCodes []string
	// Current is the user's row as the committing transaction read it after its writes, under the
	// lock they hold, which a caller notifying the user addresses (#724).
	Current *record.User
	// RevokedPasswordGrants reports the password-grant refresh tokens this call moved from live
	// to revoked in the same transaction (#949 decision 5). The caller audits
	// EventRevokedPasswordGrants after commit only when len(RevokedRefreshTokenJTIs) > 0.
	RevokedPasswordGrants revocation.PasswordGrantResult
}

// Establish installs a user's authenticator: it encrypts the seed at rest and, only while OTP is
// still off at the otp_config_generation user was read with, stores it and turns otp_enabled on,
// advances the generation, discards any pending enrolment, clears the consecutive-failure count,
// replaces recovery codes, and revokes every live password-grant refresh token the user holds at
// every client, recording their families revoked under revocation.ReasonTwoFactorEnabled (#949
// decision 5). It reports whether it did and, when it did, the generation that landed, the set of
// recovery codes created with the authenticator, which the caller shows once: only their hashes
// are stored (#257 decision 1), the password-grant revocation result, and the user's row as the
// committing transaction read it after its writes, under the lock they hold. A caller that tells
// the user addresses that row rather than user, which was read before the transaction: an address
// changed, verified or unverified meanwhile is the one the change committed beside (#724).
//
// **A compare-and-set on the authenticator, not on the flag** (#471 decision 2). The write names
// only the seed and otp_enabled, so it cannot undo a disable or a password change made since the
// read, and it lands only while the row still holds the authenticator state the request read: of two
// overlapping enrolments the second is refused rather than replacing the first's secret, and an
// enable and a disable landing entirely between the read and the write, which leave otp_enabled
// where it was, still move the generation and refuse it (#144). When it matches nothing, nothing
// else runs either: the generation does not advance, no password grant is revoked, and the pending
// enrolment stays, and the caller gets EstablishResult{Established: false} with no error and
// answers from what the row now shows.
//
// **The writes commit together, and that is the point of this function**, exactly as for Remove
// below and for the reason #242 decision 2 gives. A separate increment whose error is merely
// surfaced leaves the authenticator on with the counter unmoved, so every existing session's
// snapshot still matches and they keep asserting acr: urn:goiabada:level2_optional with amr:
// ["pwd"] for a user who now has an authenticator. The caller cannot recover from it either: a
// retry is refused with OTP_ALREADY_ENABLED and the only way out is to disable and enrol again.
// With the transaction the enrollment rolls back and the retry is clean.
//
// **Opened through RunInTransactionRetryingConflict** (#949 decision 5): recording a password-grant
// family's revocation can collide on its key with an overlapping revocation of the same family
// (such as /auth/revoke or a disconnect), and retrying the transaction once lets the second attempt
// read the committed family record and leave its first reason and time untouched.
//
// The TOTP code is spent either way, which is not new: #111 claims the time step before the
// enable write precisely so a failed enable cannot leave OTP switched on, so a rolled back or lost
// establish behaves exactly as a failed write always has and the user types the next code.
//
// Shared by the two enable sites decision 2 names, authflow.OTPSubmission's enrollment branch and
// HandleAccountOTPPut's enable branch. There is no third. The encryption and the two field
// writes were the caller's before #387 and are folded in here, so a site that establishes an
// authenticator cannot store the seed without moving the counter.
//
// The browser caller needs the returned generation: it captured the pre-enrollment generation at
// /auth/level2, and promoting that at /auth/completed would leave a session that just enrolled
// and verified owing another second-factor prompt at once.
func Establish(ctx context.Context, db Database, dataCipher *encryption.DataCipher, user *record.User,
	seed string) (EstablishResult, error) {

	encrypted, err := encryptSecret(dataCipher, seed)
	if err != nil {
		return EstablishResult{}, err
	}
	// Drawn before the transaction opens, so a deadlocked or conflict-retried attempt's rerun
	// stores the same set it returns rather than a set nobody was shown.
	codes, codeHashes, err := newRecoveryCodes()
	if err != nil {
		return EstablishResult{}, err
	}

	// Opened through RunInTransactionRetryingConflict, so a deadlock (#301) or an overlapping
	// family revocation record (#949 decision 5) reruns the writes together. Safe to rerun: the
	// ciphertext, the recovery code hashes and the generation compared are fixed above, before
	// this opened, and result is whatever the committing attempt produced.
	var result EstablishResult
	err = data.RunInTransactionRetryingConflict(ctx, db, func(tx *sql.Tx) error {
		result = EstablishResult{}
		established, writeErr := db.TryEstablishUserOTP(ctx, tx, user.ID, user.Level2Generation, encrypted)
		if writeErr != nil {
			return writeErr
		}
		if !established {
			return nil
		}
		generation, writeErr := db.IncrementUserLevel2Generation(ctx, tx, user.ID)
		if writeErr != nil {
			return writeErr
		}
		// The pending enrollment this user may have staged is discarded in the same transaction that
		// establishes the authenticator, so no committed state has OTP enabled with a live seed still
		// installed. Its error is returned rather than surfaced and ignored, for decision 2's reason
		// above: a commit that leaves the pending seed alive leaves a credential the server issued
		// standing on an account that no longer needs one, waiting for the authenticator to be removed.
		//
		// Unconditional, so it also covers the browser ceremony, which never installs a pending
		// enrollment and whose clear is therefore a no-op. Putting it here rather than at the account
		// API's own enable branch is what makes "an enabled authenticator has no pending seed behind
		// it" a property of the transaction rather than of one caller (#247).
		if clearErr := db.ClearPendingOTPEnrollment(ctx, tx, user.ID); clearErr != nil {
			return clearErr
		}
		// The rebind clears the consecutive-failure count, in the same transaction as the
		// establish: the count disables the authenticator at
		// record.OTPConsecutiveFailureLimit until it is rebound, and rebinding is this
		// enrolment (NIST SP 800-63B section 3.2.2, #489). Unconditional for the pending
		// enrollment's reason: putting it here makes "a bound authenticator starts at no
		// failed attempts against it" a property of the transaction rather than of one
		// caller.
		if clearErr := db.ClearUserOTPConsecutiveFailures(ctx, tx, user.ID); clearErr != nil {
			return clearErr
		}
		// The new authenticator's recovery codes, replacing any set the user still had, in the
		// same transaction: whatever the path, a committed authenticator comes with its set and a
		// rolled back one leaves none behind (#257 decision 1). Only their hashes are stored.
		if writeErr = db.ReplaceUserRecoveryCodes(ctx, tx, user.ID, codeHashes); writeErr != nil {
			return writeErr
		}
		// Turning two-factor on permanently revokes every live password-grant grant the user holds
		// at every client, in the same transaction (#949 decision 5). TryEstablishUserOTP took the
		// user's row lock first, so any initial password grant overlapping this enrolment either
		// committed first (and its first refresh token is swept here) or waits for this commit and
		// sees otp_enabled = true and is refused (#949 decision 8).
		revokedPasswordGrants, revokeErr := revocation.RevokePasswordGrants(ctx, db, tx, user.ID,
			revocation.ReasonTwoFactorEnabled)
		if revokeErr != nil {
			return revokeErr
		}
		// The row the establish holds, read last, so it is the account the change commits beside.
		current, writeErr := db.GetUserByIDForUpdate(ctx, tx, user.ID)
		if writeErr != nil {
			return writeErr
		}
		result = EstablishResult{
			Established:           true,
			Generation:            generation,
			RecoveryCodes:         codes,
			Current:               current,
			RevokedPasswordGrants: revokedPasswordGrants,
		}
		return nil
	})
	if err != nil {
		return EstablishResult{}, err
	}
	if !result.Established {
		return EstablishResult{}, nil
	}

	user.OTPSecretEncrypted = encrypted
	user.OTPEnabled = true
	user.Level2Generation = result.Generation
	return result, nil
}

// RemoveResult reports what Remove or RemoveTx committed.
type RemoveResult struct {
	// Removed is true when this call removed the authenticator; false when the user's
	// authenticator state had already moved past the generation read before the transaction.
	Removed bool
	// Current is the user's row as Remove's committing transaction read it after its writes, under
	// the lock they hold, which a caller notifying the user addresses (#724). RemoveTx leaves it
	// nil because its callers either hold their own locked row or tell nobody.
	Current *record.User
	// ForgottenRememberedBrowserCount is the number of remembered_browsers rows (active and stale
	// alike) physically deleted for the user in the committing transaction (#1170 decision 4).
	// Callers pass it to rememberedbrowser.LogOwnerForgotten after commit so a summary event is
	// emitted only when rows were actually removed.
	ForgottenRememberedBrowserCount int64
}

// Remove removes a user's authenticator: only while OTP is still on at the otp_config_generation
// user was read with, it clears the secret, turns otp_enabled off, returns the consumed-step marker
// to 0, deletes recovery codes, advances the generation, purges the user's remembered browsers,
// and lowers the user's sessions to what a password alone earns. It reports what committed in
// RemoveResult.
//
// A compare-and-set on the authenticator, for Establish's reason (#471 decision 2): the write names
// only the seed and otp_enabled, so it cannot undo a disable or a password change made since the
// read, and a removal read before the authenticator was removed and another established in its
// place does not remove the replacement. When it matches nothing, nothing else runs: the marker,
// the generation, remembered browsers and sessions stay as they are, and the caller gets a zero
// RemoveResult with no error.
//
// The marker belongs to the authenticator being removed, and the column is dont-update, which is
// why it takes a second write (#111 decision 4). The reset is also the only in-product remedy if a
// clock jump strands a user's marker in the future: without it, disabling OTP and re-enrolling
// would claim against the same poisoned marker and fail too.
//
// **The writes commit together, and that is the point of this function** (#111 decision 13).
// Committed separately, which is how they were written before that decision, they leave a window in
// which the row reads otp_enabled = false with the old marker still standing. The window is between
// two committed statements, not inside one: no engine this server supports exposes an uncommitted
// write to an outside reader, so a transaction is the remedy rather than the hazard. An enrollment
// landing in that window loads the disabled state, matches a code and
// claims its step successfully, and then this reset erases the claim: the row settles at
// otp_enabled = 1 with last_otp_step = 0 and a code already consumed, so that code is claimable
// again at the browser prompt for the rest of its acceptance window. A concurrent enrollment sees
// either the pre-disable state, where OTP_ALREADY_ENABLED refuses it at the account API and decision
// 10's otp_enabled term refuses it at the browser verification branch, or the fully disabled state
// including the reset, where its claim stands. Neither method needed a transaction on its own; the
// pair does.
//
// The order inside the transaction is decision 10's, otp_enabled cleared before the marker. The
// commit boundary is now what closes that window rather than the ordering, since no reader outside
// the transaction observes either write until both have landed, but the order is kept: it costs
// nothing and it is the order the two disable sites have always written in.
//
// **Remembered browsers are purged in the same transaction before lowering sessions** (#1170
// decision 4). Generation checks remain authoritative; immediate deletion under the held user row
// lock keeps the users -> remembered_browsers -> user_sessions lock order, prevents stale rows from
// being recounted later, and rolls the whole removal back if the purge fails.
//
// **The sessions are lowered in the same transaction** (#542 decision 1, #1172 decision 7). Each of
// the user's sessions is lowered to what a user with no authenticator reaches with a password:
// amr ["pwd"], level 2 optional at most, auth_time back to the time the password was entered,
// password_auth_time, and remembered_browser_management_id cleared to NULL, so the row still
// describes one authentication (OIDC Core 1.0 section 2) with no leftover remembered-browser link.
// Without it a session that reached level 3 with this authenticator went on saying so after it was
// gone, and so did every token issued from it by SSO: a level 1 or level 2 client was told acr
// level 3 and amr ["pwd","otp"] for an authenticator an administrator had just turned off, usually
// because the device was lost. Nobody is signed out. In the same transaction, so no committed state
// in the same transaction, and in one statement, which reads each row as it writes it
// (data.Database.LowerUserSessions). What this cannot reach is what was already issued: a token,
// and a refresh token, carry the claims of the code they came from. Ending the user's sessions
// revokes those, which is what the two-factor guide tells an administrator to do for a lost device.
//
// TryRemoveUserOTP is the first write, so this transaction takes the user's row before any
// remembered-browser or session row. A sign-in binding a code to a session, or issuing one, checks
// its evidence on the user under that row lock (signinmethods.Level2Evidence.Recheck), so it either
// commits before this removal, which then lowers what it wrote, or reads the user after it and
// starts over from level 1.
//
// Shared by the two sites decision 4 names, HandleAccountOTPPut's disable branch and
// HandleUserOTPPut. There is no third: the browser flow enrolls but never disables.
func Remove(ctx context.Context, db Database, user *record.User) (RemoveResult, error) {
	// Opened through RunInTransaction, so a deadlock reruns the writes together (#301).
	// Safe to rerun: the generation compared is the request's read, and result is reset on every
	// attempt so only the committing attempt's row and remembered-browser count are returned.
	var result RemoveResult
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		result = RemoveResult{}
		removedResult, writeErr := RemoveTx(ctx, db, tx, user)
		if writeErr != nil || !removedResult.Removed {
			return writeErr
		}
		// The row the removal holds, read last; RemoveTx leaves it out, since the recover command
		// tells nobody.
		current, writeErr := db.GetUserByIDForUpdate(ctx, tx, user.ID)
		if writeErr != nil {
			return writeErr
		}
		removedResult.Current = current
		result = removedResult
		return nil
	})
	if err != nil {
		return RemoveResult{}, err
	}
	if !result.Removed {
		return RemoveResult{}, nil
	}

	user.OTPSecretEncrypted = nil
	user.OTPEnabled = false
	return result, nil
}

// RemoveTx is Remove's writes on a transaction the caller opened and will commit. Remove keeps the
// transaction it has always opened and its mutations of the user it was handed; this form is for
// callers that must run the removal inside a transaction holding more than it — the `recover`
// subcommand (#498) and non-manage Admin API removals under the administrators' lock (#1116).
//
// The same rerun safety as Remove: the generation compared is the caller's read, and the returned
// RemoveResult is the committing attempt's answer, so a caller whose RunInTransaction replays a
// deadlocked attempt runs these writes again and settles on what committed (#301).
//
// The writes are Remove's, all of them, including purging remembered browsers before lowering
// sessions: a caller that ends the sessions afterwards sweeps the rows it wrote, in the same
// transaction, so no committed state can hold the authenticator gone and a session still naming it
// or stale remembered browsers left behind either way.
func RemoveTx(ctx context.Context, db Database, tx *sql.Tx, user *record.User) (RemoveResult, error) {
	removed, err := db.TryRemoveUserOTP(ctx, tx, user.ID, user.Level2Generation)
	if err != nil {
		return RemoveResult{}, err
	}
	if !removed {
		return RemoveResult{}, nil
	}
	if err = db.ResetUserOTPStep(ctx, tx, user.ID); err != nil {
		return RemoveResult{}, err
	}
	// The authenticator's recovery codes go with it, used and unused, so every path that removes
	// one, the account page, the administrator's and the recover command's, clears them; the next
	// authenticator comes with a set of its own (#257 decision 3).
	if err = db.DeleteUserRecoveryCodes(ctx, tx, user.ID); err != nil {
		return RemoveResult{}, err
	}
	// The counter that tells every one of this user's sessions they owe a second factor
	// again, advanced inside the same transaction as the removal itself. Being per user is
	// what makes "every session" one statement: the boolean this replaced was per session
	// and written only for the caller's own sid, so a user disabling their authenticator
	// from one device left every other session asserting amr ["pwd","otp"] for an
	// authenticator that no longer existed (#242 decisions 1 and 2, #1109 decision 6).
	//
	// Its error is returned rather than discarded, and that is the other half of decision 2:
	// a removal that commits without the counter moving is precisely the state the re-prompt
	// exists to prevent.
	if _, err = db.IncrementUserLevel2Generation(ctx, tx, user.ID); err != nil {
		return RemoveResult{}, err
	}
	// Purge the user's remembered browsers inside the same transaction, under the owner row lock
	// taken above and before LowerUserSessions touches user_sessions (#1170 decision 4, #1109
	// decision 6). Generation checks remain authoritative; immediate deletion prevents stale rows
	// from being recounted later and ensures a purge failure rolls the whole removal back
	// atomically.
	forgottenBrowsers, err := db.DeleteRememberedBrowsersByUserID(ctx, tx, user.ID)
	if err != nil {
		return RemoveResult{}, err
	}
	loweringTarget, err := signinmethods.Default().Level2RemovalLoweringTarget()
	if err != nil {
		return RemoveResult{}, err
	}
	if err = db.LowerUserSessions(ctx, tx, user.ID, loweringTarget.RemainingAuthMethods, loweringTarget.ReachableACRLevel); err != nil {
		return RemoveResult{}, err
	}
	return RemoveResult{
		Removed:                         true,
		ForgottenRememberedBrowserCount: forgottenBrowsers,
	}, nil
}

// VerifyStored checks a passcode against the authenticator the user has enrolled, and claims the
// step it matched. This is the assertion of a second factor, so the claim is bound to the
// authenticator the passcode was checked against: it matches only while otp_enabled is on at the
// otp_config_generation user was read with, the one read with the secret. Without the first term a
// request that loaded the user before a concurrent Remove could still claim a step and be issued a
// token naming amr "otp" for an authenticator that had just been removed (#111 decision 10);
// without the second, one that loaded the user before a Remove and an Establish replaced the
// authenticator could, since the row reads enabled again with the marker reset (#144, #471
// decision 3). A claim refused this way is OutcomeReplayed, answered as every refused claim is.
//
// The stored seed is decrypted here and goes no further: it is the read that used to travel out to
// the browser handler as record.User.GetOTPSecret, which is what #387's rule about a plaintext seed
// not leaving the minimum is about.
//
// VerifyStored also counts. Every attempt it refuses — a wrong code, a replayed one, or a code from
// the next step (OutcomeClockAhead) — advances the consecutive-failure count that disables the
// authenticator at record.OTPConsecutiveFailureLimit, and an authenticator already at the limit is
// disabled: it answers as a wrong code does, and the claim's own predicate holds the row's count
// under the limit, so the disable answers the row rather than the caller's snapshot of it (NIST SP
// 800-63B section 3.2.2, #489, #950). The refusal that moved the count to the limit reports
// Disabled, so the caller audits the disable once. The clear on a success is in the claim's
// statement, not here, and the count a fresh enrolment clears is cleared in Establish's
// transaction: rebinding is the one path back.
//
// Two callers today: authflow.OTPSubmission's already-enrolled arm and the Account API's
// account deletion.
func VerifyStored(ctx context.Context, db Database, dataCipher *encryption.DataCipher, user *record.User, code string, now time.Time) (VerifyResult, error) {
	// Before the seed is touched, for the replay's reason: nothing about the refusal
	// tells the submitter whether the code matched, was replayed, or was never looked at
	// (#111).
	if user.OTPConsecutiveFailures >= record.OTPConsecutiveFailureLimit {
		return VerifyResult{Outcome: OutcomeWrong}, nil
	}

	secret, err := storedSecret(dataCipher, user)
	if err != nil {
		return VerifyResult{}, err
	}
	result, err := verify(secret, code, now, func(step int64) (bool, error) {
		return db.TryConsumeEnrolledUserOTPStep(ctx, nil, user.ID, step, user.Level2Generation)
	})
	if err != nil {
		return VerifyResult{}, err
	}
	// The failed attempt advances the count that disables the authenticator -- the same
	// attempt the caller audits and the otp tier charges -- against the authenticator the
	// code was checked against, the generation read with the seed. The statement stops at
	// the limit, so grinding a disabled authenticator moves no row.
	//
	// In a transaction of its own so the refusal that disables the authenticator reads the user's
	// row under the lock its write holds, for the lockout notice's address (#724 decision 7).
	// Safe to rerun: disabled and current are the committing attempt's.
	if result.Outcome != OutcomeMatched {
		var disabled bool
		var current *record.User
		err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
			current = nil
			var writeErr error
			disabled, writeErr = db.IncrementUserOTPConsecutiveFailures(ctx, tx, user.ID, user.Level2Generation)
			if writeErr != nil || !disabled {
				return writeErr
			}
			current, writeErr = db.GetUserByIDForUpdate(ctx, tx, user.ID)
			return writeErr
		})
		if err != nil {
			return VerifyResult{}, err
		}
		result.Disabled = disabled
		result.Current = current
	}
	return result, nil
}

// VerifySupplied checks a passcode against a seed the caller holds rather than one the user has
// enrolled, and claims the step it matched. This is enrolment establishing an authenticator rather
// than a verification asserting one, so the claim names no authenticator state: otp_enabled is
// still off until Establish writes it, and Establish is itself the compare-and-set on the
// authenticator the request read (#111 decision 10, #471 decision 2).
//
// The claim comes before the establish deliberately, at both callers: if the write then fails, a
// code is burned and the user retries with the next one, whereas the reverse order would leave OTP
// enabled on a request that was refused.
//
// Two callers, and the seed reaches this function from a different place at each: the browser's
// comes off AuthContext.OTPKeyURL, the account API's off the pending enrolment the server issued
// and recorded. Neither seed is ever one the requester named.
func VerifySupplied(ctx context.Context, db Database, user *record.User, seed string, code string,
	now time.Time) (VerifyResult, error) {
	return verify(seed, code, now, func(step int64) (bool, error) {
		return db.TryConsumeUserOTPStep(ctx, nil, user.ID, step)
	})
}

// verify is the arm both entry points run: match the passcode against a seed inside the acceptance
// window, then claim the step it matched through the entry point's claim, so a passcode is
// accepted at most once (#111). A code from the next step claims nothing, since no step was
// accepted (#142).
//
// It reports rather than decides. The caller keeps the audit records, the rate-limit accounting and
// the response, because those three genuinely differ between the sites and must keep differing.
func verify(secret string, code string, now time.Time, claim func(step int64) (bool, error)) (VerifyResult, error) {
	step, match := otp.MatchStep(code, secret, now)
	switch match {
	case otp.ClockAhead:
		return VerifyResult{Outcome: OutcomeClockAhead}, nil
	case otp.NoMatch:
		return VerifyResult{Outcome: OutcomeWrong}, nil
	}

	consumed, err := claim(step)
	if err != nil {
		return VerifyResult{}, err
	}
	if !consumed {
		return VerifyResult{Outcome: OutcomeReplayed, Step: step}, nil
	}
	return VerifyResult{Outcome: OutcomeMatched, Step: step}, nil
}

// encryptSecret encrypts the TOTP seed at rest (AES-256-GCM, under the data cipher it is given),
// which is the form OTPSecretEncrypted stores. See issue #82: TOTP secrets must not be stored in
// plaintext.
//
// Unexported, where this was record.User.SetOTPSecret: the only way to store a seed is to establish
// an authenticator with it, which is what keeps the cipher and the generation advance from coming
// apart (#387).
func encryptSecret(dataCipher *encryption.DataCipher, secret string) ([]byte, error) {
	return dataCipher.Encrypt(secret)
}

// storedSecret returns the decrypted TOTP seed, or an empty string if the user has no encrypted
// secret. It is the only way a seed is read: the legacy plaintext users.otp_secret column was
// dropped by migration 000048 along with the startup pass that converted it (#98, #262).
//
// Unexported, where this was record.User.GetOTPSecret, and that is decision 4's point: a plaintext
// seed now leaves this package only on the enrolment render path, where the QR code needs it.
func storedSecret(dataCipher *encryption.DataCipher, u *record.User) (string, error) {
	if len(u.OTPSecretEncrypted) == 0 {
		return "", nil
	}
	return dataCipher.Decrypt(u.OTPSecretEncrypted)
}
