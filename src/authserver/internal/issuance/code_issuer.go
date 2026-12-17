package issuance

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/useragent"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/securerandom"
)

// ErrIssuingClientGone is returned by IssueAuthCode when the client the ceremony is issuing for
// no longer has a row, or no longer has the identifier the ceremony named, a rename having
// committed while it issued (#866). It is a sentinel rather than a wrapped message because
// /auth/issue branches on it: the condition is the client's registration disappearing
// mid-ceremony, which is answered by restarting the browser at level 1 (or login_required for a
// silent request), not by a 500.
//
// Stdlib errors.New and not errs.New, which is the rule for every package-level sentinel in
// this tree: errs.New captures a stack where it is called, and a package-level var is called
// during init, so the frames would be runtime.doInit rather than the site that raised it. Worse,
// errs.WithStack is the identity on an error whose tree already carries a stack, so the
// WithStack below would silently record nothing. Matched with errors.Is, so it loses no
// diagnosis by having no frames of its own (#279 decision 5).
var ErrIssuingClientGone = errors.New("the client this ceremony is issuing for no longer exists under the identifier it named")

// ErrIssuingSessionGone is returned by IssueAuthCode, and by IssueImplicit for the tokens it signs,
// when the session the ceremony binds its grant to no longer has a row. /auth/issue answers it as
// it answers ErrIssuingClientGone: the browser restarts at level 1, or a silent request is told
// login_required. What removed the row cannot be told from here, which is #129's own finding: an
// explicit termination, a logout in another tab and either background reaper all look alike (#139
// decisions 3 and 9). A package-level sentinel on stdlib errors.New, for the reason
// ErrIssuingClientGone states.
var ErrIssuingSessionGone = errors.New("the session this ceremony is issuing for no longer exists")

// ErrIssuingSessionInvalid is returned by IssueAuthCode when a locked recheck for a marked
// optional code finds the session foreign, expired, missing auth_time, or behind the user's
// authentication generation (#1172 decision 8). Interactive callers restart at level 1 and silent
// callers return login_required.
var ErrIssuingSessionInvalid = errors.New("the session this ceremony is issuing for is no longer valid")

// ErrIssuingUserDisabled is returned by IssueAuthCode when a locked recheck finds the user account
// disabled (#1172 decision 8). Callers audit EventUserDisabled and answer access_denied.
var ErrIssuingUserDisabled = errors.New("the user this ceremony is issuing for is disabled")

// ErrIssuingRememberedBrowserDenied is returned by IssueAuthCode when a locked recheck for a
// marked optional code finds that remembered-browser skip permission no longer holds (policy,
// policy/client/authenticator/entry/binding/snapshot denial) while the user and session remain
// otherwise valid (#1172 decision 8). Interactive callers restart at level 1 and silent callers
// return interaction_required ("Higher authentication level required").
var ErrIssuingRememberedBrowserDenied = errors.New("remembered-browser skip permission no longer holds for this authorization code")

// codeIssuerDatabase is what the code issuer needs: the session row it takes, the client it issues
// for and the shared lock it holds on that client's row, the locked remembered-browser eligibility
// rows for marked optional codes, the code row it writes, and the transaction they share.
type codeIssuerDatabase interface {
	AcquireUserRow(ctx context.Context, tx *sql.Tx, userID int64) error
	AcquireUserSessionRow(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (bool, error)
	CreateCode(ctx context.Context, tx *sql.Tx, code *record.Code) error
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetClientByIDForShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientByIDForPolicyShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetRememberedBrowserBySecretHashForUpdate(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

type CodeIssuer struct {
	database codeIssuerDatabase
	registry *signinmethods.Registry
	now      func() time.Time
}

// RememberedBrowserIssuanceCheck carries the locked recheck inputs required by CodeIssuer when
// issuing a level2_optional authorization code carrying the remembered_browser marker (#1172
// decision 8).
//
// Inside IssueAuthCode's transaction, CodeIssuer acquires locks in decision 5's order
// (AcquireLocksTx -> AcquireEntryLockTx -> AcquireUserSessionRow), loads the locked session row,
// samples now once after all waits, verifies user/session validity, runs
// rememberedbrowser.ConfirmSkipReuseTx, and calls EvaluatePolicy against the locked rows before
// inserting the code.
type RememberedBrowserIssuanceCheck struct {
	SettingsID       int64
	ClientRowID      int64
	OTPSetupRequired bool
	PresentedSecret  rememberedbrowser.Secret
	// FreshLevel1Method, when non-empty, names the fresh level-1 proof method bound with this skip
	// so the locked settings read can veto a method removed from level 1 concurrently (#1110
	// decision 1).
	FreshLevel1Method string
	// EvaluatePolicy evaluates the shared sign-in policy (PurposeIssueBoundSkip for a fresh bound
	// skip, PurposeReuse for adopted SSO) against the locked rows and post-wait clock after
	// ConfirmSkipReuseTx succeeded. Nil fails closed.
	EvaluatePolicy func(now time.Time, settings *record.Settings, client *record.Client,
		user *record.User, session *record.UserSession, entryConfirmed bool) bool
}

// CreateCodeInput is what one authorization code is written from: the fields createAuthCode reads
// and nothing else. It used to embed the whole ceremony.AuthContext, which made issuance depend on
// every field of the ceremony's state machine to read seventeen of them; the handler that holds the
// context copies them across (#437).
type CreateCodeInput struct {
	ClientID            string
	RedirectURI         string
	ResponseMode        string
	Scope               string
	ConsentedScope      string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	Nonce               string
	UserAgent           string
	IPAddress           string
	UserID              int64
	ACRLevel            record.ACRLevel
	AuthMethods         string
	// AuthenticatedAt is the code's auth_time: the ceremony's, which /auth/completed set from the
	// session it bound, or prompt=none from the session it reused. Required: IssueAuthCode refuses a
	// nil or zero one rather than stamp the moment of issuance, which would tell a client checking
	// max_age that the user had just authenticated.
	AuthenticatedAt     *time.Time
	AuthStateGeneration int64
	SessionIdentifier   string
	// Level2Evidence is the code's claimed level-2 proof, checked on the user under the user's row
	// lock before the code is written (#542, #1109 decision 6).
	Level2Evidence signinmethods.Level2Evidence
	// DPoPJkt is the thumbprint of the DPoP key the code is bound to, empty for none (#42 decision
	// 14), from the authorization request's dpop_jkt.
	DPoPJkt string
	// RememberedBrowser carries the locked remembered-browser recheck inputs for a level2_optional
	// authorization code carrying the remembered_browser marker (#1172 decision 8). Nil on ordinary
	// and level 1 codes; required (failing closed if absent) on marked optional codes.
	RememberedBrowser *RememberedBrowserIssuanceCheck
}

func NewCodeIssuer(database codeIssuerDatabase) *CodeIssuer {
	return &CodeIssuer{
		database: database,
		registry: signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry used to project authorization code AMR
// values at issuance; nil uses signinmethods.Default().
func (ci *CodeIssuer) WithRegistry(registry *signinmethods.Registry) *CodeIssuer {
	if registry == nil {
		registry = signinmethods.Default()
	}
	ci.registry = registry
	return ci
}

func (ci *CodeIssuer) registryOrDefault() *signinmethods.Registry {
	if ci == nil || ci.registry == nil {
		return signinmethods.Default()
	}
	return ci.registry
}

// WithNow configures the clock sampled after lock waits during marked optional code issuance; nil
// uses time.Now().UTC().
func (ci *CodeIssuer) WithNow(now func() time.Time) *CodeIssuer {
	ci.now = now
	return ci
}

func (ci *CodeIssuer) currentTime() time.Time {
	if ci != nil && ci.now != nil {
		return ci.now().UTC()
	}
	return time.Now().UTC()
}

func isMarkedOptionalCode(acrLevel record.ACRLevel, authMethods string) bool {
	return acrLevel == record.ACRLevel2Optional && ceremony.HasRememberedBrowserMethod(authMethods)
}

// IssueAuthCodeTx issues one authorization code in a transaction it opens and commits, through
// IssueAuthCode. Either sentinel, ErrIssuingSessionGone or ErrIssuingClientGone, leaves the body
// as an error, so nothing is committed and the helper rolls back once and hands it straight back:
// neither is a deadlock, so neither is rerun.
//
// The sentinels reach the caller only AFTER that rollback, and the order is not optional (#139).
// /auth/issue answers them through the server-side session store, which writes on a nil
// transaction, and redirects through a client read on a nil transaction. On SQLite the whole
// process shares one connection, the one this transaction holds, so a refusal answered while it
// was open would wait on itself.
//
// A commit that returns an error leaves the code row's fate indeterminate, the contract
// revocation.TerminateUserSessionTx documents; the caller answers it with a 500 rather than a code.
func (ci *CodeIssuer) IssueAuthCodeTx(ctx context.Context, input *CreateCodeInput) (*record.Code, error) {
	// Opened through RunInTransaction, so a deadlock reruns the body (#301). It is safe to rerun:
	// input is only read, and code is whatever the attempt that committed minted.
	var code *record.Code
	err := ci.database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		code = nil
		var err error
		code, err = ci.IssueAuthCode(ctx, tx, input)
		return err
	})
	if err != nil {
		return nil, err
	}
	return code, nil
}

// IssueAuthCode takes the session row the ceremony binds its code to and then inserts the code,
// every statement on the caller's transaction, which is REQUIRED: the acquisition orders this
// ceremony against a termination of that session only while the row is held, and an autocommitted
// statement releases it at once (#139). IssueAuthCodeTx is the caller that opens one; this form
// exists so the data tier's ordering test can hold the transaction open across a termination's
// arrival and still run the statements that ship.
//
// The observation that the session is still there and the insert that binds a grant to it go in
// ONE transaction, and holding the session row lock before insertion is what orders this ceremony
// against a termination of that session. A liveness read ahead of it cannot do this on its own,
// however recently it ran: a read on one connection followed by an insert on another lets a
// termination commit in between, and worse, a code inserted after that termination's sweep and
// before its COMMIT is invisible to the sweep, and the termination is invisible to any
// compensating read, which still sees the uncommitted-deleted session row. The termination deletes
// the session row before its code sweep, so both sides lock the same session row before the insert
// or sweep runs and one of them waits: either this transaction waits and AcquireUserSessionRow
// finds the session gone, so nothing is issued, or the termination waits and its code sweep runs
// after this insert committed, so the code it hands the client is marked revoked and redemption
// answers invalid_grant.
//
// Paths that verify user or remembered-browser state under lock acquire those locks ahead of the
// session row in the repository's shared lock order:
//   - an ordinary code claiming a level-2 proof locks the user row first (Level2Evidence.Recheck) before
//     AcquireUserSessionRow (#542);
//   - a marked optional code (issueMarkedOptionalAuthCode) acquires user (FOR UPDATE, with any
//     claimed OTP recheck) -> settings (shared) -> client (policy shared) -> exact remembered-browser
//     entry (FOR UPDATE) -> session row (AcquireUserSessionRow) before sampling time and inserting
//     (#1172 decisions 5 and 8).
//
// Concurrent transactions on the same account can still deadlock on MySQL, PostgreSQL or SQL
// Server; the loser is rolled back with nothing half applied and rerun by RunInTransaction,
// bounded, before the error surfaces. SQLite has one connection and cannot deadlock (#301).
func (ci *CodeIssuer) IssueAuthCode(ctx context.Context, tx *sql.Tx, input *CreateCodeInput) (*record.Code, error) {
	if tx == nil {
		return nil, errs.New("issuing an authorization code requires a transaction: the locks it acquires, including the session row before insertion, are released by an autocommitted statement")
	}

	// Refused before any statement, as the implicit arm refuses the same ceremony in
	// authflow.Issuance: every ceremony that reaches issuance carries its auth time, so a missing
	// one is a defect, and the clock in its place would be a claim that the user had just
	// authenticated.
	if input.AuthenticatedAt == nil || input.AuthenticatedAt.IsZero() {
		return nil, errs.Errorf("the ceremony for user %v has no auth time to issue an authorization code with",
			input.UserID)
	}

	if isMarkedOptionalCode(input.ACRLevel, input.AuthMethods) || input.RememberedBrowser != nil {
		return ci.issueMarkedOptionalAuthCode(ctx, tx, input)
	}

	// A code naming a level-2 proof is issued only while the user still holds a level-2 method at
	// the recorded generation under the active policy, asked on the user under the user's row lock,
	// first in this transaction. /auth/issue asked a moment ago, but a removal committing since
	// would otherwise see this code inserted after it, claiming level-2 proof, and redemption would
	// not notice: a removal does not move the authentication generation it checks (#542, #1109
	// decision 6, #1110 decision 1).
	if err := input.Level2Evidence.RecheckWithRegistry(ctx, ci.database, tx, input.UserID, ci.registryOrDefault()); err != nil {
		return nil, err
	}

	// Existence only, deliberately. Ownership and the two timeouts were asked by the caller a few
	// statements ago and are not re-asked here: the only thing this narrower question misses is an
	// idle timeout elapsing in the microseconds between the two, and buying that would cost a
	// SELECT on every authorization code issued (#139 decision 7).
	live, err := ci.database.AcquireUserSessionRow(ctx, tx, input.SessionIdentifier)
	if err != nil {
		return nil, err
	}
	if !live {
		// No code row is written at all, so nothing is left behind to reap.
		return nil, errs.WithStack(ErrIssuingSessionGone)
	}

	return ci.createAuthCode(ctx, tx, input)
}

// createAuthCode inserts one authorization code. Both of its statements run on tx, which
// IssueAuthCode was handed: the insert has to be ordered against a concurrent session termination,
// and the client lookup has to join it because sqlitedb sets SetMaxOpenConns(1), so a
// nil-transaction read issued while tx holds the single connection waits for a connection tx itself
// owns. That is a hang rather than an error, so neither statement may be reverted to nil (#139).
// input.AuthenticatedAt is set: IssueAuthCode refused a nil or zero one.
func (ci *CodeIssuer) createAuthCode(ctx context.Context, tx *sql.Tx, input *CreateCodeInput) (*record.Code, error) {
	client, err := ci.database.GetClientByClientIdentifier(ctx, tx, input.ClientID)
	if err != nil {
		return nil, err
	}

	// A client the ceremony started against can be gone by the time this runs, and since #139 that
	// is a reliable schedule rather than a narrow race: issuance takes a shared lock on the client
	// row, so a deletion that got there first makes this transaction WAIT and then proceed into
	// this lookup, which now finds nothing. Dereferencing it for client.ID below was a panic, so
	// the condition is answered as an error and the caller answers it the way it answers a session
	// that has gone (#248 part 5).
	if client == nil {
		return nil, errs.WithStack(ErrIssuingClientGone)
	}

	// A rename of the client revokes its codes in the rename's transaction (#710 decision 5), and
	// the lookup above is a plain read, which on PostgreSQL and MySQL, and on SQL Server with
	// READ_COMMITTED_SNAPSHOT on, answers the identifier as last committed without waiting for a
	// rename that holds the row. A code inserted after that rename's sweep would then be left live,
	// redeemable under the identifier the rename gave. So the row is read again under a shared lock
	// held to the end of this transaction: either this code commits before the rename can change the
	// row and the rename's sweep finds it, or the rename commits first, this read waits for it, and
	// the identifier is no longer the one the ceremony named, so nothing is issued (#866).
	held, err := ci.database.GetClientByIDForShare(ctx, tx, client.ID)
	if err != nil {
		return nil, err
	}
	if held == nil || held.ClientIdentifier != client.ClientIdentifier {
		return nil, errs.WithStack(ErrIssuingClientGone)
	}

	return ci.insertAuthCode(ctx, tx, input, held)
}

// issueMarkedOptionalAuthCode protects a level2_optional authorization code carrying the
// remembered_browser marker through insertion in decision 5's lock order (#1172 decision 8):
//
//  1. AcquireLocksTx: involved user (FOR UPDATE, rechecking any claimed OTP), settings (shared),
//     and client (policy shared lock, which also serializes against client rename and deletion
//     #866).
//  2. AcquireEntryLockTx: exact presented remembered-browser entry (FOR UPDATE) before the session.
//  3. AcquireUserSessionRow + GetUserSessionBySessionIdentifier: exclusive session lock followed
//     by the first ordinary read so MySQL REPEATABLE READ observes every committed change after
//     all lock waits.
//  4. Sample now once after waits; refuse disabled user (ErrIssuingUserDisabled) and invalid
//     session (ErrIssuingSessionInvalid).
//  5. Confirm the presented cookie/entry against locked rows via ConfirmSkipReuseTx (no max_age,
//     no password cap, no last_used_at write) and run EvaluatePolicy (PurposeIssueBoundSkip or
//     PurposeReuse) against the locked rows.
//  6. Insert the authorization code row using the already-locked client row.
func (ci *CodeIssuer) issueMarkedOptionalAuthCode(ctx context.Context, tx *sql.Tx, input *CreateCodeInput) (*record.Code, error) {
	rb := input.RememberedBrowser
	if rb == nil || rb.SettingsID <= 0 || rb.ClientRowID <= 0 || rb.EvaluatePolicy == nil {
		return nil, errs.WithStack(ErrIssuingRememberedBrowserDenied)
	}
	if input.UserID <= 0 ||
		input.ACRLevel != record.ACRLevel2Optional ||
		!ceremony.IsCanonicalRememberedBrowserMethods(input.AuthMethods) {
		return nil, errs.WithStack(ErrIssuingRememberedBrowserDenied)
	}

	registry := ci.registryOrDefault()
	lockReq := rememberedbrowser.LockRequest{
		UserIDs:        []int64{input.UserID},
		SettingsID:     rb.SettingsID,
		ClientID:       rb.ClientRowID,
		Level2Evidence: input.Level2Evidence,
		Registry:       registry,
	}
	if input.Level2Evidence.Claimed {
		lockReq.Level2EvidenceUserID = input.UserID
	}
	locks, err := rememberedbrowser.AcquireLocksTx(ctx, ci.database, tx, lockReq)
	if err != nil {
		return nil, err
	}

	if locks.Client == nil || locks.Client.ClientIdentifier != input.ClientID {
		return nil, errs.WithStack(ErrIssuingClientGone)
	}
	if locks.Settings == nil {
		return nil, errs.WithStack(ErrIssuingRememberedBrowserDenied)
	}
	user := locks.User(input.UserID)
	if user == nil {
		return nil, errs.Errorf("user %v not found", input.UserID)
	}
	lockedMethodPolicy, policyErr := registry.ResolveClientPolicy(ctx, locks.Settings, locks.Client)
	if policyErr != nil {
		return nil, policyErr
	}
	if rb.FreshLevel1Method != "" &&
		!registry.FreshLevel1ProofAllowed(lockedMethodPolicy.Usable, rb.FreshLevel1Method, input.AuthMethods, user) {
		return nil, errs.WithStack(signinmethods.ErrFreshProofDisallowed)
	}

	lockedEntry, err := rememberedbrowser.AcquireEntryLockTx(ctx, ci.database, tx, locks, input.UserID, rb.PresentedSecret)
	if err != nil {
		return nil, err
	}

	live, err := ci.database.AcquireUserSessionRow(ctx, tx, input.SessionIdentifier)
	if err != nil {
		return nil, err
	}
	if !live {
		return nil, errs.WithStack(ErrIssuingSessionGone)
	}
	session, err := ci.database.GetUserSessionBySessionIdentifier(ctx, tx, input.SessionIdentifier)
	if err != nil {
		return nil, err
	}
	if session == nil {
		return nil, errs.WithStack(ErrIssuingSessionGone)
	}

	now := ci.currentTime()

	if !user.Enabled {
		return nil, errs.WithStack(ErrIssuingUserDisabled)
	}
	if session.UserID != input.UserID {
		return nil, errs.WithStack(ErrIssuingSessionInvalid)
	}
	idleTimeout, maxLifetime := locks.Settings.UserSessionLifetimes(session)
	if session.AuthTime.IsZero() || !session.IsValid(now, idleTimeout, maxLifetime, nil) {
		return nil, errs.WithStack(ErrIssuingSessionInvalid)
	}
	if session.AuthStateGeneration != user.AuthStateGeneration || input.AuthStateGeneration != user.AuthStateGeneration {
		return nil, errs.WithStack(ErrIssuingSessionInvalid)
	}

	lockedPolicy := rememberedbrowser.Policy{
		Enabled:      locks.Settings.RememberBrowserEnabled,
		LifetimeDays: locks.Settings.RememberBrowserLifetimeDays,
	}
	if lockedPolicy.Validate() != nil {
		return nil, errs.WithStack(ErrIssuingRememberedBrowserDenied)
	}

	reuseRes, err := rememberedbrowser.ConfirmSkipReuseTx(tx, locks, lockedEntry, rememberedbrowser.SkipReuseRequest{
		UserID:           input.UserID,
		Policy:           lockedPolicy,
		ClientAllowed:    locks.Client.AllowRememberedBrowser,
		ReuseAllowed:     true,
		Purpose:          rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
		Ceremony:         rememberedbrowser.CeremonyActive,
		OTPSetupRequired: rb.OTPSetupRequired,
		Session:          session,
		SessionStale:     false,
		RequestedMaxAge:  nil,
		PresentedSecret:  rb.PresentedSecret,
		Now:              now,
	})
	if err != nil {
		return nil, err
	}
	if !reuseRes.Confirmed || !rb.EvaluatePolicy(now, locks.Settings, locks.Client, user, session, true) {
		return nil, errs.WithStack(ErrIssuingRememberedBrowserDenied)
	}

	return ci.insertAuthCode(ctx, tx, input, locks.Client)
}

func (ci *CodeIssuer) insertAuthCode(ctx context.Context, tx *sql.Tx, input *CreateCodeInput, client *record.Client) (*record.Code, error) {
	responseMode := input.ResponseMode
	if responseMode == "" {
		responseMode = "query"
	}

	space := regexp.MustCompile(`\s+`)

	var scope string
	if len(input.ConsentedScope) > 0 {
		scope = space.ReplaceAllString(input.ConsentedScope, " ")
	} else {
		scope = space.ReplaceAllString(input.Scope, " ")
	}
	scope = strings.TrimSpace(scope)

	authCode := strings.ReplaceAll(uuid.New(), "-", "") + securerandom.String(96)
	authCodeHash := hashutil.HashString(authCode)
	// Handle PKCE fields - store as NULL if not provided
	var codeChallenge, codeChallengeMethod sql.NullString
	if input.CodeChallenge != "" {
		codeChallenge = sql.NullString{String: input.CodeChallenge, Valid: true}
		codeChallengeMethod = sql.NullString{String: input.CodeChallengeMethod, Valid: true}
	}
	// NULL for a code bound to no key, as every code issued before dpop_jkt existed reads.
	dpopJkt := sql.NullString{String: input.DPoPJkt, Valid: input.DPoPJkt != ""}

	code := &record.Code{
		Code:                authCode,
		CodeHash:            authCodeHash,
		ClientID:            client.ID,
		AuthenticatedAt:     *input.AuthenticatedAt,
		UserID:              input.UserID,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		DPoPJkt:             dpopJkt,
		RedirectURI:         input.RedirectURI,
		Scope:               scope,
		State:               input.State,
		Nonce:               input.Nonce,
		// The header is bounded here, at the one writer of codes.user_agent, rather than where
		// it is read off the request: a browser sending more than the 512 bytes the column
		// holds otherwise makes this insert fail, and /auth/issue answers 500 to it after a
		// completed ceremony. PostgreSQL and MySQL refuse the length, and both also refuse a
		// stray latin1 byte, which RFC 9110 10.1.5 permits in a User-Agent; Bound handles both
		// (#281).
		UserAgent:    useragent.BoundRaw(input.UserAgent),
		ResponseMode: responseMode,
		IPAddress:    input.IPAddress,
		ACRLevel:     input.ACRLevel,
		// Project the final ordered AMR list (including any derived mfa summary) once at code
		// issuance, after proof and skip checks, and store it on the code so redemption and every
		// refresh reproduce it verbatim across upgrades and rollbacks (#1109 decisions 1 and 4).
		AuthMethods:       ci.registryOrDefault().ProjectAMRString(input.AuthMethods),
		SessionIdentifier: input.SessionIdentifier,
		Used:              false,
		// From the AuthContext, which captured it when this ceremony authenticated.
		// Redemption compares it against the user's current value, so a code issued by a
		// ceremony that straddled a credential change is rejected (#106 decision 11).
		AuthStateGeneration: input.AuthStateGeneration,
	}

	err := ci.database.CreateCode(ctx, tx, code)
	if err != nil {
		return nil, err
	}

	return code, nil
}
