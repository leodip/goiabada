package rememberedbrowser

import (
	"context"
	"database/sql"
	"encoding"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

var (
	_ fmt.Stringer     = SkipReference{}
	_ fmt.GoStringer   = SkipReference{}
	_ slog.LogValuer   = SkipReference{}
	_ json.Marshaler   = SkipReference{}
	_ json.Unmarshaler = (*SkipReference)(nil)

	_ encoding.TextMarshaler = LockedEntry{}
	_ json.Marshaler         = LockedEntry{}
	_ gob.GobEncoder         = LockedEntry{}
	_ fmt.Stringer           = LockedEntry{}
	_ fmt.GoStringer         = LockedEntry{}
	_ slog.LogValuer         = LockedEntry{}
)

// SkipPurpose identifies why a ceremony is asking to rely on a remembered browser (#1169 decision 6).
// Only SkipPurposeOptionalTOTPSignIn is approved; the zero value and all other purposes fail closed.
type SkipPurpose string

const (
	// SkipPurposeOptionalTOTPSignIn is an ordinary sign-in where optional TOTP may be skipped by a
	// remembered browser.
	SkipPurposeOptionalTOTPSignIn SkipPurpose = "optional_totp_sign_in"
	// SkipPurposeMandatoryTOTP is a flow requiring TOTP where remembered-browser skips are refused.
	SkipPurposeMandatoryTOTP SkipPurpose = "mandatory_totp"
	// SkipPurposeSensitiveAction is a sensitive account/admin action that cannot rely on a skip.
	SkipPurposeSensitiveAction SkipPurpose = "sensitive_action"
)

// SkipProof carries the trusted sign-in evidence required for selecting or confirming a new
// remembered-browser TOTP skip (#1169 decisions 4 and 6).
type SkipProof struct {
	Purpose             SkipPurpose
	Ceremony            CeremonyStatus
	PasswordVerifiedAt  time.Time
	OTPSetupRequired    bool
	AuthStateGeneration *int64
	OTPConfigGeneration *int64
}

func (p SkipProof) hasRequiredFields(now time.Time) bool {
	if p.Purpose != SkipPurposeOptionalTOTPSignIn {
		return false
	}
	if p.Ceremony != CeremonyActive {
		return false
	}
	if p.OTPSetupRequired {
		return false
	}
	if p.PasswordVerifiedAt.IsZero() {
		return false
	}
	if now.UTC().After(p.PasswordVerifiedAt.UTC().Add(ceremony.PasswordProofMaxAge)) {
		return false
	}
	if p.AuthStateGeneration == nil || p.OTPConfigGeneration == nil {
		return false
	}
	return true
}

func (p SkipProof) validForUser(user *record.User, now time.Time) bool {
	if !p.hasRequiredFields(now) {
		return false
	}
	if !IsUserEligible(user) {
		return false
	}
	if *p.AuthStateGeneration != user.AuthStateGeneration || *p.OTPConfigGeneration != user.OTPConfigGeneration {
		return false
	}
	return true
}

// SkipReference is an opaque, non-authorizing reference returned by read-only skip selection
// (#1169 decision 6). It carries no cookie secret or digest and grants no authority on its own:
// final confirmation under lock still requires this ceremony's fresh password proof, approved
// purpose and policy, current generations, and the same entry and cookie presented again.
type SkipReference struct {
	selected            bool
	userID              int64
	managementID        string
	authStateGeneration int64
	otpConfigGeneration int64
}

// IsSelected reports whether read-only selection found an active candidate for the owner.
func (r SkipReference) IsSelected() bool {
	return r.selected
}

func (r SkipReference) String() string       { return redactedSecret }
func (r SkipReference) GoString() string     { return redactedSecret }
func (r SkipReference) LogValue() slog.Value { return slog.StringValue(redactedSecret) }

type skipReferenceWire struct {
	UserID              *int64  `json:"user_id"`
	ManagementID        *string `json:"management_id"`
	AuthStateGeneration *int64  `json:"auth_state_generation"`
	OTPConfigGeneration *int64  `json:"otp_config_generation"`
}

// MarshalJSON encodes a selected SkipReference's non-secret reference metadata for server-side
// ceremony persistence in #1172. Unselected references encode as null. No cookie secret or digest
// is ever held or serialized.
func (r SkipReference) MarshalJSON() ([]byte, error) {
	if !r.selected || r.userID <= 0 || !record.IsCanonicalRememberedBrowserManagementID(r.managementID) {
		return []byte("null"), nil
	}
	userID := r.userID
	managementID := r.managementID
	authGen := r.authStateGeneration
	otpGen := r.otpConfigGeneration
	return json.Marshal(skipReferenceWire{
		UserID:              &userID,
		ManagementID:        &managementID,
		AuthStateGeneration: &authGen,
		OTPConfigGeneration: &otpGen,
	})
}

// UnmarshalJSON decodes a SkipReference from server-side ceremony storage, failing closed to the
// unselected zero value on null, missing, negative, or noncanonical fields.
func (r *SkipReference) UnmarshalJSON(raw []byte) error {
	*r = SkipReference{}
	var wire *skipReferenceWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	if wire == nil ||
		wire.UserID == nil || *wire.UserID <= 0 ||
		wire.ManagementID == nil || !record.IsCanonicalRememberedBrowserManagementID(*wire.ManagementID) ||
		wire.AuthStateGeneration == nil || *wire.AuthStateGeneration < 0 ||
		wire.OTPConfigGeneration == nil || *wire.OTPConfigGeneration < 0 {
		return nil
	}
	*r = SkipReference{
		selected:            true,
		userID:              *wire.UserID,
		managementID:        *wire.ManagementID,
		authStateGeneration: *wire.AuthStateGeneration,
		otpConfigGeneration: *wire.OTPConfigGeneration,
	}
	return nil
}

// skipSelectionDatabase is the narrow read-only port for SelectSkipCandidate.
type skipSelectionDatabase interface {
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// SkipSelectionRequest carries the inputs to read-only remembered-browser skip selection (#1169
// decision 6). UserID must be the already-authenticated owner; no cookie identifies a user.
type SkipSelectionRequest struct {
	UserID          int64
	PresentedSecret Secret
	Policy          Policy
	ClientAllowed   bool
	Proof           SkipProof
	Now             time.Time
}

// SelectSkipCandidate performs a read-only lookup for an active remembered-browser entry belonging
// to req.UserID and returns an opaque, non-authorizing SkipReference (#1169 decision 6).
//
// Lookup errors propagate and never authorize a skip. Missing, foreign, stale, expired, disabled,
// disallowed, or non-qualifying inputs fail closed with an unselected zero SkipReference and nil
// error without modifying any row or recording last use.
func SelectSkipCandidate(ctx context.Context, db skipSelectionDatabase, req SkipSelectionRequest) (SkipReference, error) {
	if req.UserID <= 0 {
		return SkipReference{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if req.Now.IsZero() {
		return SkipReference{}, errs.Wrap(ErrMissingEligibilityFacts, "evaluation instant is required")
	}
	if err := req.Policy.Validate(); err != nil {
		return SkipReference{}, err
	}

	if !req.Policy.Enabled || !req.ClientAllowed || req.PresentedSecret.IsZero() || !req.Proof.hasRequiredFields(req.Now) {
		return SkipReference{}, nil
	}

	row, err := db.GetRememberedBrowserBySecretHash(ctx, nil, req.PresentedSecret.Digest())
	if err != nil {
		return SkipReference{}, err
	}
	if row == nil || row.UserID != req.UserID {
		return SkipReference{}, nil
	}

	user, err := db.GetUserByID(ctx, nil, req.UserID)
	if err != nil {
		return SkipReference{}, err
	}
	if !req.Proof.validForUser(user, req.Now) {
		return SkipReference{}, nil
	}
	if _, active := EvaluateEntryActive(row, user, req.Policy, req.Now); !active {
		return SkipReference{}, nil
	}

	return SkipReference{
		selected:            true,
		userID:              row.UserID,
		managementID:        row.ManagementID,
		authStateGeneration: user.AuthStateGeneration,
		otpConfigGeneration: user.OTPConfigGeneration,
	}, nil
}

// entryLockDatabase is the narrow port required by AcquireEntryLockTx to lock the exact
// remembered-browser row matching a presented cookie secret inside the caller's transaction
// (#1169 decisions 7 and 10).
type entryLockDatabase interface {
	GetRememberedBrowserBySecretHashForUpdate(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
}

// LockedEntry holds the current locking read of the remembered_browsers row acquired after
// AcquireLocksTx (users -> settings -> client) and before any replaced or reused session lock
// (AcquireUserSessionRow) (#1169 decisions 7 and 10).
//
// Its fields are unexported, redacted across formatting and slog, and refused by serialization
// because it retains the presented Secret for exact verification at final confirmation.
type LockedEntry struct {
	acquired bool
	userID   int64
	secret   Secret
	row      *record.RememberedBrowser
}

func (l LockedEntry) String() string       { return redactedSecret }
func (l LockedEntry) GoString() string     { return redactedSecret }
func (l LockedEntry) LogValue() slog.Value { return slog.StringValue(redactedSecret) }
func (l LockedEntry) MarshalText() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}
func (l LockedEntry) MarshalJSON() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}
func (l LockedEntry) GobEncode() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

// AcquireEntryLockTx acquires the exact remembered_browsers row lock for presentedSecret inside
// tx after AcquireLocksTx has locked userID (and any needed settings/client rows) and before the
// caller acquires any replaced or reused session lock (#1169 decisions 7 and 10).
//
// Using GetRememberedBrowserBySecretHashForUpdate issues a current locking read on
// multi-connection engines so waits on earlier locks never expose a stale MySQL snapshot. A zero
// presentedSecret issues no query and returns an acquired empty LockedEntry.
func AcquireEntryLockTx(ctx context.Context, db entryLockDatabase, tx *sql.Tx, locks AcquiredLocks, userID int64, presentedSecret Secret) (LockedEntry, error) {
	if tx == nil {
		return LockedEntry{}, errs.Wrap(ErrMissingEligibilityFacts, "locking a remembered-browser entry requires a transaction")
	}
	if userID <= 0 {
		return LockedEntry{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if !slices.Contains(locks.UserOrder, userID) {
		return LockedEntry{}, errs.Wrap(ErrMissingEligibilityFacts, "user must be locked via AcquireLocksTx before locking a remembered-browser entry")
	}
	if presentedSecret.IsZero() {
		return LockedEntry{acquired: true, userID: userID}, nil
	}

	row, err := db.GetRememberedBrowserBySecretHashForUpdate(ctx, tx, presentedSecret.Digest())
	if err != nil {
		return LockedEntry{}, err
	}
	return LockedEntry{
		acquired: true,
		userID:   userID,
		secret:   presentedSecret,
		row:      row,
	}, nil
}

// PendingLastUse carries the confirmed new-skip instant and exact owned entry identity produced by
// ConfirmNewSkipTx for separate post-save monotonic bookkeeping (#1169 decision 6).
//
// Only ConfirmNewSkipTx constructs a non-zero PendingLastUse; creation, selection, refusal,
// abandonment, and SSO reuse never produce one.
type PendingLastUse struct {
	valid        bool
	userID       int64
	managementID string
	usedAt       time.Time
}

// IsZero reports whether p carries no pending last-use update.
func (p PendingLastUse) IsZero() bool {
	return !p.valid || p.userID <= 0 || !record.IsCanonicalRememberedBrowserManagementID(p.managementID) || p.usedAt.IsZero()
}

// UsedAt returns the UTC microsecond skip instant carried by p, or the zero time when IsZero.
func (p PendingLastUse) UsedAt() time.Time {
	if p.IsZero() {
		return time.Time{}
	}
	return p.usedAt
}

// NewSkipRequest carries the inputs to ConfirmNewSkipTx inside the caller's locked binding
// transaction after AcquireLocksTx, AcquireEntryLockTx, and any replaced or reused session lock
// wait have completed and Now has been sampled (#1169 decisions 6, 7 and 10).
type NewSkipRequest struct {
	UserID          int64
	Policy          Policy
	ClientAllowed   bool
	Proof           SkipProof
	Reference       SkipReference
	PresentedSecret Secret
	Now             time.Time
}

// NewSkipResult holds the attempt-local outcome of ConfirmNewSkipTx (#1169 decision 6).
//
// Callers must discard it on any rollback, retry, failed/uncertain commit, or failed browser
// session save. Only after both the binding transaction commits and the browser session save
// succeeds may the caller pass it to PublishSkipLastUse.
type NewSkipResult struct {
	Confirmed bool
	Entry     *ActiveEntry
	LastUse   PendingLastUse
}

// SessionManagementID returns the nullable 32-character management ID snapshot to stamp onto a
// newly created user session (or bind via BindSessionAssociationTx) when Confirmed is true, or an
// invalid sql.NullString otherwise (#1169 decision 3).
func (r *NewSkipResult) SessionManagementID() sql.NullString {
	if r == nil || !r.Confirmed || r.Entry == nil || !record.IsCanonicalRememberedBrowserManagementID(r.Entry.ManagementID) {
		return sql.NullString{}
	}
	return sql.NullString{String: r.Entry.ManagementID, Valid: true}
}

// Discard clears the attempt-local confirmation outcome and any pending last-use bookkeeping.
func (r *NewSkipResult) Discard() {
	if r == nil {
		return
	}
	r.Confirmed = false
	r.Entry = nil
	r.LastUse = PendingLastUse{}
}

// ConfirmNewSkipTx evaluates the final conditions for a new remembered-browser TOTP skip inside
// the caller's locked binding transaction after all required waits (users, settings, client, entry,
// and any replaced or reused session lock) have passed and req.Now has been sampled (#1169
// decisions 4, 6, 7 and 10).
//
// Current deployment policy (enabled flag and 1–90 day lifetime cap) and client permission come
// from locks.Settings and locks.Client; req.Policy and req.ClientAllowed can only further restrict
// them. It requires this ceremony's fresh password proof (within ceremony.PasswordProofMaxAge of
// post-wait req.Now) for the owner, the approved purpose and enabled policy, allowed client,
// current generations, a matching live SkipReference, and the same entry and cookie presented
// again. It writes nothing to remembered_browsers (never advancing last_used_at or renewing
// expires_at) and never credits OTP or touches OTP counters.
func ConfirmNewSkipTx(tx *sql.Tx, locks AcquiredLocks, lockedEntry LockedEntry, req NewSkipRequest) (NewSkipResult, error) {
	if tx == nil {
		return NewSkipResult{}, errs.Wrap(ErrMissingEligibilityFacts, "confirming a remembered-browser skip requires a transaction")
	}
	if req.UserID <= 0 {
		return NewSkipResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if req.Now.IsZero() {
		return NewSkipResult{}, errs.Wrap(ErrMissingEligibilityFacts, "evaluation instant is required")
	}
	if err := req.Policy.Validate(); err != nil {
		return NewSkipResult{}, err
	}
	if !slices.Contains(locks.UserOrder, req.UserID) {
		return NewSkipResult{}, errs.Wrap(ErrMissingEligibilityFacts, "signing-in user must be locked via AcquireLocksTx before confirming skip")
	}
	if locks.Settings == nil {
		return NewSkipResult{}, errs.Wrap(ErrMissingEligibilityFacts, "settings must be locked via AcquireLocksTx before confirming skip")
	}
	if locks.Client == nil {
		return NewSkipResult{}, errs.Wrap(ErrMissingEligibilityFacts, "client must be locked via AcquireLocksTx before confirming skip")
	}
	lockedPolicy, err := policyFromSettings(locks.Settings)
	if err != nil {
		return NewSkipResult{}, err
	}
	if !lockedEntry.acquired || lockedEntry.userID != req.UserID {
		return NewSkipResult{}, errs.Wrap(ErrMissingEligibilityFacts, "remembered-browser entry must be locked via AcquireEntryLockTx before confirming skip")
	}

	effectivePolicy := restrictPolicy(lockedPolicy, req.Policy)
	clientAllowed := locks.Client.AllowRememberedBrowser && req.ClientAllowed
	if !effectivePolicy.Enabled || !clientAllowed {
		return NewSkipResult{}, nil
	}
	if !req.Reference.selected || req.Reference.userID != req.UserID || !record.IsCanonicalRememberedBrowserManagementID(req.Reference.managementID) {
		return NewSkipResult{}, nil
	}
	if req.PresentedSecret.IsZero() || !lockedEntry.secret.Equal(req.PresentedSecret) {
		return NewSkipResult{}, nil
	}
	if lockedEntry.row == nil || lockedEntry.row.UserID != req.UserID || lockedEntry.row.ManagementID != req.Reference.managementID {
		return NewSkipResult{}, nil
	}

	user := locks.User(req.UserID)
	if !req.Proof.validForUser(user, req.Now) {
		return NewSkipResult{}, nil
	}
	if req.Reference.authStateGeneration != user.AuthStateGeneration || req.Reference.otpConfigGeneration != user.OTPConfigGeneration {
		return NewSkipResult{}, nil
	}

	nowUTC := req.Now.UTC().Truncate(time.Microsecond)
	active, ok := EvaluateEntryActive(lockedEntry.row, user, effectivePolicy, nowUTC)
	if !ok {
		return NewSkipResult{}, nil
	}

	entryCopy := active
	return NewSkipResult{
		Confirmed: true,
		Entry:     &entryCopy,
		LastUse: PendingLastUse{
			valid:        true,
			userID:       req.UserID,
			managementID: active.ManagementID,
			usedAt:       nowUTC,
		},
	}, nil
}

// sessionBindingDatabase is the narrow port required by BindSessionAssociationTx and
// ClearSessionAssociationTx inside the caller's locked transaction (#1169 decisions 3 and 6).
type sessionBindingDatabase interface {
	SetUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64, managementID string) (bool, error)
	ClearUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64) (bool, error)
}

// SessionBindingRequest carries the locked owned session and confirmation context for associating
// an existing session with a confirmed remembered-browser entry inside the caller's transaction
// (#1169 decisions 3, 6 and 10).
type SessionBindingRequest struct {
	UserID       int64
	Session      *record.UserSession
	SessionStale bool
	ManagementID string
	Now          time.Time
}

// BindSessionAssociationTx records a confirmed remembered-browser management ID snapshot on an
// existing locked, live, owned session inside tx (#1169 decisions 3 and 6).
//
// Stale sessions (marked stale by the caller's ordering check, behind the user's
// AuthStateGeneration, or past idle/max lifetimes under locks.Settings), foreign sessions, disabled
// accounts, and noncanonical management IDs are refused without writing so a stale or foreign
// session can never acquire an association. Rolling back tx undoes the binding atomically.
func BindSessionAssociationTx(ctx context.Context, db sessionBindingDatabase, tx *sql.Tx, locks AcquiredLocks, req SessionBindingRequest) (bool, error) {
	if tx == nil {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "binding a session remembered-browser association requires a transaction")
	}
	if req.UserID <= 0 {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if req.Now.IsZero() {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "evaluation instant is required")
	}
	if !slices.Contains(locks.UserOrder, req.UserID) {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "user must be locked via AcquireLocksTx before binding a session association")
	}
	if locks.Settings == nil {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "settings must be locked via AcquireLocksTx before binding a session association")
	}

	if req.Session == nil || req.Session.ID <= 0 || req.SessionStale {
		return false, nil
	}
	if req.Session.UserID != req.UserID {
		return false, nil
	}
	if !record.IsCanonicalRememberedBrowserManagementID(req.ManagementID) {
		return false, nil
	}

	user := locks.User(req.UserID)
	if user == nil || !user.Enabled {
		return false, nil
	}
	if req.Session.AuthStateGeneration != user.AuthStateGeneration {
		return false, nil
	}

	idleTimeout, maxLifetime := locks.Settings.UserSessionLifetimes(req.Session)
	if !req.Session.IsValid(req.Now.UTC(), idleTimeout, maxLifetime, nil) {
		return false, nil
	}

	return db.SetUserSessionRememberedBrowserManagementID(ctx, tx, req.Session.ID, req.UserID, req.ManagementID)
}

// ClearSessionAssociationTx clears the remembered-browser management ID snapshot on an existing
// locked, owned, non-stale session inside tx (#1169 decision 3). Foreign, stale, or missing
// sessions are refused without writing.
func ClearSessionAssociationTx(ctx context.Context, db sessionBindingDatabase, tx *sql.Tx, locks AcquiredLocks, userID int64, session *record.UserSession, sessionStale bool) (bool, error) {
	if tx == nil {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "clearing a session remembered-browser association requires a transaction")
	}
	if userID <= 0 {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if !slices.Contains(locks.UserOrder, userID) {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "user must be locked via AcquireLocksTx before clearing a session association")
	}
	if session == nil || session.ID <= 0 || sessionStale || session.UserID != userID {
		return false, nil
	}
	return db.ClearUserSessionRememberedBrowserManagementID(ctx, tx, session.ID, userID)
}

// SkipReuseRequest carries the inputs to ConfirmSkipReuseTx inside the caller's locked transaction
// after AcquireLocksTx, AcquireEntryLockTx, and AcquireUserSessionRow (plus session read) have
// completed and Now has been sampled (#1169 decisions 3, 6, 7 and 10).
type SkipReuseRequest struct {
	UserID           int64
	Policy           Policy
	ClientAllowed    bool
	ReuseAllowed     bool
	Purpose          SkipPurpose
	Ceremony         CeremonyStatus
	OTPSetupRequired bool
	Session          *record.UserSession
	SessionStale     bool
	RequestedMaxAge  *int64
	PresentedSecret  Secret
	Now              time.Time
}

// SkipReuseResult holds the attempt-local outcome of ConfirmSkipReuseTx (#1169 decision 6).
// Reuse intentionally produces no PendingLastUse because SSO reuse never updates last_used_at.
type SkipReuseResult struct {
	Confirmed bool
	Entry     *ActiveEntry
}

// ConfirmSkipReuseTx evaluates whether an existing live, owned, marked user session may reuse its
// associated remembered-browser skip inside the caller's locked transaction after all waits have
// passed and req.Now has been sampled (#1169 decisions 3, 6, 7 and 10).
//
// Current deployment policy (enabled flag and 1–90 day lifetime cap) and client permission come
// from locks.Settings and locks.Client; req.Policy and req.ClientAllowed can only further restrict
// them. It requires matching owner, live session (valid idle/max/max_age lifetimes and current
// generations), canonical marked RememberedBrowserManagementID matching the locked active entry,
// the presented cookie for that exact entry, enabled policy, client permission, reuse permission,
// approved purpose, and active ceremony. Unmarked, mismatched, and dangling associations fail
// closed without modifying the session or entry and never produce last-use bookkeeping.
func ConfirmSkipReuseTx(tx *sql.Tx, locks AcquiredLocks, lockedEntry LockedEntry, req SkipReuseRequest) (SkipReuseResult, error) {
	if tx == nil {
		return SkipReuseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "confirming remembered-browser reuse requires a transaction")
	}
	if req.UserID <= 0 {
		return SkipReuseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if req.Now.IsZero() {
		return SkipReuseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "evaluation instant is required")
	}
	if err := req.Policy.Validate(); err != nil {
		return SkipReuseResult{}, err
	}
	if !slices.Contains(locks.UserOrder, req.UserID) {
		return SkipReuseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user must be locked via AcquireLocksTx before confirming reuse")
	}
	if locks.Settings == nil {
		return SkipReuseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "settings must be locked via AcquireLocksTx before confirming reuse")
	}
	if locks.Client == nil {
		return SkipReuseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "client must be locked via AcquireLocksTx before confirming reuse")
	}
	lockedPolicy, err := policyFromSettings(locks.Settings)
	if err != nil {
		return SkipReuseResult{}, err
	}
	if !lockedEntry.acquired || lockedEntry.userID != req.UserID {
		return SkipReuseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "remembered-browser entry must be locked via AcquireEntryLockTx before confirming reuse")
	}

	effectivePolicy := restrictPolicy(lockedPolicy, req.Policy)
	clientAllowed := locks.Client.AllowRememberedBrowser && req.ClientAllowed
	if !effectivePolicy.Enabled || !clientAllowed || !req.ReuseAllowed {
		return SkipReuseResult{}, nil
	}
	if req.Purpose != SkipPurposeOptionalTOTPSignIn || req.Ceremony != CeremonyActive || req.OTPSetupRequired {
		return SkipReuseResult{}, nil
	}
	if req.PresentedSecret.IsZero() || !lockedEntry.secret.Equal(req.PresentedSecret) {
		return SkipReuseResult{}, nil
	}
	if req.Session == nil || req.Session.ID <= 0 || req.SessionStale {
		return SkipReuseResult{}, nil
	}
	if req.Session.UserID != req.UserID {
		return SkipReuseResult{}, nil
	}
	if !req.Session.RememberedBrowserManagementID.Valid || !record.IsCanonicalRememberedBrowserManagementID(req.Session.RememberedBrowserManagementID.String) {
		return SkipReuseResult{}, nil
	}

	user := locks.User(req.UserID)
	if !IsUserEligible(user) {
		return SkipReuseResult{}, nil
	}
	if req.Session.AuthStateGeneration != user.AuthStateGeneration || req.Session.OTPConfigGeneration != user.OTPConfigGeneration {
		return SkipReuseResult{}, nil
	}

	nowUTC := req.Now.UTC().Truncate(time.Microsecond)
	idleTimeout, maxLifetime := locks.Settings.UserSessionLifetimes(req.Session)
	if !req.Session.IsValid(nowUTC, idleTimeout, maxLifetime, req.RequestedMaxAge) {
		return SkipReuseResult{}, nil
	}

	if lockedEntry.row == nil || lockedEntry.row.UserID != req.UserID {
		return SkipReuseResult{}, nil
	}
	if lockedEntry.row.ManagementID != req.Session.RememberedBrowserManagementID.String {
		return SkipReuseResult{}, nil
	}

	active, ok := EvaluateEntryActive(lockedEntry.row, user, effectivePolicy, nowUTC)
	if !ok {
		return SkipReuseResult{}, nil
	}

	entryCopy := active
	return SkipReuseResult{
		Confirmed: true,
		Entry:     &entryCopy,
	}, nil
}

// lastUseDatabase is the narrow port required by RecordLastUsedTx inside a transaction.
type lastUseDatabase interface {
	RecordRememberedBrowserLastUsedAt(ctx context.Context, tx *sql.Tx, userID int64, managementID string, usedAt time.Time) (bool, error)
}

// lastUseTxDatabase adds RunInTransaction for PublishSkipLastUse when bookkeeping runs in its own
// separate transaction after the binding transaction commits and browser save succeeds (#1169
// decision 6).
type lastUseTxDatabase interface {
	lastUseDatabase
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// LastUseResult reports the committed outcome of recording last_used_at for a confirmed new skip.
type LastUseResult struct {
	Updated bool
}

// RecordLastUsedTx records pending's skip instant monotonically on the exact owned entry inside tx
// (#1169 decision 6). A zero PendingLastUse is a no-op returning (LastUseResult{}, nil).
func RecordLastUsedTx(ctx context.Context, db lastUseDatabase, tx *sql.Tx, pending PendingLastUse) (LastUseResult, error) {
	if tx == nil {
		return LastUseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "recording remembered-browser last use requires a transaction")
	}
	if pending.IsZero() {
		return LastUseResult{}, nil
	}
	updated, err := db.RecordRememberedBrowserLastUsedAt(ctx, tx, pending.userID, pending.managementID, pending.usedAt)
	if err != nil {
		return LastUseResult{}, err
	}
	return LastUseResult{Updated: updated}, nil
}

// PublishSkipLastUse completes post-commit last-use bookkeeping for a confirmed new skip (#1169
// decision 6).
//
// Callers invoke PublishSkipLastUse only after the binding transaction commits (never on rollback,
// failed/uncertain commit, abandonment, selection, creation, refusal, or SSO reuse). When
// result.Confirmed, signInOK, and browserSaveErr == nil all hold, it runs RecordLastUsedTx in a
// separate monotonic transaction scoped to that exact owned entry, rebuilding attempt-local state
// across deadlock retries. Bookkeeping failures are returned so callers can log/report them
// without undoing the completed sign-in or granting authority.
func PublishSkipLastUse(ctx context.Context, db lastUseTxDatabase, result NewSkipResult, signInOK bool, browserSaveErr error) (LastUseResult, error) {
	if !result.Confirmed || !signInOK || browserSaveErr != nil || result.LastUse.IsZero() {
		return LastUseResult{}, nil
	}
	if db == nil {
		return LastUseResult{}, errs.Wrap(ErrMissingEligibilityFacts, "recording remembered-browser last use requires a database")
	}

	var committed LastUseResult
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = LastUseResult{}
		attempt, recErr := RecordLastUsedTx(ctx, db, tx, result.LastUse)
		if recErr != nil {
			return recErr
		}
		committed = attempt
		return nil
	})
	if err != nil {
		return LastUseResult{}, err
	}
	return committed, nil
}
