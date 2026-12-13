package rememberedbrowser

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

const (
	// MaxActiveEntriesPerUser is the maximum number of active remembered-browser entries retained
	// per account after an opt-in confirmation (#1169 decision 5).
	MaxActiveEntriesPerUser = 10

	managementIDBytes = record.RememberedBrowserManagementIDHexLen / 2
)

var (
	_ encoding.TextMarshaler = PredecessorHint{}
	_ json.Marshaler         = PredecessorHint{}
	_ gob.GobEncoder         = PredecessorHint{}
	_ fmt.Stringer           = PredecessorHint{}
	_ fmt.GoStringer         = PredecessorHint{}
	_ slog.LogValuer         = PredecessorHint{}

	_ encoding.TextMarshaler = LockedOptInEntries{}
	_ json.Marshaler         = LockedOptInEntries{}
	_ gob.GobEncoder         = LockedOptInEntries{}
	_ fmt.Stringer           = LockedOptInEntries{}
	_ fmt.GoStringer         = LockedOptInEntries{}
	_ slog.LogValuer         = LockedOptInEntries{}
)

// ProofKind identifies the authentication proof presented to opt-in creation (#1169 decision 6).
// Only ProofKindPasswordAndExistingTOTP is accepted; the zero value and all other kinds fail closed.
type ProofKind string

const (
	ProofKindPasswordAndExistingTOTP ProofKind = "password_and_existing_totp"
	ProofKindRecovery                ProofKind = "recovery"
	ProofKindEnrollment              ProofKind = "enrollment"
	ProofKindPriorSkip               ProofKind = "prior_skip"
	ProofKindSessionOnly             ProofKind = "session_only"
)

// CeremonyStatus identifies whether the completing sign-in ceremony is still live (#1169 decision
// 6). Only CeremonyActive is accepted; the zero value and all other statuses fail closed.
type CeremonyStatus string

const (
	CeremonyActive     CeremonyStatus = "active"
	CeremonyAbandoned  CeremonyStatus = "abandoned"
	CeremonyStale      CeremonyStatus = "stale"
	CeremonySuperseded CeremonyStatus = "superseded"
)

// CreationProof carries the trusted sign-in evidence required before ConfirmOptInTx creates a
// remembered-browser entry (#1169 decisions 4 and 6).
type CreationProof struct {
	ExplicitOptIn       bool
	Kind                ProofKind
	Ceremony            CeremonyStatus
	PasswordVerifiedAt  time.Time
	OTPVerifiedAt       time.Time
	OTPSetupRequired    bool
	AuthStateGeneration *int64
	OTPConfigGeneration *int64
}

func (p CreationProof) validForUser(user *record.User, now time.Time) bool {
	if !p.ExplicitOptIn {
		return false
	}
	if p.Kind != ProofKindPasswordAndExistingTOTP {
		return false
	}
	if p.Ceremony != CeremonyActive {
		return false
	}
	if p.OTPSetupRequired {
		return false
	}
	if p.PasswordVerifiedAt.IsZero() || p.OTPVerifiedAt.IsZero() {
		return false
	}
	if now.UTC().After(p.PasswordVerifiedAt.UTC().Add(ceremony.PasswordProofMaxAge)) {
		return false
	}
	if p.OTPVerifiedAt.Before(p.PasswordVerifiedAt) {
		return false
	}
	if p.AuthStateGeneration == nil || p.OTPConfigGeneration == nil {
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

// PredecessorHint is an opaque, non-authorizing pre-transaction hint discovered from a presented
// cookie before opening the binding transaction (#1169 decisions 5 and 7).
//
// Its fields stay unexported so callers cannot inspect or disclose an earlier owner's identity. It
// redacts across formatting and slog and refuses text, JSON, and gob marshaling.
type PredecessorHint struct {
	recognized   bool
	ownerUserID  int64
	managementID string
	secret       Secret
}

// IsRecognized reports whether a live predecessor entry was found during discovery without
// disclosing the predecessor's owner or management ID.
func (h PredecessorHint) IsRecognized() bool {
	return h.recognized
}

// LockUserIDs returns the sorted, deduplicated user IDs to pass to AcquireLocksTx for
// signingInUserID so cross-account replacement locks both owners in ascending ID order before any
// ordinary read (#1169 decisions 7 and 10).
func (h PredecessorHint) LockUserIDs(signingInUserID int64) []int64 {
	if !h.recognized || h.ownerUserID <= 0 || h.ownerUserID == signingInUserID {
		return []int64{signingInUserID}
	}
	if h.ownerUserID < signingInUserID {
		return []int64{h.ownerUserID, signingInUserID}
	}
	return []int64{signingInUserID, h.ownerUserID}
}

func (h PredecessorHint) String() string       { return redactedSecret }
func (h PredecessorHint) GoString() string     { return redactedSecret }
func (h PredecessorHint) LogValue() slog.Value { return slog.StringValue(redactedSecret) }
func (h PredecessorHint) MarshalText() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}
func (h PredecessorHint) MarshalJSON() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}
func (h PredecessorHint) GobEncode() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

// predecessorDiscoveryDatabase is the narrow read-only port for DiscoverPredecessorHint.
type predecessorDiscoveryDatabase interface {
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// DiscoverPredecessorHint looks up a presented cookie secret before opening the binding
// transaction only as a hint (#1169 decisions 5 and 7).
//
// Absent, disabled-policy, unknown, expired, and stale inputs return an unrecognized zero hint so
// a fresh eligible opt-in may mint independently without adopting the supplied value or guessing
// what to delete. A recognized active entry returns an opaque hint carrying the previous owner and
// exact candidate so AcquireLocksTx can lock both owners in ascending ID order,
// AcquireOptInEntriesTx can lock the predecessor and new owner's rows before any session lock, and
// ConfirmOptInTx can revalidate digest, management ID, owner, and live eligibility after all waits.
func DiscoverPredecessorHint(ctx context.Context, db predecessorDiscoveryDatabase, presentedSecret Secret,
	policy Policy, now time.Time) (PredecessorHint, error) {

	if err := policy.Validate(); err != nil {
		return PredecessorHint{}, err
	}
	if now.IsZero() {
		return PredecessorHint{}, errs.Wrap(ErrMissingEligibilityFacts, "evaluation instant is required")
	}
	if !policy.Enabled || presentedSecret.IsZero() {
		return PredecessorHint{}, nil
	}

	row, err := db.GetRememberedBrowserBySecretHash(ctx, nil, presentedSecret.Digest())
	if err != nil {
		return PredecessorHint{}, err
	}
	if row == nil {
		return PredecessorHint{}, nil
	}

	owner, err := db.GetUserByID(ctx, nil, row.UserID)
	if err != nil {
		return PredecessorHint{}, err
	}
	if _, active := EvaluateEntryActive(row, owner, policy, now); !active {
		return PredecessorHint{}, nil
	}

	return PredecessorHint{
		recognized:   true,
		ownerUserID:  row.UserID,
		managementID: row.ManagementID,
		secret:       presentedSecret,
	}, nil
}

// Removal describes one committed remembered-browser row removal (replacement or cap eviction) for
// trusted server-side audit logging after transaction commit (#1169 decision 7).
//
// Cross-account replacements record the previous owner's UserID and ManagementID for server-side
// audit attribution only; callers must never expose Removal entries or cross-account facts in HTTP
// responses, browser output, or user-visible results.
type Removal struct {
	UserID       int64
	ManagementID string
	Reason       ChangeReason
}

// optInEntryLockDatabase is the narrow port required by AcquireOptInEntriesTx to lock any
// recognized predecessor row and the signing-in user's remembered-browser rows inside the caller's
// transaction ahead of any session lock (#1169 decisions 5, 7 and 10).
type optInEntryLockDatabase interface {
	GetRememberedBrowserBySecretHashForUpdate(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
}

// LockedOptInEntries holds the current locking reads of any recognized predecessor row and the
// signing-in user's remembered_browsers rows acquired after AcquireLocksTx (users -> settings ->
// client) and before any replaced or reused session lock (AcquireUserSessionRow) (#1169 decisions
// 5, 7 and 10).
//
// Its fields are unexported, redacted across formatting and slog, and refused by serialization
// because it retains any recognized predecessor's Secret for exact revalidation at confirmation.
type LockedOptInEntries struct {
	acquired                bool
	userID                  int64
	predecessorRecognized   bool
	predecessorOwnerUserID  int64
	predecessorManagementID string
	predecessorSecret       Secret
	predecessorRow          *record.RememberedBrowser
	ownerRows               []record.RememberedBrowser
}

func (l LockedOptInEntries) String() string       { return redactedSecret }
func (l LockedOptInEntries) GoString() string     { return redactedSecret }
func (l LockedOptInEntries) LogValue() slog.Value { return slog.StringValue(redactedSecret) }
func (l LockedOptInEntries) MarshalText() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}
func (l LockedOptInEntries) MarshalJSON() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}
func (l LockedOptInEntries) GobEncode() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

// AcquireOptInEntriesTx acquires the remembered_browsers row locks required for opt-in
// confirmation inside tx after AcquireLocksTx has locked all involved users (plus any needed
// settings and client rows) and before the caller acquires any replaced or reused session lock
// (#1169 decisions 5, 7 and 10).
//
// Locking both any recognized predecessor row (via GetRememberedBrowserBySecretHashForUpdate) and
// the signing-in user's rows (via GetRememberedBrowsersByUserIDForUpdate) before any session lock
// ensures all waits complete before the caller samples time once for ConfirmOptInTx.
func AcquireOptInEntriesTx(ctx context.Context, db optInEntryLockDatabase, tx *sql.Tx,
	locks AcquiredLocks, userID int64, predecessor PredecessorHint) (LockedOptInEntries, error) {
	if tx == nil {
		return LockedOptInEntries{}, errs.Wrap(ErrMissingEligibilityFacts, "locking remembered-browser opt-in entries requires a transaction")
	}
	if userID <= 0 {
		return LockedOptInEntries{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if !slices.Contains(locks.UserOrder, userID) {
		return LockedOptInEntries{}, errs.Wrap(ErrMissingEligibilityFacts, "signing-in user must be locked via AcquireLocksTx before locking opt-in entries")
	}
	if predecessor.recognized && !slices.Contains(locks.UserOrder, predecessor.ownerUserID) {
		return LockedOptInEntries{}, errs.Wrap(ErrMissingEligibilityFacts, "recognized predecessor owner must be locked via AcquireLocksTx before locking opt-in entries")
	}

	var predRow *record.RememberedBrowser
	if predecessor.recognized && !predecessor.secret.IsZero() && record.IsCanonicalRememberedBrowserManagementID(predecessor.managementID) {
		var err error
		predRow, err = db.GetRememberedBrowserBySecretHashForUpdate(ctx, tx, predecessor.secret.Digest())
		if err != nil {
			return LockedOptInEntries{}, err
		}
	}

	ownerRows, err := db.GetRememberedBrowsersByUserIDForUpdate(ctx, tx, userID)
	if err != nil {
		return LockedOptInEntries{}, err
	}

	return LockedOptInEntries{
		acquired:                true,
		userID:                  userID,
		predecessorRecognized:   predecessor.recognized,
		predecessorOwnerUserID:  predecessor.ownerUserID,
		predecessorManagementID: predecessor.managementID,
		predecessorSecret:       predecessor.secret,
		predecessorRow:          predRow,
		ownerRows:               ownerRows,
	}, nil
}

// optInDatabase is the narrow write port required by ConfirmOptInTx inside the caller's binding
// transaction after AcquireLocksTx, AcquireOptInEntriesTx, and any session lock waits have passed
// and time has been sampled (#1169 decisions 5, 6, 7 and 10).
type optInDatabase interface {
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	CreateRememberedBrowser(ctx context.Context, tx *sql.Tx, entry *record.RememberedBrowser, secretHash record.RememberedBrowserSecretHash) error
}

// OptInRequest carries the inputs to ConfirmOptInTx inside the caller's locked binding transaction.
type OptInRequest struct {
	UserID               int64
	Policy               Policy
	ClientAllowed        bool
	FrozenLifetimeDays   int
	AcceptedLifetimeDays int
	Proof                CreationProof
	Predecessor          PredecessorHint
	BrowserName          string
	BrowserOS            string
	Now                  time.Time
}

// OptInResult holds the attempt-local outcome of ConfirmOptInTx. Callers must discard it on any
// rollback, retry, or failed/uncertain commit and publish Issued only after both the binding
// transaction commits and the browser session save succeeds (#1169 decision 6).
type OptInResult struct {
	Created       bool
	Entry         *ActiveEntry
	Issued        IssuedCookie
	AuditRemovals []Removal
}

// Discard wipes any unconsumed transient IssuedCookie candidate held by r.
func (r OptInResult) Discard() {
	r.Issued.Discard()
}

func mintManagementID() string {
	buf := make([]byte, managementIDBytes)
	_, _ = rand.Read(buf) // cannot fail: crypto/rand ends the process rather than return an error
	encoded := hex.EncodeToString(buf)
	clear(buf)
	return encoded
}

func isValidLifetimeDays(days int) bool {
	return days >= MinPolicyLifetimeDays && days <= MaxPolicyLifetimeDays
}

// ConfirmOptInTx evaluates trusted opt-in proof, revalidates any recognized predecessor from
// lockedEntries, calculates stale pruning, cap eviction, and deadlines against the post-wait
// instant req.Now, and applies the rotation, pruning, eviction, and insertion inside the caller's
// transaction (#1169 decisions 4, 5, 6, 7 and 10).
//
// Current deployment policy (enabled flag and 1–90 day lifetime cap) and client permission come
// from locks.Settings and locks.Client; req.Policy and req.ClientAllowed can only further restrict
// them, and password proof freshness is enforced against ceremony.PasswordProofMaxAge using
// post-wait req.Now. Callers must invoke AcquireLocksTx (locking all involved users in ascending
// ID order and rechecking any claimed OTP before locking settings/client), then
// AcquireOptInEntriesTx (locking any recognized predecessor row and the signing-in user's rows),
// then any replaced or reused session lock (AcquireUserSessionRow), sample Now once after all waits
// have passed, and compose ConfirmOptInTx with the session write in the same transaction so
// replacement, pruning, eviction, insertion, and session binding commit or roll back atomically.
//
// Declined opt-ins (refused proof/choice, disabled policy, client refusal, ineligible user, or a
// recognized predecessor that disappeared, changed identity, or ceased to qualify by req.Now)
// return (OptInResult{Created: false}, nil) without mutating any row so the genuine OTP sign-in
// stays intact and no earlier owner is disclosed.
func ConfirmOptInTx(ctx context.Context, db optInDatabase, tx *sql.Tx, locks AcquiredLocks,
	lockedEntries LockedOptInEntries, req OptInRequest) (OptInResult, error) {
	if tx == nil {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "confirming a remembered-browser opt-in requires a transaction")
	}
	if req.UserID <= 0 {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if req.Now.IsZero() {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "evaluation instant is required")
	}
	if err := req.Policy.Validate(); err != nil {
		return OptInResult{}, err
	}
	if !slices.Contains(locks.UserOrder, req.UserID) {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "signing-in user must be locked via AcquireLocksTx before confirming opt-in")
	}
	if locks.Settings == nil {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "settings must be locked via AcquireLocksTx before confirming opt-in")
	}
	if locks.Client == nil {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "client must be locked via AcquireLocksTx before confirming opt-in")
	}
	lockedPolicy, err := policyFromSettings(locks.Settings)
	if err != nil {
		return OptInResult{}, err
	}
	if req.Predecessor.recognized && !slices.Contains(locks.UserOrder, req.Predecessor.ownerUserID) {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "recognized predecessor owner must be locked via AcquireLocksTx before confirming opt-in")
	}
	if !lockedEntries.acquired || lockedEntries.userID != req.UserID {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "remembered-browser opt-in entries must be locked via AcquireOptInEntriesTx before confirming opt-in")
	}
	if lockedEntries.predecessorRecognized != req.Predecessor.recognized {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "locked opt-in entries do not match predecessor hint")
	}
	if req.Predecessor.recognized {
		sameSecret := (lockedEntries.predecessorSecret.IsZero() && req.Predecessor.secret.IsZero()) ||
			lockedEntries.predecessorSecret.Equal(req.Predecessor.secret)
		if lockedEntries.predecessorOwnerUserID != req.Predecessor.ownerUserID ||
			lockedEntries.predecessorManagementID != req.Predecessor.managementID ||
			!sameSecret {
			return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "locked opt-in entries do not match recognized predecessor")
		}
	}
	if len(req.BrowserName) > record.RememberedBrowserNameMaxLen {
		return OptInResult{}, errs.Errorf("remembered browser name exceeds %d bytes", record.RememberedBrowserNameMaxLen)
	}
	if len(req.BrowserOS) > record.RememberedBrowserOSMaxLen {
		return OptInResult{}, errs.Errorf("remembered browser OS exceeds %d bytes", record.RememberedBrowserOSMaxLen)
	}

	effectivePolicy := restrictPolicy(lockedPolicy, req.Policy)
	clientAllowed := locks.Client.AllowRememberedBrowser && req.ClientAllowed
	if !effectivePolicy.Enabled || !clientAllowed {
		return OptInResult{}, nil
	}
	if !isValidLifetimeDays(req.FrozenLifetimeDays) || !isValidLifetimeDays(req.AcceptedLifetimeDays) {
		return OptInResult{}, nil
	}

	signingInUser := locks.User(req.UserID)
	if !req.Proof.validForUser(signingInUser, req.Now) {
		return OptInResult{}, nil
	}

	createdAt := req.Now.UTC().Truncate(time.Microsecond)

	// Recheck any recognized predecessor against post-wait time and locked owner state before
	// mutating any row (#1169 decisions 5, 7 and 10).
	var validatedPredecessor *record.RememberedBrowser
	if req.Predecessor.recognized {
		if req.Predecessor.secret.IsZero() || !record.IsCanonicalRememberedBrowserManagementID(req.Predecessor.managementID) {
			return OptInResult{}, nil
		}
		pred := lockedEntries.predecessorRow
		if pred == nil || pred.UserID != req.Predecessor.ownerUserID || pred.ManagementID != req.Predecessor.managementID {
			return OptInResult{}, nil
		}
		prevOwner := locks.User(pred.UserID)
		if _, active := EvaluateEntryActive(pred, prevOwner, effectivePolicy, createdAt); !active {
			return OptInResult{}, nil
		}
		validatedPredecessor = pred
	}

	// Calculate stale pruning, cap eviction, and new deadline from the locked owner rows before
	// issuing any database mutation (#1169 decisions 4 and 5).
	staleManagementIDs := make([]string, 0)
	activeRows := make([]record.RememberedBrowser, 0, len(lockedEntries.ownerRows))
	for i := range lockedEntries.ownerRows {
		row := lockedEntries.ownerRows[i]
		if validatedPredecessor != nil && row.ManagementID == validatedPredecessor.ManagementID {
			continue
		}
		if _, active := EvaluateEntryActive(&row, signingInUser, effectivePolicy, createdAt); !active {
			staleManagementIDs = append(staleManagementIDs, row.ManagementID)
			continue
		}
		activeRows = append(activeRows, row)
	}

	const maxRemainingBeforeInsert = MaxActiveEntriesPerUser - 1
	var evictRows []record.RememberedBrowser
	if len(activeRows) > maxRemainingBeforeInsert {
		// Evict oldest creation first, lowest numeric primary key on ties, never last_used_at.
		slices.SortFunc(activeRows, func(a, b record.RememberedBrowser) int {
			aCreated := a.CreatedAt.UTC().Truncate(time.Microsecond)
			bCreated := b.CreatedAt.UTC().Truncate(time.Microsecond)
			if c := aCreated.Compare(bCreated); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})
		evictRows = activeRows[:len(activeRows)-maxRemainingBeforeInsert]
	}

	effectiveDays := min(req.FrozenLifetimeDays, req.AcceptedLifetimeDays, effectivePolicy.LifetimeDays)
	expiresAt := createdAt.Add(time.Duration(effectiveDays) * 24 * time.Hour)

	var auditRemovals []Removal

	// Step 1: Rotate the validated predecessor first so same-owner replacement frees its slot before
	// inserting (#1169 decision 5).
	if validatedPredecessor != nil {
		deleted, err := db.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx,
			validatedPredecessor.UserID, validatedPredecessor.ManagementID)
		if err != nil {
			return OptInResult{}, err
		}
		if !deleted {
			return OptInResult{}, nil
		}
		auditRemovals = append(auditRemovals, Removal{
			UserID:       validatedPredecessor.UserID,
			ManagementID: validatedPredecessor.ManagementID,
			Reason:       ChangeReasonReplaced,
		})
	}

	// Step 2: Remove the new owner's stale rows and any active rows evicted for the cap.
	for _, staleMgmtID := range staleManagementIDs {
		if _, delErr := db.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, req.UserID, staleMgmtID); delErr != nil {
			return OptInResult{}, delErr
		}
	}
	for _, evict := range evictRows {
		deleted, delErr := db.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, req.UserID, evict.ManagementID)
		if delErr != nil {
			return OptInResult{}, delErr
		}
		if deleted {
			auditRemovals = append(auditRemovals, Removal{
				UserID:       req.UserID,
				ManagementID: evict.ManagementID,
				Reason:       ChangeReasonEvicted,
			})
		}
	}

	// Step 3: Insert the new entry with a fresh independent secret and management ID (#1169
	// decisions 2, 3, 4 and 5).
	newSecret := MintSecret()
	newEntry := &record.RememberedBrowser{
		UserID:              req.UserID,
		ManagementID:        mintManagementID(),
		BrowserName:         req.BrowserName,
		BrowserOS:           req.BrowserOS,
		CreatedAt:           createdAt,
		LastUsedAt:          sql.NullTime{},
		ExpiresAt:           expiresAt,
		AuthStateGeneration: signingInUser.AuthStateGeneration,
		OTPConfigGeneration: signingInUser.OTPConfigGeneration,
	}
	if err := db.CreateRememberedBrowser(ctx, tx, newEntry, newSecret.Digest()); err != nil {
		return OptInResult{}, err
	}

	return OptInResult{
		Created: true,
		Entry: &ActiveEntry{
			ManagementID: newEntry.ManagementID,
			BrowserName:  newEntry.BrowserName,
			BrowserOS:    newEntry.BrowserOS,
			CreatedAt:    newEntry.CreatedAt,
			LastUsedAt:   nil,
			ExpiresAt:    newEntry.ExpiresAt,
		},
		Issued:        newIssuedCookie(newSecret, newEntry.ExpiresAt),
		AuditRemovals: auditRemovals,
	}, nil
}

// cleanupDatabase is the narrow port required by CleanupUnissuedEntry for best-effort removal of
// an unissued remembered-browser row after a known post-commit browser save failure (#1169
// decision 6).
type cleanupDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// CleanupUnissuedEntry performs best-effort cleanup of exactly the newly committed, unissued row
// identified by (userID, managementID) after a known post-commit browser save failure, under the
// owner's user lock, without touching other entries or previously committed removals (#1169
// decision 6).
func CleanupUnissuedEntry(ctx context.Context, db cleanupDatabase, userID int64, managementID string) (bool, error) {
	if userID <= 0 {
		return false, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return false, nil
	}

	var committedDeleted bool
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committedDeleted = false
		user, err := db.GetUserByIDForUpdate(ctx, tx, userID)
		if err != nil {
			return err
		}
		if user == nil {
			return nil
		}
		deleted, err := db.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, userID, managementID)
		if err != nil {
			return err
		}
		committedDeleted = deleted
		return nil
	})
	if err != nil {
		return false, err
	}
	return committedDeleted, nil
}
