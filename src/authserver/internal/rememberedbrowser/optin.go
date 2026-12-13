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

func (p CreationProof) validForUser(user *record.User) bool {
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

// PredecessorDiscoveryDatabase is the narrow read-only port for DiscoverPredecessorHint.
type PredecessorDiscoveryDatabase interface {
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// DiscoverPredecessorHint looks up a presented cookie secret before opening the binding
// transaction only as a hint (#1169 decisions 5 and 7).
//
// Absent, disabled-policy, unknown, expired, and stale inputs return an unrecognized zero hint so
// a fresh eligible opt-in may mint independently without adopting the supplied value or guessing
// what to delete. A recognized active entry returns an opaque hint carrying the previous owner and
// exact candidate so AcquireLocksTx can lock both owners in ascending ID order and ConfirmOptInTx
// can revalidate digest, management ID, owner, and live eligibility under lock.
func DiscoverPredecessorHint(ctx context.Context, db PredecessorDiscoveryDatabase, presentedSecret Secret,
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

// OptInDatabase is the narrow port required by ConfirmOptInTx inside the caller's binding
// transaction after AcquireLocksTx has acquired the ordered locks (#1169 decisions 5, 6, 7 and 10).
type OptInDatabase interface {
	GetRememberedBrowserBySecretHashForUpdate(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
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

// ConfirmOptInTx evaluates trusted opt-in proof, revalidates any recognized predecessor under lock,
// rotates it, prunes the new owner's stale rows, evicts active rows above the per-account cap, and
// inserts the new entry inside the caller's transaction (#1169 decisions 4, 5, 6, 7 and 10).
//
// Callers must invoke AcquireLocksTx at the start of the transaction attempt (locking all involved
// users in ascending ID order and rechecking any claimed OTP before locking settings/client or
// mutating state), sample Now after all waits, and compose ConfirmOptInTx with the session write
// in the same transaction so replacement, pruning, eviction, insertion, and session binding commit
// or roll back atomically.
//
// Declined opt-ins (refused proof/choice, disabled policy, client refusal, ineligible user, or a
// recognized predecessor that disappeared, changed identity, or ceased to qualify) return
// (OptInResult{Created: false}, nil) without mutating any row so the genuine OTP sign-in stays
// intact and no earlier owner is disclosed.
func ConfirmOptInTx(ctx context.Context, db OptInDatabase, tx *sql.Tx, locks AcquiredLocks, req OptInRequest) (OptInResult, error) {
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
	if req.Predecessor.recognized && !slices.Contains(locks.UserOrder, req.Predecessor.ownerUserID) {
		return OptInResult{}, errs.Wrap(ErrMissingEligibilityFacts, "recognized predecessor owner must be locked via AcquireLocksTx before confirming opt-in")
	}
	if len(req.BrowserName) > record.RememberedBrowserNameMaxLen {
		return OptInResult{}, errs.Errorf("remembered browser name exceeds %d bytes", record.RememberedBrowserNameMaxLen)
	}
	if len(req.BrowserOS) > record.RememberedBrowserOSMaxLen {
		return OptInResult{}, errs.Errorf("remembered browser OS exceeds %d bytes", record.RememberedBrowserOSMaxLen)
	}

	if !req.Policy.Enabled || !req.ClientAllowed {
		return OptInResult{}, nil
	}
	if !isValidLifetimeDays(req.FrozenLifetimeDays) || !isValidLifetimeDays(req.AcceptedLifetimeDays) {
		return OptInResult{}, nil
	}

	signingInUser := locks.User(req.UserID)
	if !req.Proof.validForUser(signingInUser) {
		return OptInResult{}, nil
	}

	createdAt := req.Now.UTC().Truncate(time.Microsecond)

	var validatedPredecessor *record.RememberedBrowser
	if req.Predecessor.recognized {
		if req.Predecessor.secret.IsZero() || !record.IsCanonicalRememberedBrowserManagementID(req.Predecessor.managementID) {
			return OptInResult{}, nil
		}
		pred, err := db.GetRememberedBrowserBySecretHashForUpdate(ctx, tx, req.Predecessor.secret.Digest())
		if err != nil {
			return OptInResult{}, err
		}
		if pred == nil || pred.UserID != req.Predecessor.ownerUserID || pred.ManagementID != req.Predecessor.managementID {
			return OptInResult{}, nil
		}
		prevOwner := locks.User(pred.UserID)
		if _, active := EvaluateEntryActive(pred, prevOwner, req.Policy, createdAt); !active {
			return OptInResult{}, nil
		}
		validatedPredecessor = pred
	}

	var auditRemovals []Removal

	// Step 1: Rotate the validated predecessor first so same-owner replacement frees its slot before
	// checking the ten-entry cap (#1169 decision 5).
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

	// Step 2: Load the new owner's current rows under lock, prune stale rows, and evict oldest
	// active rows to leave at most MaxActiveEntriesPerUser - 1 before inserting (#1169 decision 5).
	rows, err := db.GetRememberedBrowsersByUserIDForUpdate(ctx, tx, req.UserID)
	if err != nil {
		return OptInResult{}, err
	}

	activeRows := make([]record.RememberedBrowser, 0, len(rows))
	for i := range rows {
		row := rows[i]
		if validatedPredecessor != nil && row.ManagementID == validatedPredecessor.ManagementID {
			continue
		}
		if _, active := EvaluateEntryActive(&row, signingInUser, req.Policy, createdAt); !active {
			if _, delErr := db.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, req.UserID, row.ManagementID); delErr != nil {
				return OptInResult{}, delErr
			}
			continue
		}
		activeRows = append(activeRows, row)
	}

	const maxRemainingBeforeInsert = MaxActiveEntriesPerUser - 1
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
		evictCount := len(activeRows) - maxRemainingBeforeInsert
		for i := range evictCount {
			evict := activeRows[i]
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
	}

	// Step 3: Compute the deadline from the minimum of frozen, accepted, and current lifetime days
	// and insert the new entry with a fresh independent secret and management ID (#1169 decisions
	// 2, 3, 4 and 5).
	effectiveDays := min(req.FrozenLifetimeDays, req.AcceptedLifetimeDays, req.Policy.LifetimeDays)
	expiresAt := createdAt.Add(time.Duration(effectiveDays) * 24 * time.Hour)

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

// CleanupDatabase is the narrow port required by CleanupUnissuedEntry for best-effort removal of
// an unissued remembered-browser row after a known post-commit browser save failure (#1169
// decision 6).
type CleanupDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// CleanupUnissuedEntry performs best-effort cleanup of exactly the newly committed, unissued row
// identified by (userID, managementID) after a known post-commit browser save failure, under the
// owner's user lock, without touching other entries or previously committed removals (#1169
// decision 6).
func CleanupUnissuedEntry(ctx context.Context, db CleanupDatabase, userID int64, managementID string) (bool, error) {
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
