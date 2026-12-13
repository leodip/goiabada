package rememberedbrowser

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// ChangeReason describes why one or more remembered-browser rows were removed.
// Only effective committed changes populate a non-empty ChangeReason; callers in #1170 map
// committed outcomes onto audit events after transaction commit (#1169 decision 7).
type ChangeReason string

const (
	// ChangeReasonNone indicates no remembered-browser row changed.
	ChangeReasonNone ChangeReason = ""
	// ChangeReasonForgotten indicates one remembered browser was explicitly forgotten by ID.
	ChangeReasonForgotten ChangeReason = "forgotten"
	// ChangeReasonForgottenAll indicates all remembered browsers for an owner were forgotten.
	ChangeReasonForgottenAll ChangeReason = "forgotten_all"
	// ChangeReasonPolicyDisabled indicates all remembered browsers were deleted because the
	// global remembered-browser policy was switched off (#1169 decisions 4 and 7).
	ChangeReasonPolicyDisabled ChangeReason = "policy_disabled"
	// ChangeReasonPolicyShortened indicates existing remembered-browser deadlines were capped
	// because the global remembered-browser lifetime was shortened (#1169 decisions 4 and 7).
	ChangeReasonPolicyShortened ChangeReason = "policy_shortened"
	// ChangeReasonReplaced indicates a recognized predecessor entry was rotated out by an explicit
	// opt-in (#1169 decisions 5 and 7).
	ChangeReasonReplaced ChangeReason = "replaced"
	// ChangeReasonEvicted indicates an active entry of the new owner was evicted to stay within
	// the per-account cap before inserting a newly remembered browser (#1169 decisions 5 and 7).
	ChangeReasonEvicted ChangeReason = "evicted"
)

// listDatabase is the narrow port required by ListActiveEntriesTx inside a caller-owned
// transaction.
type listDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
}

// listTxDatabase adds RunInTransaction for ListActiveEntries when the operation owns its
// transaction.
type listTxDatabase interface {
	listDatabase
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// ListOrder controls how ListActiveEntries and ListActiveEntriesTx order active entries (#1170
// decisions 6 and 13).
type ListOrder int

const (
	// ListOrderNewestFirst preserves creation-time descending, then internal numeric ID
	// descending order for the Account and Admin management list APIs (#1170 decision 6).
	ListOrderNewestFirst ListOrder = iota
	// ListOrderByIDAsc sorts active entries by ascending internal numeric row ID inside the
	// trusted projection before discarding the numeric key, for version 1 personal-data exports
	// (#1170 decision 13).
	ListOrderByIDAsc
)

// ListRequest names the owner, optional settings row lock, explicit policy, ordering, and clock
// for listing active remembered browsers. When SettingsID > 0, ListActiveEntries and
// ListActiveEntriesTx lock that settings row and derive and validate the policy from it rather
// than using req.Policy; when SettingsID == 0, req.Policy is validated and used directly. When
// RequireOwner is true, a missing locked user row fails with ErrOwnerNotFound even if the
// remembered-browser policy is disabled. Order defaults to ListOrderNewestFirst; ListOrderByIDAsc
// orders active entries by ascending internal numeric row ID before discarding that key. Now is
// sampled once per attempt after GetRememberedBrowsersByUserIDForUpdate returns so entries
// expiring during a lock wait are never reported as active (#1169 decision 7, #1170 decisions 2,
// 6 and 13).
type ListRequest struct {
	UserID       int64
	SettingsID   int64
	Policy       Policy
	RequireOwner bool
	Order        ListOrder
	Now          func() time.Time
}

func (r ListRequest) validate() error {
	if r.UserID <= 0 {
		return errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if r.SettingsID < 0 {
		return errs.Wrap(ErrMissingEligibilityFacts, "settings id must not be negative")
	}
	if r.Order != ListOrderNewestFirst && r.Order != ListOrderByIDAsc {
		return errs.Wrap(ErrMissingEligibilityFacts, "invalid remembered-browser list order")
	}
	if r.Now == nil {
		return errs.Wrap(ErrMissingEligibilityFacts, "clock is required")
	}
	if r.SettingsID == 0 {
		return r.Policy.Validate()
	}
	return nil
}

// forgetDatabase is the narrow port required by ForgetOneTx and ForgetAllTx inside a caller-owned
// transaction.
type forgetDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
}

// forgetTxDatabase adds RunInTransaction for ForgetOne and ForgetAll when the operation owns its
// transaction.
type forgetTxDatabase interface {
	forgetDatabase
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// ForgetOneResult is the safe outcome of forgetting one remembered browser by owner and
// management ID (#1169 decision 7).
//
// Malformed, missing, foreign, and already-forgotten IDs all return the identical zero value
// (Changed == false, Reason == ChangeReasonNone, ManagementID == "") so callers and audit logs
// never distinguish a foreign entry from a nonexistent or malformed one.
type ForgetOneResult struct {
	Changed      bool
	Reason       ChangeReason
	ManagementID string
}

// ForgetAllResult is the safe outcome of forgetting all remembered browsers for an owner
// (#1169 decision 7).
//
// When no rows belonged to the owner, Changed is false, Reason is ChangeReasonNone, and
// ForgottenCount is 0. When one or more rows (active or stale) were physically deleted, Changed
// is true, Reason is ChangeReasonForgottenAll, and ForgottenCount is the committed row count.
type ForgetAllResult struct {
	Changed        bool
	Reason         ChangeReason
	ForgottenCount int64
}

// ListActiveEntriesTx returns the owner's currently active remembered-browser entries inside tx,
// ignoring individual client preferences (#1169 decisions 4 and 7). By default (ListOrderNewestFirst)
// it preserves newest creation then highest numeric key order; with ListOrderByIDAsc it sorts
// active entries by ascending internal numeric row ID before discarding that key (#1170 decision
// 13). When req.SettingsID > 0, it locks the settings row and derives the enabled flag and
// lifetime cap from that locked row rather than req.Policy; req.Now is sampled once after
// GetRememberedBrowsersByUserIDForUpdate returns so all lock waits have passed before expiry is
// evaluated.
func ListActiveEntriesTx(ctx context.Context, db listDatabase, tx *sql.Tx, req ListRequest) ([]ActiveEntry, error) {
	if tx == nil {
		return nil, errs.Wrap(ErrMissingEligibilityFacts, "listing active remembered browsers requires a transaction")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	policy := req.Policy
	if req.SettingsID == 0 && !policy.Enabled && !req.RequireOwner {
		return []ActiveEntry{}, nil
	}

	user, err := db.GetUserByIDForUpdate(ctx, tx, req.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil && req.RequireOwner {
		return nil, errs.WithStack(ErrOwnerNotFound)
	}
	if req.SettingsID == 0 && !policy.Enabled {
		return []ActiveEntry{}, nil
	}
	if req.SettingsID > 0 {
		settings, settingsErr := db.GetSettingsByIDForShare(ctx, tx, req.SettingsID)
		if settingsErr != nil {
			return nil, settingsErr
		}
		if settings == nil {
			return nil, errs.Wrap(ErrMissingEligibilityFacts, "locked settings row not found")
		}
		policy, err = policyFromSettings(settings)
		if err != nil {
			return nil, err
		}
		if !policy.Enabled {
			return []ActiveEntry{}, nil
		}
	}
	if !IsUserEligible(user) {
		return []ActiveEntry{}, nil
	}

	rows, err := db.GetRememberedBrowsersByUserIDForUpdate(ctx, tx, req.UserID)
	if err != nil {
		return nil, err
	}

	now := req.Now()
	if now.IsZero() {
		return nil, errs.Wrap(ErrMissingEligibilityFacts, "evaluation instant is required")
	}

	active := make([]ActiveEntry, 0, len(rows))
	if req.Order == ListOrderByIDAsc {
		type keyedEntry struct {
			id    int64
			entry ActiveEntry
		}
		keyed := make([]keyedEntry, 0, len(rows))
		for i := range rows {
			if entry, ok := EvaluateEntryActive(&rows[i], user, policy, now); ok {
				keyed = append(keyed, keyedEntry{id: rows[i].ID, entry: entry})
			}
		}
		slices.SortStableFunc(keyed, func(a, b keyedEntry) int {
			return cmp.Compare(a.id, b.id)
		})
		for _, k := range keyed {
			active = append(active, k.entry)
		}
		return active, nil
	}
	for i := range rows {
		if entry, ok := EvaluateEntryActive(&rows[i], user, policy, now); ok {
			active = append(active, entry)
		}
	}
	return active, nil
}

// ListActiveEntries returns the owner's currently active remembered-browser entries in a
// dedicated transaction, returning only the committing attempt's result (#1169 decision 7).
func ListActiveEntries(ctx context.Context, db listTxDatabase, req ListRequest) ([]ActiveEntry, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	if req.SettingsID == 0 && !req.Policy.Enabled && !req.RequireOwner {
		return []ActiveEntry{}, nil
	}

	var committed []ActiveEntry
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = nil
		attempt, listErr := ListActiveEntriesTx(ctx, db, tx, req)
		if listErr != nil {
			return listErr
		}
		committed = attempt
		return nil
	})
	if err != nil {
		return nil, err
	}
	return committed, nil
}

// ForgetOneTx physically deletes one remembered-browser entry owned by userID (active or stale)
// inside tx under the owner's lock without terminating any user session (#1169 decision 7).
func ForgetOneTx(ctx context.Context, db forgetDatabase, tx *sql.Tx, userID int64, managementID string) (ForgetOneResult, error) {
	if tx == nil {
		return ForgetOneResult{}, errs.Wrap(ErrMissingEligibilityFacts, "forgetting a remembered browser requires a transaction")
	}
	if userID <= 0 {
		return ForgetOneResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return ForgetOneResult{}, nil
	}

	user, err := db.GetUserByIDForUpdate(ctx, tx, userID)
	if err != nil {
		return ForgetOneResult{}, err
	}
	if user == nil {
		return ForgetOneResult{}, nil
	}

	deleted, err := db.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, userID, managementID)
	if err != nil {
		return ForgetOneResult{}, err
	}
	if !deleted {
		return ForgetOneResult{}, nil
	}
	return ForgetOneResult{
		Changed:      true,
		Reason:       ChangeReasonForgotten,
		ManagementID: managementID,
	}, nil
}

// ForgetOne physically deletes one remembered-browser entry owned by userID in a dedicated
// transaction, returning only the committing attempt's safe outcome (#1169 decision 7).
func ForgetOne(ctx context.Context, db forgetTxDatabase, userID int64, managementID string) (ForgetOneResult, error) {
	if userID <= 0 {
		return ForgetOneResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return ForgetOneResult{}, nil
	}

	var committed ForgetOneResult
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = ForgetOneResult{}
		attempt, forgetErr := ForgetOneTx(ctx, db, tx, userID, managementID)
		if forgetErr != nil {
			return forgetErr
		}
		committed = attempt
		return nil
	})
	if err != nil {
		return ForgetOneResult{}, err
	}
	return committed, nil
}

// ForgetAllTx physically deletes every remembered-browser entry owned by userID (active and stale
// alike) inside tx under the owner's lock without terminating any user session (#1169 decision 7).
func ForgetAllTx(ctx context.Context, db forgetDatabase, tx *sql.Tx, userID int64) (ForgetAllResult, error) {
	if tx == nil {
		return ForgetAllResult{}, errs.Wrap(ErrMissingEligibilityFacts, "forgetting remembered browsers requires a transaction")
	}
	if userID <= 0 {
		return ForgetAllResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}

	user, err := db.GetUserByIDForUpdate(ctx, tx, userID)
	if err != nil {
		return ForgetAllResult{}, err
	}
	if user == nil {
		return ForgetAllResult{}, nil
	}

	deletedCount, err := db.DeleteRememberedBrowsersByUserID(ctx, tx, userID)
	if err != nil {
		return ForgetAllResult{}, err
	}
	if deletedCount == 0 {
		return ForgetAllResult{}, nil
	}
	return ForgetAllResult{
		Changed:        true,
		Reason:         ChangeReasonForgottenAll,
		ForgottenCount: deletedCount,
	}, nil
}

// ForgetAll physically deletes every remembered-browser entry owned by userID in a dedicated
// transaction, returning only the committing attempt's safe outcome (#1169 decision 7).
func ForgetAll(ctx context.Context, db forgetTxDatabase, userID int64) (ForgetAllResult, error) {
	if userID <= 0 {
		return ForgetAllResult{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
	}

	var committed ForgetAllResult
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = ForgetAllResult{}
		attempt, forgetErr := ForgetAllTx(ctx, db, tx, userID)
		if forgetErr != nil {
			return forgetErr
		}
		committed = attempt
		return nil
	})
	if err != nil {
		return ForgetAllResult{}, err
	}
	return committed, nil
}
