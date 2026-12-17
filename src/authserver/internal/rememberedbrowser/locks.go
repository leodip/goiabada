package rememberedbrowser

import (
	"context"
	"database/sql"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// lockDatabase is the narrow port required by AcquireLocksTx to acquire current locked eligibility
// reads in decision 7's order (#1169 decisions 7 and 10).
type lockDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetClientByIDForPolicyShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
}

// LockRequest names the rows to lock at the start of a participating transaction attempt in
// decision 7's order: involved users in ascending ID order (exclusive locking reads), then
// settings (shared non-mutating lock when SettingsID > 0), then client (shared non-mutating lock
// when ClientID > 0).
//
// Callers that also require the administrators' permission lock (AcquireManagePermissionRow) take
// it before calling AcquireLocksTx. Remembered-browser entry locks/writes and replaced or reused
// session locks (AcquireUserSessionRow) follow AcquireLocksTx so no ordinary read fixes a MySQL
// snapshot before all required waits have passed (#1169 decisions 7 and 10).
type LockRequest struct {
	// UserIDs are the involved account IDs to lock in ascending order (for example, the signing-in
	// user alone, or both the signing-in user and a hinted previous owner for cross-account
	// replacement). Duplicates are locked once; non-positive IDs are refused.
	UserIDs []int64
	// SettingsID, when positive, acquires a transaction-held non-mutating shared lock on that
	// settings row without changing settings.updated_at. Zero omits it; negative is refused.
	SettingsID int64
	// ClientID, when positive, acquires a transaction-held non-mutating shared lock on that client
	// row without changing clients.updated_at. Zero omits it; negative is refused.
	ClientID int64
	// Level2EvidenceUserID and Level2Evidence optionally recheck claimed level-2 evidence against
	// the locked user row in Users without issuing an extra ordinary read or breaking lock order
	// (#1169 decision 10, #1109 decision 6). When Level2Evidence.Claimed is true,
	// Level2EvidenceUserID must be present in UserIDs; when false, every user in UserIDs is still
	// locked.
	Level2EvidenceUserID int64
	Level2Evidence       signinmethods.Level2Evidence
	// Registry configures the sign-in method registry used to recheck claimed level-2 evidence
	// against both the locked user row and any locked settings row (#1110 decision 1). Nil uses
	// signinmethods.Default().
	Registry *signinmethods.Registry
}

// AcquiredLocks holds the current locked records loaded by AcquireLocksTx.
type AcquiredLocks struct {
	Users     map[int64]*record.User
	UserOrder []int64
	Settings  *record.Settings
	Client    *record.Client
}

// User returns the locked user record for id, or nil if absent.
func (a AcquiredLocks) User(id int64) *record.User {
	return a.Users[id]
}

// AcquireLocksTx acquires the requested locks in decision 7's order inside the caller's
// transaction: involved users in ascending ID order (rechecking any claimed OTP against the locked
// user row before proceeding), then settings (shared), then client (shared).
//
// Every read issued here is a current locking read on multi-connection engines so waits do not
// leave an early MySQL REPEATABLE READ snapshot pinned ahead of subsequent entry or session reads
// (#1169 decisions 7 and 10).
func AcquireLocksTx(ctx context.Context, db lockDatabase, tx *sql.Tx, req LockRequest) (AcquiredLocks, error) {
	if tx == nil {
		return AcquiredLocks{}, errs.Wrap(ErrMissingEligibilityFacts, "acquiring remembered-browser locks requires a transaction")
	}
	if len(req.UserIDs) == 0 {
		return AcquiredLocks{}, errs.Wrap(ErrMissingEligibilityFacts, "at least one user id is required")
	}
	if req.SettingsID < 0 {
		return AcquiredLocks{}, errs.Wrap(ErrMissingEligibilityFacts, "settings id must not be negative")
	}
	if req.ClientID < 0 {
		return AcquiredLocks{}, errs.Wrap(ErrMissingEligibilityFacts, "client id must not be negative")
	}

	userIDs := make([]int64, len(req.UserIDs))
	for i, id := range req.UserIDs {
		if id <= 0 {
			return AcquiredLocks{}, errs.Wrap(ErrMissingEligibilityFacts, "user id must be greater than 0")
		}
		userIDs[i] = id
	}
	slices.Sort(userIDs)
	userIDs = slices.Compact(userIDs)

	if req.Level2Evidence.Claimed {
		if req.Level2EvidenceUserID <= 0 || !slices.Contains(userIDs, req.Level2EvidenceUserID) {
			return AcquiredLocks{}, errs.Wrap(ErrMissingEligibilityFacts, "claimed level-2 evidence user id must be present in locked user ids")
		}
	}

	registry := req.Registry
	if registry == nil {
		registry = signinmethods.Default()
	}

	users := make(map[int64]*record.User, len(userIDs))
	for _, uid := range userIDs {
		user, err := db.GetUserByIDForUpdate(ctx, tx, uid)
		if err != nil {
			return AcquiredLocks{}, err
		}
		users[uid] = user
	}

	if req.Level2Evidence.Claimed && !req.Level2Evidence.StandsForWithRegistry(registry, users[req.Level2EvidenceUserID]) {
		return AcquiredLocks{}, errs.WithStack(signinmethods.ErrLevel2EvidenceStale)
	}

	var policy signinmethods.DeploymentPolicy
	var settings *record.Settings
	if req.SettingsID > 0 {
		var err error
		settings, err = db.GetSettingsByIDForShare(ctx, tx, req.SettingsID)
		if err != nil {
			return AcquiredLocks{}, err
		}
		if req.Level2Evidence.Claimed && settings != nil {
			policy, err = registry.ResolveUsablePolicy(ctx, settings)
			if err != nil {
				return AcquiredLocks{}, err
			}
			if !req.Level2Evidence.StandsForWithPolicy(registry, policy.Usable, users[req.Level2EvidenceUserID]) {
				return AcquiredLocks{}, errs.WithStack(signinmethods.ErrLevel2EvidenceStale)
			}
		}
	}

	var client *record.Client
	if req.ClientID > 0 {
		var err error
		client, err = db.GetClientByIDForPolicyShare(ctx, tx, req.ClientID)
		if err != nil {
			return AcquiredLocks{}, err
		}
	}

	if req.Level2Evidence.Claimed && settings != nil && client != nil && client.DisabledSignInMethods != "" {
		accepted := policy.ForClient(client)
		if !accepted.IsUsable() {
			return AcquiredLocks{}, errs.WithStack(signinmethods.ErrUnusablePolicy)
		}
		if !req.Level2Evidence.StandsForWithPolicy(registry, accepted.Usable, users[req.Level2EvidenceUserID]) {
			return AcquiredLocks{}, errs.WithStack(signinmethods.ErrLevel2EvidenceStale)
		}
	}
	return AcquiredLocks{
		Users:     users,
		UserOrder: userIDs,
		Settings:  settings,
		Client:    client,
	}, nil
}
