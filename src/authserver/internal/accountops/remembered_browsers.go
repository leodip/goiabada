package accountops

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

const manageAccountScope = builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier

// RememberedBrowsersListDatabase is the narrow database port for listing the
// caller's active remembered browsers.
type RememberedBrowsersListDatabase interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// RememberedBrowsersWriteDatabase is the narrow database port for forgetting
// one or all of the caller's remembered browsers under the shared
// administrators' lock and owner/settings/client locks (#1170 decision 3).
type RememberedBrowsersWriteDatabase interface {
	liveness.Database

	AcquireManagePermissionRowForShare(ctx context.Context, tx *sql.Tx) (int64, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetClientByIDForPolicyShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// ListRememberedBrowsersInput holds the plain inputs for listing active
// remembered browsers.
type ListRememberedBrowsersInput struct {
	Subject    string
	SettingsID int64
	Now        func() time.Time
}

// ForgetRememberedBrowserInput holds the plain inputs for forgetting one
// remembered browser from a browser-session caller (no bearer token recheck).
type ForgetRememberedBrowserInput struct {
	Subject      string
	OwnerID      int64
	SettingsID   int64
	ManagementID string
	Now          func() time.Time
}

// ForgetAllRememberedBrowsersInput holds the plain inputs for forgetting all
// remembered browsers from a browser-session caller (no bearer token recheck).
type ForgetAllRememberedBrowsersInput struct {
	Subject    string
	OwnerID    int64
	SettingsID int64
	Now        func() time.Time
}

// ForgetRememberedBrowserWithTokenInput holds the plain inputs for forgetting
// one remembered browser from a bearer-token caller with transactional token
// liveness and authority re-evaluation (#1170 decision 3).
type ForgetRememberedBrowserWithTokenInput struct {
	Subject      string
	OwnerID      int64
	SettingsID   int64
	ClientID     int64
	ManagementID string
	Token        oauth.JWTToken
	Now          func() time.Time
}

// ForgetAllRememberedBrowsersWithTokenInput holds the plain inputs for
// forgetting all remembered browsers from a bearer-token caller with
// transactional token liveness and authority re-evaluation (#1170 decision 3).
type ForgetAllRememberedBrowsersWithTokenInput struct {
	Subject    string
	OwnerID    int64
	SettingsID int64
	ClientID   int64
	Token      oauth.JWTToken
	Now        func() time.Time
}

type rememberedBrowserForgetOutcome struct {
	ownerID       int64
	affectedCount int64
}

type rememberedBrowserTokenCheck struct {
	token    oauth.JWTToken
	clientID int64
}

// ListRememberedBrowsers returns the caller's active remembered browsers under
// the shared rememberedbrowser active-entries lock.
func ListRememberedBrowsers(ctx context.Context, database RememberedBrowsersListDatabase, in ListRememberedBrowsersInput) ([]rememberedbrowser.ActiveEntry, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	now := in.Now
	if now == nil {
		now = time.Now
	}

	entries, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:       user.ID,
		SettingsID:   in.SettingsID,
		RequireOwner: true,
		Now:          now,
	})
	if err != nil {
		if errors.Is(err, rememberedbrowser.ErrOwnerNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return entries, nil
}

// ForgetRememberedBrowser forgets one remembered browser for a non-token
// self-service caller under owner and settings locks.
func ForgetRememberedBrowser(
	ctx context.Context,
	database RememberedBrowsersWriteDatabase,
	auditLogger AuditLogger,
	in ForgetRememberedBrowserInput,
) error {
	return forgetRememberedBrowsers(ctx, database, auditLogger, in.Subject, in.OwnerID, in.SettingsID, in.Now, false, in.ManagementID, nil)
}

// ForgetAllRememberedBrowsers forgets all remembered browsers for a non-token
// self-service caller under owner and settings locks.
func ForgetAllRememberedBrowsers(
	ctx context.Context,
	database RememberedBrowsersWriteDatabase,
	auditLogger AuditLogger,
	in ForgetAllRememberedBrowsersInput,
) error {
	return forgetRememberedBrowsers(ctx, database, auditLogger, in.Subject, in.OwnerID, in.SettingsID, in.Now, true, "", nil)
}

// ForgetRememberedBrowserWithToken forgets one remembered browser after
// re-evaluating the bearer token's expiration, liveness, user-boundness, and
// manage-account scope inside the locked transaction (#1170 decision 3).
func ForgetRememberedBrowserWithToken(
	ctx context.Context,
	database RememberedBrowsersWriteDatabase,
	auditLogger AuditLogger,
	in ForgetRememberedBrowserWithTokenInput,
) error {
	return forgetRememberedBrowsers(ctx, database, auditLogger, in.Subject, in.OwnerID, in.SettingsID, in.Now, false, in.ManagementID, &rememberedBrowserTokenCheck{
		token:    in.Token,
		clientID: in.ClientID,
	})
}

// ForgetAllRememberedBrowsersWithToken forgets all remembered browsers after
// re-evaluating the bearer token's expiration, liveness, user-boundness, and
// manage-account scope inside the locked transaction (#1170 decision 3).
func ForgetAllRememberedBrowsersWithToken(
	ctx context.Context,
	database RememberedBrowsersWriteDatabase,
	auditLogger AuditLogger,
	in ForgetAllRememberedBrowsersWithTokenInput,
) error {
	return forgetRememberedBrowsers(ctx, database, auditLogger, in.Subject, in.OwnerID, in.SettingsID, in.Now, true, "", &rememberedBrowserTokenCheck{
		token:    in.Token,
		clientID: in.ClientID,
	})
}

func forgetRememberedBrowsers(
	ctx context.Context,
	database RememberedBrowsersWriteDatabase,
	auditLogger AuditLogger,
	subject string,
	ownerID int64,
	settingsID int64,
	now func() time.Time,
	forgetAll bool,
	managementID string,
	tokenCheck *rememberedBrowserTokenCheck,
) error {
	if settingsID <= 0 {
		return errs.New("settings ID is required")
	}
	if now == nil {
		now = time.Now
	}

	if ownerID <= 0 {
		if tokenCheck != nil {
			if !liveness.IsUserBoundToken(tokenCheck.token) {
				return ErrUserContextRequired
			}
			if !tokenCheck.token.HasScope(manageAccountScope) {
				return ErrInsufficientScope
			}
		}
		user, err := database.GetUserBySubject(ctx, nil, subject)
		if err != nil {
			return err
		}
		if user == nil {
			return ErrUserNotFound
		}
		ownerID = user.ID
	}

	var clientID int64
	if tokenCheck != nil {
		clientID = tokenCheck.clientID
		if clientID <= 0 {
			if id, ok := tokenCheck.token.IntClaim("client_internal_id"); ok && id > 0 {
				clientID = id
			} else if clientIdentifier := tokenCheck.token.StringClaim("client_id"); clientIdentifier != "" {
				client, lookupErr := database.GetClientByClientIdentifier(ctx, nil, clientIdentifier)
				if lookupErr != nil {
					return errs.Wrap(lookupErr, "failed to look up client for remembered-browser write lock")
				}
				if client != nil {
					clientID = client.ID
				}
			}
		}
	}

	var committed rememberedBrowserForgetOutcome
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = rememberedBrowserForgetOutcome{}

		if _, lockErr := database.AcquireManagePermissionRowForShare(ctx, tx); lockErr != nil {
			return errs.Wrap(lockErr, "unable to take the shared administrators' lock")
		}
		acquired, lockErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
			UserIDs:    []int64{ownerID},
			SettingsID: settingsID,
			ClientID:   clientID,
		})
		if lockErr != nil {
			return lockErr
		}
		if acquired.Settings == nil {
			return errs.New("locked settings row not found")
		}

		if tokenCheck != nil {
			attemptNow := now().UTC()
			if expErr := signingkeys.ValidateTokenExpirationAt(tokenCheck.token, attemptNow); expErr != nil {
				return &TokenInvalidError{Err: expErr}
			}

			verdict, liveErr := liveness.AccessTokenTx(ctx, database, tx, tokenCheck.token, acquired.Settings, attemptNow)
			if liveErr != nil {
				return liveErr
			}
			if !verdict.Live() {
				return &TokenNotLiveError{Verdict: verdict}
			}
			if !liveness.IsUserBoundToken(tokenCheck.token) {
				return ErrUserContextRequired
			}
			if !tokenCheck.token.HasScope(manageAccountScope) {
				return ErrInsufficientScope
			}

			lockedOwner := acquired.User(ownerID)
			if lockedOwner == nil {
				return ErrAccountGone
			}
			if verdict.User == nil || lockedOwner.ID != ownerID || verdict.User.ID != lockedOwner.ID || lockedOwner.Subject != subject {
				return errs.New("locked remembered-browser owner does not match authorized caller")
			}
		} else {
			lockedOwner := acquired.User(ownerID)
			if lockedOwner == nil {
				return ErrAccountGone
			}
			if lockedOwner.ID != ownerID || lockedOwner.Subject != subject {
				return errs.New("locked remembered-browser owner does not match authorized caller")
			}
		}

		affected, delErr := executeRememberedBrowserForgetTx(ctx, database, tx, ownerID, forgetAll, managementID)
		if delErr != nil {
			return delErr
		}
		committed = rememberedBrowserForgetOutcome{
			ownerID:       ownerID,
			affectedCount: affected,
		}
		return nil
	})
	if err != nil {
		return err
	}

	if committed.affectedCount > 0 {
		reason := audit.RememberedBrowserReasonForgotten
		if forgetAll {
			reason = audit.RememberedBrowserReasonForgottenAll
		}
		rememberedbrowser.LogOwnerForgotten(ctx, auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        committed.ownerID,
			Reason:        reason,
			AffectedCount: committed.affectedCount,
			ActorSource:   audit.RememberedBrowserActorSourceSelf,
			LoggedInUser:  subject,
		})
	}
	return nil
}

func executeRememberedBrowserForgetTx(
	ctx context.Context,
	database RememberedBrowsersWriteDatabase,
	tx *sql.Tx,
	ownerID int64,
	forgetAll bool,
	managementID string,
) (int64, error) {
	if forgetAll {
		return database.DeleteRememberedBrowsersByUserID(ctx, tx, ownerID)
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return 0, nil
	}
	deleted, err := database.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, ownerID, managementID)
	if err != nil {
		return 0, err
	}
	if !deleted {
		return 0, nil
	}
	return 1, nil
}
