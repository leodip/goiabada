package accountops

import (
	"context"
	"database/sql"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
)

// PasswordDatabase is the narrow database port for changing the caller's
// password and revoking auth state issued under the previous password.
type PasswordDatabase interface {
	revocation.Database

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	SetUserPasswordHash(ctx context.Context, tx *sql.Tx, userID int64, passwordHash string) error
}

// ChangePasswordInput holds the plain values for a self-service password
// change.
type ChangePasswordInput struct {
	Subject         string
	NewPassword     string
	ExceptSessionID string
	Settings        *record.Settings
	// User is the edge-read user snapshot (loaded before verifying the current
	// password at the API edge or from the browser session).
	User *record.User
}

// ChangePassword validates the new password against the deployment's policy,
// hashes and stores it inside revocation.RevokeUserAuthStateTx (preserving
// ExceptSessionID and purging remembered browsers), emits post-commit audits,
// dispatches back-channel logout deliveries, and records the PasswordChanged
// security notice.
func ChangePassword(
	ctx context.Context,
	database PasswordDatabase,
	passwordValidator PasswordValidator,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	logoutTokens LogoutTokenSender,
	in ChangePasswordInput,
) (*record.User, error) {
	user := in.User
	if user == nil {
		var err error
		user, err = database.GetUserBySubject(ctx, nil, in.Subject)
		if err != nil {
			return nil, err
		}
		if user == nil {
			return nil, ErrUserNotFound
		}
	}

	words := accountvalidation.AccountWords{
		Email:    user.Email,
		Username: user.Username,
		AppName:  in.Settings.AppName,
	}
	if err := passwordValidator.ValidatePassword(in.Settings.PasswordPolicy, in.NewPassword, words); err != nil {
		return nil, err
	}

	hash, err := passwordhash.Hash(in.NewPassword)
	if err != nil {
		return nil, err
	}

	exceptSid := strings.TrimSpace(in.ExceptSessionID)

	var current *record.User
	notice := revocation.LogoutNotice{Subject: user.Subject, Live: revocation.LiveUnder(in.Settings)}
	result, err := revocation.RevokeUserAuthStateTx(ctx, database, user.ID, exceptSid, notice,
		func(tx *sql.Tx) error {
			current = nil
			var readErr error
			if current, readErr = database.GetUserByIDForUpdate(ctx, tx, user.ID); readErr != nil {
				return readErr
			}
			return database.SetUserPasswordHash(ctx, tx, user.ID, hash)
		})
	if err != nil {
		return nil, err
	}

	auditLogger.Log(ctx, audit.EventChangedPassword, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})
	revocation.LogRevokedUserAuthState(ctx, auditLogger, user.ID,
		revocation.ReasonPasswordChange, in.Subject, result)
	rememberedbrowser.LogOwnerForgotten(ctx, auditLogger, rememberedbrowser.OwnerForgottenAudit{
		UserID:        user.ID,
		Reason:        audit.RememberedBrowserReasonPasswordChange,
		AffectedCount: result.ForgottenRememberedBrowserCount,
		ActorSource:   audit.RememberedBrowserActorSourceSelf,
		LoggedInUser:  in.Subject,
	})
	logoutTokens.Send(ctx, in.Settings.Issuer, result.LogoutDeliveries)
	notifier.Send(accountnotice.PasswordChanged, accountnotice.To(current))

	return user, nil
}
