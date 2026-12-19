package accountops

import (
	"context"
	"database/sql"
	"errors"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// RecoveryCodesDatabase is the narrow database port for self-service recovery
// codes operations.
type RecoveryCodesDatabase interface {
	recoverycode.CreateDatabase
	recoverycode.DeleteDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	CountUnusedUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
}

// RecoveryCodesStatus is the consistent transactional snapshot of a user's
// recovery-code state.
type RecoveryCodesStatus struct {
	Eligible  bool
	LockedOut bool
	Total     int
	Remaining int
}

// GetRecoveryCodesStatus reads the user's recovery-code eligibility, lockout
// state, and counts under the same user row lock as set changes so concurrent
// replacements cannot mix old counts with new lockout state.
func GetRecoveryCodesStatus(ctx context.Context, database RecoveryCodesDatabase, userID int64) (RecoveryCodesStatus, error) {
	var status RecoveryCodesStatus
	var found bool
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		status = RecoveryCodesStatus{}
		found = false
		user, err := database.GetUserByIDForUpdate(ctx, tx, userID)
		found = user != nil
		if err != nil || !found {
			return err
		}
		status = RecoveryCodesStatus{
			Eligible:  signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user),
			LockedOut: user.RecoveryCodeConsecutiveFailures >= record.RecoveryCodeConsecutiveFailureLimit,
		}
		status.Total, err = database.CountUserRecoveryCodes(ctx, tx, userID)
		if err != nil || status.Total == 0 {
			return err
		}
		status.Remaining, err = database.CountUnusedUserRecoveryCodes(ctx, tx, userID)
		return err
	})
	if err != nil {
		return RecoveryCodesStatus{}, err
	}
	if !found {
		return RecoveryCodesStatus{}, ErrUserNotFound
	}
	return status, nil
}

// CreateOrReplaceRecoveryCodesInput holds the plain inputs for generating or
// replacing a recovery-code set.
type CreateOrReplaceRecoveryCodesInput struct {
	Subject string
	// User is the edge-read user snapshot compared unconditionally under lock.
	User *record.User
}

// CreateOrReplaceRecoveryCodes mints a fresh recovery-code set, audits the
// event, and schedules either RecoveryCodesCreated or RecoveryCodesReplaced.
func CreateOrReplaceRecoveryCodes(
	ctx context.Context,
	database RecoveryCodesDatabase,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	in CreateOrReplaceRecoveryCodesInput,
) ([]string, error) {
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

	if !signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user) {
		return nil, ErrTwoFactorNotEnabled
	}

	codes, current, replaced, err := recoverycode.CreateOrReplace(ctx, database, user)
	if err != nil {
		if errors.Is(err, recoverycode.ErrPasswordChanged) {
			return nil, ErrPasswordReplaced
		}
		return nil, err
	}
	if len(codes) == 0 {
		return nil, ErrTwoFactorNotEnabled
	}

	auditLogger.Log(ctx, audit.EventRecoveryCodesCreated, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})

	notice := accountnotice.RecoveryCodesCreated
	if replaced {
		notice = accountnotice.RecoveryCodesReplaced
	}
	notifier.Send(notice, accountnotice.To(current))

	return codes, nil
}

// DeleteRecoveryCodesInput holds the plain inputs for removing the caller's
// recovery-code set.
type DeleteRecoveryCodesInput struct {
	Subject string
	// User is the edge-read user snapshot compared unconditionally under lock.
	User *record.User
}

// DeleteRecoveryCodes removes an existing recovery-code set, audits the
// deletion, and schedules RecoveryCodesRemoved.
func DeleteRecoveryCodes(
	ctx context.Context,
	database RecoveryCodesDatabase,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	in DeleteRecoveryCodesInput,
) error {
	user := in.User
	if user == nil {
		var err error
		user, err = database.GetUserBySubject(ctx, nil, in.Subject)
		if err != nil {
			return err
		}
		if user == nil {
			return ErrUserNotFound
		}
	}

	current, deleted, err := recoverycode.Delete(ctx, database, user)
	if err != nil {
		if errors.Is(err, recoverycode.ErrPasswordChanged) {
			return ErrPasswordReplaced
		}
		return err
	}
	if current == nil {
		return ErrUserNotFound
	}
	if !deleted {
		return ErrRecoveryCodesNotFound
	}

	auditLogger.Log(ctx, audit.EventRecoveryCodesDeleted, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})
	notifier.Send(accountnotice.RecoveryCodesRemoved, accountnotice.To(current))
	return nil
}
