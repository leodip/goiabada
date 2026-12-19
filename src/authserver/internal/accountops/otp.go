package accountops

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/typedcode"
	"github.com/leodip/goiabada/core/errs"
)

// OTPEnrollmentLifetime is how long a server-issued OTP enrollment seed stays
// valid for idempotent enrollment reads and enabling (#247).
const OTPEnrollmentLifetime = 15 * time.Minute

// OTPDatabase is the narrow database port for self-service OTP enrollment,
// enablement, and removal.
type OTPDatabase interface {
	otpcredential.Database

	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryInstallPendingOTPEnrollment(ctx context.Context, tx *sql.Tx, userID int64, secretEncrypted []byte,
		issuedAt time.Time, staleBefore time.Time) (bool, error)
}

// OTPEnrollmentResult holds the QR code PNG (base64) and manual secret key for
// authenticator setup.
type OTPEnrollmentResult struct {
	Base64Image string
	SecretKey   string
}

// GetOTPEnrollmentInput holds the plain inputs for fetching or minting a
// pending OTP enrollment.
type GetOTPEnrollmentInput struct {
	Subject  string
	Settings *record.Settings
}

// UpdateOTPResult holds the reloaded user and any one-time recovery codes
// minted on first Level 2 enrollment.
type UpdateOTPResult struct {
	User          *record.User
	RecoveryCodes []string
}

// EnableOTPInput holds the plain inputs for enabling OTP on an account.
type EnableOTPInput struct {
	Subject string
	OTPCode string
	// User is the edge-read user snapshot.
	User *record.User
}

// DisableOTPInput holds the plain inputs for disabling OTP on an account.
type DisableOTPInput struct {
	Subject string
	// User is the edge-read user snapshot.
	User *record.User
}

func livePendingEnrollmentKeyURL(dataCipher *encryption.DataCipher, user *record.User, staleBefore time.Time) (string, error) {
	if len(user.OTPEnrollmentSecretEncrypted) == 0 || !user.OTPEnrollmentIssuedAt.Valid {
		return "", nil
	}
	if user.OTPEnrollmentIssuedAt.Time.Before(staleBefore) {
		return "", nil
	}
	return dataCipher.Decrypt(user.OTPEnrollmentSecretEncrypted)
}

func classifyLostOTPChange(ctx context.Context, database OTPDatabase, userID int64, wantEnabled bool) error {
	current, err := database.GetUserByID(ctx, nil, userID)
	if err != nil {
		return err
	}
	if current == nil {
		return ErrUserNotFound
	}
	if current.OTPEnabled == wantEnabled {
		if wantEnabled {
			return ErrOTPAlreadyEnabled
		}
		return ErrOTPNotEnabled
	}
	return ErrConcurrentUpdate
}

// GetOTPEnrollment returns the active pending OTP enrollment seed for the user,
// or atomically installs a fresh seed when none is pending (#247).
func GetOTPEnrollment(
	ctx context.Context,
	database OTPDatabase,
	otpSecretGenerator OTPSecretGenerator,
	dataCipher *encryption.DataCipher,
	in GetOTPEnrollmentInput,
) (OTPEnrollmentResult, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return OTPEnrollmentResult{}, err
	}
	if user == nil {
		return OTPEnrollmentResult{}, ErrUserNotFound
	}
	if user.OTPEnabled {
		return OTPEnrollmentResult{}, ErrOTPAlreadyEnabled
	}

	now := time.Now().UTC()
	staleBefore := now.Add(-OTPEnrollmentLifetime)

	keyURL, err := livePendingEnrollmentKeyURL(dataCipher, user, staleBefore)
	if err != nil {
		return OTPEnrollmentResult{}, err
	}

	if keyURL == "" {
		if in.Settings == nil {
			return OTPEnrollmentResult{}, errs.New("settings are required to mint an OTP enrollment")
		}
		keyURL, err = otpSecretGenerator.GenerateKeyURL(signinmethods.AccountLabel(in.Settings, user), in.Settings.AppName)
		if err != nil {
			return OTPEnrollmentResult{}, err
		}

		secretEncrypted, enrollErr := dataCipher.Encrypt(keyURL)
		if enrollErr != nil {
			return OTPEnrollmentResult{}, enrollErr
		}

		installed, enrollErr := database.TryInstallPendingOTPEnrollment(ctx, nil, user.ID, secretEncrypted, now, staleBefore)
		if enrollErr != nil {
			return OTPEnrollmentResult{}, enrollErr
		}
		if !installed {
			user, enrollErr = database.GetUserByID(ctx, nil, user.ID)
			if enrollErr != nil {
				return OTPEnrollmentResult{}, enrollErr
			}
			if user == nil {
				return OTPEnrollmentResult{}, ErrUserNotFound
			}
			if user.OTPEnabled {
				return OTPEnrollmentResult{}, ErrOTPAlreadyEnabled
			}
			keyURL, enrollErr = livePendingEnrollmentKeyURL(dataCipher, user, staleBefore)
			if enrollErr != nil {
				return OTPEnrollmentResult{}, enrollErr
			}
			if keyURL == "" {
				return OTPEnrollmentResult{}, errs.New("no live pending OTP enrollment after the upsert, with OTP still disabled")
			}
		}
	}

	base64Image, err := otp.RenderQRCodeImage(keyURL)
	if err != nil {
		return OTPEnrollmentResult{}, err
	}

	secretKey, err := otp.SecretFromKeyURL(keyURL)
	if err != nil {
		return OTPEnrollmentResult{}, err
	}

	return OTPEnrollmentResult{
		Base64Image: base64Image,
		SecretKey:   secretKey,
	}, nil
}

// EnableOTP verifies otpCode against the server-issued pending enrollment seed,
// establishes the authenticator credential, emits post-commit audits and
// notices, and returns the reloaded user along with any newly created recovery
// codes.
func EnableOTP(
	ctx context.Context,
	database OTPDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
	in EnableOTPInput,
) (UpdateOTPResult, error) {
	user := in.User
	if user == nil {
		var err error
		user, err = database.GetUserBySubject(ctx, nil, in.Subject)
		if err != nil {
			return UpdateOTPResult{}, err
		}
		if user == nil {
			return UpdateOTPResult{}, ErrUserNotFound
		}
	}

	if user.OTPEnabled {
		return UpdateOTPResult{}, ErrOTPAlreadyEnabled
	}
	if strings.TrimSpace(in.OTPCode) == "" {
		return UpdateOTPResult{}, ErrOTPCodeRequired
	}

	otpCode := typedcode.Digits(in.OTPCode)
	if len(otpCode) != 6 {
		return UpdateOTPResult{}, ErrOTPCodeInvalid
	}
	for i := 0; i < 6; i++ {
		if otpCode[i] < '0' || otpCode[i] > '9' {
			return UpdateOTPResult{}, ErrOTPCodeInvalid
		}
	}

	now := time.Now().UTC()
	keyURL, err := livePendingEnrollmentKeyURL(dataCipher, user, now.Add(-OTPEnrollmentLifetime))
	if err != nil {
		return UpdateOTPResult{}, err
	}
	if keyURL == "" {
		return UpdateOTPResult{}, ErrOTPEnrollmentNotPending
	}

	pendingSecret, err := otp.SecretFromKeyURL(keyURL)
	if err != nil {
		return UpdateOTPResult{}, err
	}

	verified, err := otpcredential.VerifySupplied(ctx, database, user, pendingSecret, otpCode, now)
	if err != nil {
		return UpdateOTPResult{}, err
	}
	switch verified.Outcome {
	case otpcredential.OutcomeReplayed:
		current, readErr := database.GetUserByID(ctx, nil, user.ID)
		if readErr != nil {
			return UpdateOTPResult{}, readErr
		}
		if current == nil {
			return UpdateOTPResult{}, ErrUserNotFound
		}
		auditLogger.Log(ctx, audit.EventOTPCodeReplayDetected, map[string]interface{}{
			"user_id":        user.ID,
			"step":           verified.Step,
			"logged_in_user": in.Subject,
		})
		return UpdateOTPResult{}, ErrOTPIncorrectCode
	case otpcredential.OutcomeWrong:
		return UpdateOTPResult{}, ErrOTPIncorrectCode
	case otpcredential.OutcomeClockAhead:
		auditLogger.Log(ctx, audit.EventAuthFailedOTP, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": in.Subject,
			"reason":         audit.AuthFailedOTPClockAhead,
		})
		return UpdateOTPResult{}, ErrOTPClockAhead
	}

	established, err := otpcredential.Establish(ctx, database, dataCipher, user, pendingSecret)
	if err != nil {
		return UpdateOTPResult{}, err
	}
	if !established.Established {
		return UpdateOTPResult{}, classifyLostOTPChange(ctx, database, user.ID, true)
	}

	to := accountnotice.To(established.Current)
	if len(established.RecoveryCodes) > 0 {
		notifier.Send(accountnotice.RecoveryCodesCreated, to)
	}
	notifier.Send(accountnotice.OTPEnabled, to)

	auditLogger.Log(ctx, audit.EventEnabledOTP, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})
	if len(established.RecoveryCodes) > 0 {
		auditLogger.Log(ctx, audit.EventRecoveryCodesCreated, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": in.Subject,
		})
	}
	if len(established.RevokedPasswordGrants.RevokedRefreshTokenJTIs) > 0 {
		revocation.LogRevokedPasswordGrants(ctx, auditLogger, user.ID,
			revocation.ReasonTwoFactorEnabled, in.Subject, established.RevokedPasswordGrants)
	}

	updated, err := database.GetUserByID(ctx, nil, user.ID)
	if err != nil {
		return UpdateOTPResult{}, err
	}
	if updated == nil {
		return UpdateOTPResult{}, ErrUserNotFound
	}

	return UpdateOTPResult{
		User:          updated,
		RecoveryCodes: established.RecoveryCodes,
	}, nil
}

// DisableOTP removes the caller's enrolled authenticator, advances
// Level2Generation, purges remembered browsers, deletes recovery codes if no
// Level 2 factor remains, emits post-commit audits and notices, and returns
// the reloaded user.
func DisableOTP(
	ctx context.Context,
	database OTPDatabase,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	in DisableOTPInput,
) (UpdateOTPResult, error) {
	user := in.User
	if user == nil {
		var err error
		user, err = database.GetUserBySubject(ctx, nil, in.Subject)
		if err != nil {
			return UpdateOTPResult{}, err
		}
		if user == nil {
			return UpdateOTPResult{}, ErrUserNotFound
		}
	}

	if !user.OTPEnabled {
		return UpdateOTPResult{}, ErrOTPNotEnabled
	}

	removed, err := otpcredential.Remove(ctx, database, user)
	if err != nil {
		return UpdateOTPResult{}, err
	}
	if !removed.Removed {
		return UpdateOTPResult{}, classifyLostOTPChange(ctx, database, user.ID, false)
	}

	to := accountnotice.To(removed.Current)
	if removed.RecoveryCodesDeleted {
		notifier.Send(accountnotice.RecoveryCodesRemoved, to)
	}
	notifier.Send(accountnotice.OTPDisabled, to)

	auditLogger.Log(ctx, audit.EventDisabledOTP, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})
	if removed.RecoveryCodesDeleted {
		auditLogger.Log(ctx, audit.EventRecoveryCodesDeleted, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": in.Subject,
		})
	}
	rememberedbrowser.LogOwnerForgotten(ctx, auditLogger, rememberedbrowser.OwnerForgottenAudit{
		UserID:        user.ID,
		Reason:        audit.RememberedBrowserReasonAuthenticatorRemoved,
		AffectedCount: removed.ForgottenRememberedBrowserCount,
		ActorSource:   audit.RememberedBrowserActorSourceSelf,
		LoggedInUser:  in.Subject,
	})

	updated, err := database.GetUserByID(ctx, nil, user.ID)
	if err != nil {
		return UpdateOTPResult{}, err
	}
	if updated == nil {
		return UpdateOTPResult{}, ErrUserNotFound
	}

	return UpdateOTPResult{User: updated}, nil
}
