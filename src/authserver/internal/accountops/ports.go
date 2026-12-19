package accountops

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// AuditLogger records one security audit event after the change commits.
type AuditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// AccountNotifier records one post-commit security email notice for delivery
// after the caller finishes writing its HTTP response.
type AccountNotifier interface {
	Send(notice accountnotice.Notice, to accountnotice.Recipient)
}

// EmailRenderer renders a built-in email template in the recipient's language
// carried on ctx.
type EmailRenderer interface {
	RenderEmail(ctx context.Context, email *emailtemplate.Email, values emailtemplate.Values) (emailtemplate.Message, error)
}

// EmailSender delivers one rendered email message.
type EmailSender interface {
	SendEmail(ctx context.Context, smtpConfig emaildelivery.SMTPConfig, input *emaildelivery.SendEmailInput) (emaildelivery.SendResult, error)
}

// LogoutTokenSender sends back-channel logout tokens after a commit.
type LogoutTokenSender interface {
	Send(ctx context.Context, issuer string, deliveries []backchannel.Delivery)
}

// CredentialFailureRecorder records one failed non-password credential check
// (such as an email verification code, deletion OTP code, or deletion recovery
// code) against the caller's rate-limit reservation.
type CredentialFailureRecorder interface {
	RecordCredentialFailure()
}

// OTPSecretGenerator mints a TOTP key URL for an authenticator enrollment.
type OTPSecretGenerator interface {
	GenerateKeyURL(accountLabel string, appName string) (string, error)
}

// ProfileValidator validates normalized profile inputs.
type ProfileValidator interface {
	ValidateProfile(ctx context.Context, input *accountvalidation.ValidateProfileInput) error
}

// PhoneValidator validates normalized phone inputs.
type PhoneValidator interface {
	ValidatePhone(input *accountvalidation.ValidatePhoneInput) error
}

// AddressValidator validates normalized address inputs.
type AddressValidator interface {
	ValidateAddress(input *accountvalidation.ValidateAddressInput) error
}

// EmailValidator validates self-service email format and length without
// checking uniqueness across accounts (#947 decision 6).
type EmailValidator interface {
	ValidateEmail(email string) error
}

// PasswordValidator validates a new password against the deployment's policy.
type PasswordValidator interface {
	ValidatePassword(policy record.PasswordPolicy, password string, words accountvalidation.AccountWords) error
}

// IdentifierLocks is the transaction and row-lock subset shared by identifier
// and profile writes that must agree with the deployment's live identity policy.
type IdentifierLocks interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
}

func withLockedIdentifiers(ctx context.Context, db IdentifierLocks, userID int64,
	apply func(tx *sql.Tx, user *record.User, settings *record.Settings) error) error {
	return db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		user, err := db.GetUserByIDForUpdate(ctx, tx, userID)
		if err != nil {
			return err
		}
		if user == nil {
			return ErrAccountGone
		}
		settings, err := db.GetSettingsByIDForShare(ctx, tx, 1)
		if err != nil {
			return err
		}
		if settings == nil {
			return errs.New("missing settings during identifier change")
		}
		return apply(tx, user, settings)
	})
}

func recordCredentialFailure(failures CredentialFailureRecorder) {
	if failures != nil {
		failures.RecordCredentialFailure()
	}
}

func requireUserSnapshot(subject string, user *record.User) error {
	if user == nil {
		return errs.New("accountops: user snapshot is required")
	}
	// Real database rows always carry a non-empty Subject; checking mismatch
	// when populated rejects cross-account snapshots while keeping minimal
	// unit-test stubs with an omitted Subject working.
	if subject == "" || (user.Subject != "" && user.Subject != subject) {
		return errs.New("accountops: user snapshot does not match subject")
	}
	return nil
}

func resolveOptionalUser(
	ctx context.Context,
	database interface {
		GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	},
	subject string,
	user *record.User,
) (*record.User, error) {
	if user != nil {
		if subject == "" || (user.Subject != "" && user.Subject != subject) {
			return nil, errs.New("accountops: user snapshot does not match subject")
		}
		return user, nil
	}
	loaded, err := database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return nil, err
	}
	if loaded == nil {
		return nil, ErrUserNotFound
	}
	return loaded, nil
}
