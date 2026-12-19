package accountops

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// EmailDatabase is the narrow database port for requesting a pending email
// change.
type EmailDatabase interface {
	IdentifierLocks
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryStorePendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, fromEmail string,
		fromVerified bool, fromPasswordHash string, fromPendingEmail sql.NullString, fromCodeEncrypted []byte,
		pendingEmail string, codeEncrypted []byte, issuedAt time.Time) (bool, time.Time, error)
}

// EmailPendingDatabase is the narrow database port for cancelling a pending
// email change.
type EmailPendingDatabase interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryCancelPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, email string,
		pendingEmail string, codeEncrypted []byte, lapsedBefore time.Time) (bool, time.Time, error)
}

// CheckAccountEmailAvailable checks whether self-service email changes and
// verification flows are enabled by settings (email collection on and SMTP
// enabled). Callers invoke it both as a pre-password check and inside locked
// identifier transactions.
func CheckAccountEmailAvailable(settings *record.Settings) error {
	if settings.Identity().Collection == identity.None {
		return &CodedError{
			Code:    "VALIDATION_ERROR",
			Message: i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil),
		}
	}
	if !settings.SMTPEnabled {
		return &CodedError{
			Code:    "SMTP_NOT_ENABLED",
			Message: i18n.NewLocalizedError(errcode.SMTPNotEnabled, nil),
		}
	}
	return nil
}

// RequestEmailChangeInput holds the plain values for requesting a self-service
// email change.
type RequestEmailChangeInput struct {
	Subject             string
	Email               string
	Settings            *record.Settings
	AdminConsoleBaseURL string
	// User is the edge-read user snapshot (verified at the API edge or loaded
	// from the caller's session). Its email, verification, password hash, and
	// pending fields are compared conditionally under lock.
	User *record.User
}

// RequestEmailChange validates the target address, stores a pending email
// change with a sealed verification code under identifier locks, audits the
// request, and mails the verification code to the pending address.
func RequestEmailChange(
	ctx context.Context,
	database EmailDatabase,
	emailValidator EmailValidator,
	emailRenderer EmailRenderer,
	emailSender EmailSender,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	in RequestEmailChangeInput,
) (*record.User, error) {
	if err := CheckAccountEmailAvailable(in.Settings); err != nil {
		return nil, err
	}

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

	email := strings.ToLower(strings.TrimSpace(in.Email))
	if email != "" && email == user.Email {
		return user, nil
	}

	if validationErr := emailValidator.ValidateEmail(email); validationErr != nil {
		return nil, validationErr
	}

	verificationCode := GenerateEmailVerificationCode()
	encrypted, err := dataCipher.Encrypt(SealPendingEmailVerificationCode(verificationCode, email))
	if err != nil {
		return nil, errs.Wrap(err, "Failed to encrypt verification code")
	}

	issuedAt := time.Now().UTC().Truncate(time.Microsecond)
	var stored bool
	var updatedAt time.Time
	err = withLockedIdentifiers(ctx, database, user.ID, func(tx *sql.Tx, _ *record.User, current *record.Settings) error {
		stored = false
		updatedAt = time.Time{}
		if refusal := CheckAccountEmailAvailable(current); refusal != nil {
			return refusal
		}
		var writeErr error
		stored, updatedAt, writeErr = database.TryStorePendingEmailChange(ctx, tx, user.ID,
			user.Email, user.EmailVerified, user.PasswordHash, user.PendingEmail, user.EmailVerificationCodeEncrypted,
			email, encrypted, issuedAt)
		return writeErr
	})
	if err != nil {
		var coded *CodedError
		if isErrorAs(err, &coded) {
			return nil, err
		}
		return nil, errs.Wrap(err, "Failed to store pending email change")
	}
	if !stored {
		return nil, ErrConcurrentUpdate
	}

	emailDigest := hashutil.HashString(email)
	auditLogger.Log(ctx, audit.EventRequestedOwnEmailChange, map[string]interface{}{
		"user_id":        user.ID,
		"email_digest":   emailDigest,
		"logged_in_user": in.Subject,
	})

	values := emailtemplate.Values{
		Name:   email,
		Link:   in.AdminConsoleBaseURL + "/account/email-verification",
		Code:   verificationCode,
		Expiry: EmailVerificationCodeLifetime,
	}
	recipientCtx := i18n.WithRecipientLanguage(ctx, user.PageLanguage, user.Locale)
	message, err := emailRenderer.RenderEmail(recipientCtx, emailtemplate.VerificationCode, values)
	if err != nil {
		return nil, errs.Wrap(err, "Failed to render the verification email")
	}

	sendInput := &emaildelivery.SendEmailInput{
		To:       email,
		Subject:  message.Subject,
		HTMLBody: message.HTML,
	}
	if _, err := emailSender.SendEmail(ctx, emaildelivery.SMTPConfigFromSettings(in.Settings), sendInput); err != nil {
		return nil, errs.Wrap(err, "Failed to send verification email")
	}

	auditLogger.Log(ctx, audit.EventSentEmailVerificationMessage, map[string]interface{}{
		"user_id":        user.ID,
		"email_digest":   emailDigest,
		"logged_in_user": in.Subject,
	})

	user.PendingEmail = sql.NullString{String: email, Valid: true}
	user.EmailVerificationCodeEncrypted = encrypted
	user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: issuedAt, Valid: true}
	user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

	return user, nil
}

// CancelPendingEmailChange cancels an active pending self-service email change
// without requiring SMTP to be enabled (#947 decisions 3, 5, 9 and 16).
func CancelPendingEmailChange(
	ctx context.Context,
	database EmailPendingDatabase,
	auditLogger AuditLogger,
	subject string,
) (*record.User, error) {
	user, err := database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	now := time.Now().UTC()
	pendingEmail := user.ActivePendingEmail(now)
	if pendingEmail == "" {
		return user, nil
	}

	cancelled, updatedAt, err := database.TryCancelPendingEmailChange(ctx, nil, user.ID, user.Email,
		pendingEmail, user.EmailVerificationCodeEncrypted, record.PendingEmailChangeLapsedBefore(now))
	if err != nil {
		return nil, errs.Wrap(err, "Failed to cancel pending email change")
	}
	if !cancelled {
		current, rereadErr := database.GetUserBySubject(ctx, nil, subject)
		if rereadErr != nil {
			return nil, rereadErr
		}
		if current == nil {
			return nil, ErrUserNotFound
		}
		if current.ActivePendingEmail(time.Now().UTC()) == "" {
			return current, nil
		}
		return nil, ErrConcurrentUpdate
	}

	auditLogger.Log(ctx, audit.EventCancelledOwnEmailChange, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": subject,
	})

	user.PendingEmail = sql.NullString{}
	user.EmailVerificationCodeEncrypted = nil
	user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

	return user, nil
}
