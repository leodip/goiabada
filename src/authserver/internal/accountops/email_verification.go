package accountops

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/typedcode"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/personname"
)

// EmailVerificationDatabase is the narrow database port for sending and
// confirming email verification codes.
type EmailVerificationDatabase interface {
	IdentifierLocks
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryStoreEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte,
		issuedAt time.Time, issuedNotAfter time.Time) (bool, error)
	TryStorePendingEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string,
		pendingEmail string, codeEncrypted []byte, issuedAt time.Time, issuedNotAfter time.Time) (bool, error)
	TryVerifyUserEmail(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte) (bool, time.Time, error)
	TryConfirmPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, fromEmail string,
		fromVerified bool, pendingEmail string, codeEncrypted []byte) (bool, time.Time, error)
	TryDropPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, pendingEmail string,
		codeEncrypted []byte) (bool, error)
}

// SendEmailVerificationInput holds the plain values for sending a verification
// code to the current or pending email address.
type SendEmailVerificationInput struct {
	Subject             string
	Settings            *record.Settings
	AdminConsoleBaseURL string
}

// SendEmailVerificationResult reports the outcome of SendEmailVerification.
type SendEmailVerificationResult struct {
	UserID                int64
	EmailVerified         bool
	TooManyRequests       bool
	WaitInSeconds         int
	EmailVerificationSent bool
	EmailDestination      string
}

// SendEmailVerification claims the resend cooldown slot and mails a fresh
// verification code to the active pending email or unverified current email.
func SendEmailVerification(
	ctx context.Context,
	database EmailVerificationDatabase,
	emailRenderer EmailRenderer,
	emailSender EmailSender,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	in SendEmailVerificationInput,
) (SendEmailVerificationResult, error) {
	if err := CheckAccountEmailAvailable(in.Settings); err != nil {
		return SendEmailVerificationResult{}, err
	}

	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return SendEmailVerificationResult{}, errs.Wrap(err, "Failed to get user by subject in email verification send (first call)")
	}
	if user == nil {
		return SendEmailVerificationResult{}, ErrUserNotFound
	}

	now := time.Now().UTC()
	if res, skip := emailVerificationSendNotNeeded(user, now); skip {
		return res, nil
	}

	pendingEmail := user.ActivePendingEmail(now)
	if pendingEmail == "" && user.Email == "" {
		return SendEmailVerificationResult{}, i18n.NewLocalizedError(i18n.ErrCodeEmailNotSet, nil)
	}

	verificationCode := GenerateEmailVerificationCode()
	targetEmail := user.Email
	recipientName := emailtemplate.RecipientName(personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), user.Email)
	payload := verificationCode
	if pendingEmail != "" {
		targetEmail = pendingEmail
		recipientName = pendingEmail
		payload = SealPendingEmailVerificationCode(verificationCode, pendingEmail)
	}
	encrypted, err := dataCipher.Encrypt(payload)
	if err != nil {
		return SendEmailVerificationResult{}, errs.Wrap(err, "Failed to encrypt verification code")
	}

	issuedAt := time.Now().UTC()
	var claimed bool
	if pendingEmail != "" {
		claimed, err = database.TryStorePendingEmailVerificationCode(ctx, nil, user.ID, user.Email,
			pendingEmail, encrypted, issuedAt, issuedAt.Add(-EmailVerificationCodeLifetime))
	} else {
		claimed, err = database.TryStoreEmailVerificationCode(ctx, nil, user.ID, user.Email, encrypted,
			issuedAt, issuedAt.Add(-EmailVerificationCodeLifetime))
	}
	if err != nil {
		return SendEmailVerificationResult{UserID: user.ID}, errs.Wrap(err, "Failed to store the verification code")
	}
	if !claimed {
		current, rereadErr := database.GetUserBySubject(ctx, nil, in.Subject)
		if rereadErr != nil {
			return SendEmailVerificationResult{UserID: user.ID}, errs.Wrap(rereadErr, "Failed to get user by subject in email verification send (after a lost claim)")
		}
		if current != nil {
			if res, skip := emailVerificationSendNotNeeded(current, time.Now().UTC()); skip {
				return res, nil
			}
		}
		return SendEmailVerificationResult{UserID: user.ID}, ErrEmailVerificationChanged
	}
	if pendingEmail == "" {
		user.PendingEmail = sql.NullString{}
	}
	user.EmailVerificationCodeEncrypted = encrypted
	user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: issuedAt, Valid: true}

	values := emailtemplate.Values{
		Name:   recipientName,
		Link:   in.AdminConsoleBaseURL + "/account/email-verification",
		Code:   verificationCode,
		Expiry: EmailVerificationCodeLifetime,
	}
	recipientCtx := i18n.WithRecipientLanguage(ctx, user.PageLanguage, user.Locale)
	message, err := emailRenderer.RenderEmail(recipientCtx, emailtemplate.VerificationCode, values)
	if err != nil {
		return SendEmailVerificationResult{UserID: user.ID}, errs.Wrap(err, "Failed to render the verification email")
	}

	sendInput := &emaildelivery.SendEmailInput{
		To:       targetEmail,
		Subject:  message.Subject,
		HTMLBody: message.HTML,
	}
	if _, err := emailSender.SendEmail(ctx, emaildelivery.SMTPConfigFromSettings(in.Settings), sendInput); err != nil {
		return SendEmailVerificationResult{UserID: user.ID}, errs.Wrap(err, "Failed to send verification email")
	}

	auditLogger.Log(ctx, audit.EventSentEmailVerificationMessage, map[string]interface{}{
		"user_id":        user.ID,
		"email_digest":   hashutil.HashString(targetEmail),
		"logged_in_user": in.Subject,
	})

	return SendEmailVerificationResult{
		UserID:                user.ID,
		EmailVerificationSent: true,
		EmailDestination:      targetEmail,
	}, nil
}

func emailVerificationSendNotNeeded(user *record.User, now time.Time) (SendEmailVerificationResult, bool) {
	if user.ActivePendingEmail(now) == "" && user.EmailVerified {
		return SendEmailVerificationResult{UserID: user.ID, EmailVerified: true}, true
	}
	if user.EmailVerificationCodeIssuedAt.Valid {
		remaining := int(math.Ceil(user.EmailVerificationCodeIssuedAt.Time.Add(EmailVerificationCodeLifetime).Sub(now).Seconds()))
		if remaining > 0 {
			return SendEmailVerificationResult{UserID: user.ID, TooManyRequests: true, WaitInSeconds: remaining}, true
		}
	}
	return SendEmailVerificationResult{}, false
}

// VerifyEmailInput holds the plain values for verifying an email or confirming
// a pending email change.
type VerifyEmailInput struct {
	Subject          string
	VerificationCode string
	Settings         *record.Settings
}

// VerifyEmail verifies the submitted code against the current unverified email
// or confirms an active pending email change, emitting audits and the
// email-address-changed notice to the prior verified address.
func VerifyEmail(
	ctx context.Context,
	database EmailVerificationDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
	in VerifyEmailInput,
) (*record.User, error) {
	if err := CheckAccountEmailAvailable(in.Settings); err != nil {
		return nil, err
	}

	code := typedcode.DigitsAndLatin(strings.TrimSpace(in.VerificationCode))

	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	now := time.Now().UTC()
	pendingEmail := user.ActivePendingEmail(now)
	if pendingEmail == "" && user.Email == "" {
		return nil, i18n.NewLocalizedError(i18n.ErrCodeEmailNotSet, nil)
	}
	if pendingEmail == "" && user.EmailVerified {
		return user, nil
	}

	storedPlaintext, err := dataCipher.Decrypt(user.EmailVerificationCodeEncrypted)
	if err != nil {
		storedPlaintext = ""
	}

	storedCode, sealedEmail, forPending, opened := OpenEmailVerificationCode(storedPlaintext)
	targetMatches := (pendingEmail != "" && forPending && sealedEmail == pendingEmail) ||
		(pendingEmail == "" && !forPending)
	codeMatches := opened && targetMatches && len(code) > 0 &&
		subtle.ConstantTimeCompare([]byte(storedCode), []byte(strings.ToUpper(code))) == 1

	if !codeMatches || !user.EmailVerificationCodeIssuedAt.Valid ||
		user.EmailVerificationCodeIssuedAt.Time.Add(EmailVerificationCodeLifetime).Before(now) {
		recordCredentialFailure(credentialFailures)
		auditLogger.Log(ctx, audit.EventFailedEmailVerificationCode, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": in.Subject,
		})
		return nil, ErrVerificationCodeInvalid
	}

	codeEncrypted := user.EmailVerificationCodeEncrypted
	if pendingEmail != "" {
		var updatedAt time.Time
		for attempt := 1; ; attempt++ {
			var confirmed bool
			err = withLockedIdentifiers(ctx, database, user.ID, func(tx *sql.Tx, _ *record.User, current *record.Settings) error {
				confirmed = false
				updatedAt = time.Time{}
				if refusal := CheckAccountEmailAvailable(current); refusal != nil {
					return refusal
				}
				var writeErr error
				confirmed, updatedAt, writeErr = database.TryConfirmPendingEmailChange(ctx, tx, user.ID,
					user.Email, user.EmailVerified, pendingEmail, codeEncrypted)
				return writeErr
			})
			if err != nil {
				var coded *CodedError
				if errors.As(err, &coded) {
					return nil, err
				}
				if errors.Is(err, data.ErrUniqueViolation) {
					if dropErr := dropConflictingPendingEmailChange(ctx, database, dataCipher,
						in.Subject, user.ID, pendingEmail, codeEncrypted, storedPlaintext,
						user.EmailVerificationCodeIssuedAt.Time); dropErr != nil {
						return nil, dropErr
					}
					return nil, ErrEmailAlreadyExists
				}
				return nil, err
			}
			if confirmed {
				break
			}
			current, readErr := database.GetUserBySubject(ctx, nil, in.Subject)
			if readErr != nil {
				return nil, readErr
			}
			if current != nil && current.Email == pendingEmail && current.EmailVerified {
				return current, nil
			}
			if attempt == 1 && pendingChangeCodeSealedAgain(dataCipher, current, user.Email, user.EmailVerified,
				pendingEmail, storedPlaintext, time.Now().UTC()) {
				codeEncrypted = current.EmailVerificationCodeEncrypted
				continue
			}
			return nil, ErrVerificationCodeInvalid
		}

		previousEmail := user.Email
		previousEmailVerified := user.EmailVerified
		user.Email = pendingEmail
		user.EmailVerified = true
		user.PendingEmail = sql.NullString{}
		user.EmailVerificationCodeEncrypted = nil
		user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

		auditLogger.Log(ctx, audit.EventUpdatedOwnEmail, map[string]interface{}{
			"user_id":        user.ID,
			"email_digest":   hashutil.HashString(pendingEmail),
			"logged_in_user": in.Subject,
		})
		auditLogger.Log(ctx, audit.EventVerifiedEmail, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": in.Subject,
		})

		notifier.Send(accountnotice.EmailAddressChanged, accountnotice.Recipient{
			UserID:        user.ID,
			Email:         previousEmail,
			EmailVerified: previousEmailVerified,
			Name:          personname.FullName(user.GivenName, user.MiddleName, user.FamilyName),
			PageLanguage:  user.PageLanguage,
			Locale:        user.Locale,
		})
		return user, nil
	}

	var updatedAt time.Time
	for attempt := 1; ; attempt++ {
		var verified bool
		verified, updatedAt, err = database.TryVerifyUserEmail(ctx, nil, user.ID, user.Email, codeEncrypted)
		if err != nil {
			return nil, err
		}
		if verified {
			break
		}
		current, readErr := database.GetUserBySubject(ctx, nil, in.Subject)
		if readErr != nil {
			return nil, readErr
		}
		if current != nil && current.EmailVerified && current.Email == user.Email {
			return current, nil
		}
		if attempt == 1 && pendingCodeSealedAgain(dataCipher, current, user.Email, storedPlaintext, time.Now().UTC()) {
			codeEncrypted = current.EmailVerificationCodeEncrypted
			continue
		}
		return nil, ErrVerificationCodeInvalid
	}

	user.EmailVerified = true
	user.EmailVerificationCodeEncrypted = nil
	if user.PendingEmail.Valid && user.PendingEmail.String == user.Email {
		user.PendingEmail = sql.NullString{}
	}
	user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

	auditLogger.Log(ctx, audit.EventVerifiedEmail, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})

	return user, nil
}

func pendingCodeSealedAgain(dataCipher *encryption.DataCipher, current *record.User, email string,
	compared string, now time.Time) bool {
	if current == nil || current.EmailVerified || current.Email != email ||
		current.ActivePendingEmail(now) != "" || len(current.EmailVerificationCodeEncrypted) == 0 {
		return false
	}
	pending, err := dataCipher.Decrypt(current.EmailVerificationCodeEncrypted)
	if err != nil || len(pending) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pending), []byte(compared)) == 1
}

func pendingChangeCodeSealedAgain(dataCipher *encryption.DataCipher, current *record.User, email string,
	fromVerified bool, pendingEmail string, compared string, now time.Time) bool {
	if current == nil || current.Email != email || current.EmailVerified != fromVerified ||
		current.ActivePendingEmail(now) != pendingEmail || len(current.EmailVerificationCodeEncrypted) == 0 {
		return false
	}
	pending, err := dataCipher.Decrypt(current.EmailVerificationCodeEncrypted)
	if err != nil || len(pending) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pending), []byte(compared)) == 1
}

func dropConflictingPendingEmailChange(ctx context.Context, database EmailVerificationDatabase,
	dataCipher *encryption.DataCipher, subject string, userID int64, pendingEmail string,
	codeEncrypted []byte, comparedPlaintext string, issuedAt time.Time) error {

	for attempt := 1; ; attempt++ {
		dropped, err := database.TryDropPendingEmailChange(ctx, nil, userID, pendingEmail, codeEncrypted)
		if err != nil {
			return errs.Wrap(err, "Failed to drop pending email change after unique violation")
		}
		if dropped {
			return nil
		}
		current, err := database.GetUserBySubject(ctx, nil, subject)
		if err != nil {
			return errs.Wrap(err, "Failed to re-read user after missed pending email drop")
		}
		if !samePendingIssuanceResealed(dataCipher, current, pendingEmail, comparedPlaintext, issuedAt) {
			return nil
		}
		if attempt >= 2 {
			return errs.New("Failed to drop resealed pending email change after unique violation")
		}
		codeEncrypted = current.EmailVerificationCodeEncrypted
	}
}

func samePendingIssuanceResealed(dataCipher *encryption.DataCipher, current *record.User,
	pendingEmail string, compared string, issuedAt time.Time) bool {
	if current == nil || !current.PendingEmail.Valid || current.PendingEmail.String != pendingEmail ||
		!current.EmailVerificationCodeIssuedAt.Valid || !current.EmailVerificationCodeIssuedAt.Time.Equal(issuedAt) ||
		len(current.EmailVerificationCodeEncrypted) == 0 {
		return false
	}
	pending, err := dataCipher.Decrypt(current.EmailVerificationCodeEncrypted)
	if err != nil || len(pending) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pending), []byte(compared)) == 1
}

func isErrorAs[T any](err error, target *T) bool {
	return errors.As(err, target)
}
