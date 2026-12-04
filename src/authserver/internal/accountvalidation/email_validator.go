package accountvalidation

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/emailaddress"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// emailValidatorDatabase is what the account email validator reads: the rows that decide whether
// an address is already somebody else's.
type emailValidatorDatabase interface {
	GetUserByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.User, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

type EmailValidator struct {
	database emailValidatorDatabase
}

func NewEmailValidator(database emailValidatorDatabase) *EmailValidator {
	return &EmailValidator{
		database: database,
	}
}

// MaxEmailLength is the longest address an account may hold, in characters: every place that sets
// one applies it, the administrator's change through ValidateEmailChange, the self-service change
// through ValidateEmail, and creating a user and self-registration in their own handlers, so all
// four engines store the same addresses (#207). The email settings' sender address and the first
// start's GOIABADA_ADMIN_EMAIL read it too. It aliases core/emailaddress.MaxLength (254, RFC 5321
// section 4.5.3.1.3) (#632, #713 decision 11).
const MaxEmailLength = emailaddress.MaxLength

func (val *EmailValidator) ValidateEmailAddress(emailAddress string) error {
	// i18n surface: A | C — emitted to browser-flow handlers and admin/account API.
	if err := emailaddress.CheckFormat(emailAddress); err != nil {
		return i18n.NewLocalizedError(i18n.ErrCodeEmailInvalidFormat, nil)
	}

	return nil
}

// ValidateEmail checks that an email address is present, well-formed and within MaxEmailLength,
// without looking up whether another account holds it (#947 decision 6).
func (val *EmailValidator) ValidateEmail(email string) error {
	// i18n surface: C — admin/account API.
	if len(email) == 0 {
		return i18n.NewLocalizedError(i18n.ErrCodeEmailRequired, nil)
	}

	if err := val.ValidateEmailAddress(email); err != nil {
		return err
	}

	if inputvalidation.TextLength(email) > MaxEmailLength {
		return i18n.NewLocalizedError(i18n.ErrCodeEmailTooLong, map[string]any{"max": MaxEmailLength})
	}

	return nil
}

// ValidateEmailChange validates an email change for a given subject, which an administrator's
// update of a user's address calls. It checks presence, format, max length and uniqueness across
// users. There is no confirmation field: confirmation is a UI concern, and the administrator's
// endpoint, the one caller that had passed one, passed the address as its own confirmation (#433).
func (val *EmailValidator) ValidateEmailChange(ctx context.Context, email string, subject string) error {
	// i18n surface: C — admin/account API.
	if err := val.ValidateEmail(email); err != nil {
		return err
	}

	user, err := val.database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return err
	}
	// An unresolvable subject is not a validation problem the caller can show to
	// a user: it means the request carried a stale or forged subject. Surface it
	// as an error. Guarding the comparison below with `user != nil` instead would
	// make the whole condition false and so report the change as valid, silently
	// skipping the uniqueness check and letting one account claim an address that
	// belongs to another.
	if user == nil {
		return errs.New("subject not found: " + subject)
	}

	userByEmail, err := val.database.GetUserByEmail(ctx, nil, email)
	if err != nil {
		return err
	}

	if userByEmail != nil && userByEmail.Subject != user.Subject {
		return i18n.NewLocalizedError(i18n.ErrCodeEmailAlreadyRegistered, nil)
	}

	return nil
}
