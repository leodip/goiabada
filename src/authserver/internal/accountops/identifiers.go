package accountops

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// IdentifierWriter is the narrow database port for self-service email removal
// and sign-in username changes.
type IdentifierWriter interface {
	ProfileWriter
	SetUserEmail(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// RemoveEmailInput holds the plain values for removing the caller's email.
type RemoveEmailInput struct {
	Subject string
	// User is the edge-read user snapshot compared unconditionally under lock.
	User *record.User
}

// ChangeUsernameInput holds the plain values for changing or clearing the
// caller's sign-in username.
type ChangeUsernameInput struct {
	Subject  string
	Username string
	// User is the edge-read user snapshot compared unconditionally under lock.
	User *record.User
}

// RemoveEmail removes the account's email address and pending email change
// when permitted by the live identity policy, emits audit and notice after
// commit, and returns the saved user row.
func RemoveEmail(
	ctx context.Context,
	database IdentifierWriter,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	in RemoveEmailInput,
) (*record.User, error) {
	return changeAccountIdentifier(ctx, database, auditLogger, notifier, in.Subject, in.User, true, "")
}

// ChangeUsername updates or clears the account's sign-in username when
// permitted by the live identity policy, emits audit and notice after commit,
// and returns the saved user row.
func ChangeUsername(
	ctx context.Context,
	database IdentifierWriter,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	in ChangeUsernameInput,
) (*record.User, error) {
	return changeAccountIdentifier(ctx, database, auditLogger, notifier, in.Subject, in.User, false, strings.TrimSpace(in.Username))
}

func changeAccountIdentifier(
	ctx context.Context,
	database IdentifierWriter,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	subject string,
	user *record.User,
	removeEmail bool,
	username string,
) (*record.User, error) {
	if user == nil {
		var err error
		user, err = database.GetUserBySubject(ctx, nil, subject)
		if err != nil {
			return nil, err
		}
		if user == nil {
			return nil, ErrUserNotFound
		}
	}

	if !removeEmail && username != "" && !identity.ValidUsername(username) {
		return nil, ErrUsernameInvalid
	}

	var saved record.User
	var prior accountnotice.Recipient
	var changed bool
	err := withLockedIdentifiers(ctx, database, user.ID, func(tx *sql.Tx, current *record.User, settings *record.Settings) error {
		saved = record.User{}
		prior = accountnotice.Recipient{}
		changed = false

		if !current.Enabled || current.PasswordHash != user.PasswordHash || current.Email != user.Email || current.Username != user.Username {
			return ErrConcurrentUpdate
		}
		p := settings.Identity()
		prior = accountnotice.To(current)
		saved = *current
		if removeEmail {
			switch {
			case p.Collection == identity.None:
				return i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil)
			case p.Collection == identity.Required:
				return i18n.NewLocalizedError(i18n.ErrCodeEmailRequiredToRemove, nil)
			case p.Collection != identity.Optional:
				return i18n.NewLocalizedError(i18n.ErrCodeIdentifierPolicyNotMet, nil)
			case current.Username == "":
				return i18n.NewLocalizedError(i18n.ErrCodeEmailRemovalRequiresUsername, nil)
			case !p.Accepts("", current.Username):
				return i18n.NewLocalizedError(i18n.ErrCodeIdentifierPolicyNotMet, nil)
			}
			changed = current.Email != "" || current.PendingEmail.Valid
			if !changed {
				return nil
			}
			saved.ApplyEmailAddress("", false)
			return database.SetUserEmail(ctx, tx, &saved)
		}
		if p.Mode == identity.Email {
			return i18n.NewLocalizedError(i18n.ErrCodeUsernameSignInDisabled, nil)
		}
		if !p.Accepts(current.Email, username) {
			switch {
			case username == "" && p.Mode == identity.Username:
				return i18n.NewLocalizedError(i18n.ErrCodeUsernameRequired, nil)
			case username == "" && current.Email == "":
				return i18n.NewLocalizedError(i18n.ErrCodeUsernameRequiredWithoutEmail, nil)
			case p.Collection == identity.None && current.Email != "":
				return i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil)
			case p.Collection == identity.Required && current.Email == "":
				return i18n.NewLocalizedError(i18n.ErrCodeUserEmailRequired, nil)
			default:
				return i18n.NewLocalizedError(i18n.ErrCodeIdentifierPolicyNotMet, nil)
			}
		}
		changed = current.Username != username
		if !changed {
			return nil
		}
		saved.Username = username
		return database.SetUserProfile(ctx, tx, &saved, false)
	})
	if errors.Is(err, data.ErrUniqueViolation) {
		return nil, ErrUsernameTaken
	}
	if errors.Is(err, ErrAccountGone) {
		return nil, ErrConcurrentUpdate
	}
	if err != nil {
		return nil, err
	}

	if changed {
		details := map[string]any{"user_id": user.ID, "logged_in_user": subject}
		event, notice := audit.EventUpdatedOwnUsername, accountnotice.UsernameChanged
		if removeEmail {
			event, notice = audit.EventUpdatedOwnEmail, accountnotice.EmailAddressChanged
			details["removed"] = true
		}
		auditLogger.Log(ctx, event, details)
		notifier.Send(notice, prior)
	}

	return &saved, nil
}
