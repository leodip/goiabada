package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

var errSelfUsername = errors.New("sign-in username change requires account API")
var errStaleIdentifier = errors.New("identifiers changed during password confirmation")

type identifierLocks interface {
	RunInTransaction(context.Context, func(*sql.Tx) error) error
	GetUserByIDForUpdate(context.Context, *sql.Tx, int64) (*record.User, error)
	GetSettingsByIDForShare(context.Context, *sql.Tx, int64) (*record.Settings, error)
}

type accountProfileWriter interface {
	accountProfileDatabase
	identifierLocks
}

type identifierWriter interface {
	accountProfileWriter
	SetUserEmail(context.Context, *sql.Tx, *record.User) error
}

func withLockedIdentifiers(ctx context.Context, db identifierLocks, id int64, apply func(*sql.Tx, *record.User, *record.Settings) error) error {
	return db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		user, err := db.GetUserByIDForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		if user == nil {
			return errAccountGone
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

func setAddress(user *record.User, email string, verified bool) {
	if user.Email != email || email == "" {
		user.ForgotPasswordCodeEncrypted = nil
		user.ForgotPasswordCodeIssuedAt = sql.NullTime{}
		user.ForgotPasswordCodeHash = ""
	}
	user.Email = email
	user.EmailVerified = email != "" && verified
	user.PendingEmail = sql.NullString{}
	user.EmailVerificationCodeEncrypted = nil
	user.EmailVerificationCodeIssuedAt = sql.NullTime{}
}

// HandleAccountIdentifierChange serves DELETE email and PUT username.
// Password verification is outside the transaction. The locked row must
// still hold that password and the identifiers the change was based on.
func HandleAccountIdentifierChange(db identifierWriter, logger AuditLogger, failures CredentialFailureRecorder, notifier AccountNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}
		removeEmail := r.Method == http.MethodDelete
		var password, username string
		if removeEmail {
			var req api.RemoveEmailRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
				return
			}
			password = req.CurrentPassword
		} else {
			var req api.ChangeUsernameRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == nil {
				writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
				return
			}
			password = req.CurrentPassword
			username = strings.TrimSpace(*req.Username)
		}
		if password == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordRequired, nil), "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		ctx := r.Context()
		user, err := db.GetUserBySubject(ctx, nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		details := map[string]any{"user_id": user.ID, "logged_in_user": subject}
		if !passwordhash.Verify(user.PasswordHash, password) {
			failures.RecordCredentialFailure(r)
			logger.Log(ctx, audit.EventAuthFailedPwd, details)
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}
		if username != "" && !identity.ValidUsername(username) {
			writeUsernameInvalid(w, r)
			return
		}
		var saved record.User
		var prior accountnotice.Recipient
		var changed bool
		err = withLockedIdentifiers(ctx, db, user.ID, func(tx *sql.Tx, current *record.User, settings *record.Settings) error {
			if !current.Enabled || current.PasswordHash != user.PasswordHash || current.Email != user.Email || current.Username != user.Username {
				return errStaleIdentifier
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
				setAddress(&saved, "", false)
				return db.SetUserEmail(ctx, tx, &saved)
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
			return db.SetUserProfile(ctx, tx, &saved, false)
		})
		var localizedErr *i18n.LocalizedError
		switch {
		case errors.Is(err, data.ErrUniqueViolation):
			writeUsernameTaken(w, r)
			return
		case errors.As(err, &localizedErr):
			writeValidationError(w, r, localizedErr)
			return
		case errors.Is(err, errAccountGone), errors.Is(err, errStaleIdentifier):
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		case err != nil:
			writeInternalServerError(w, r, err)
			return
		}
		if changed {
			event, notice := audit.EventUpdatedOwnUsername, accountnotice.UsernameChanged
			if removeEmail {
				event, notice = audit.EventUpdatedOwnEmail, accountnotice.EmailAddressChanged
				details["removed"] = true
			}
			logger.Log(ctx, event, details)
			defer notifier.Send(r, notice, prior)
		}
		writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(&saved)})
	}
}
