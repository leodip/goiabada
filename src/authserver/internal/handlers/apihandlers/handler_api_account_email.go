package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/personname"
)

// accountEmailDatabase is what the account email endpoints need: the caller's own user row.
type accountEmailDatabase interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TrySetUserEmail(ctx context.Context, tx *sql.Tx, userID int64, fromEmail string, fromVerified bool, toEmail string) (bool, error)
}

// accountEmailValidator is the self-service change check: the address rules, and that no other
// account holds the address.
type accountEmailValidator interface {
	ValidateEmailChange(ctx context.Context, email string, subject string) error
}

// HandleAccountEmailPut - PUT /api/v1/account/email
func HandleAccountEmailPut(
	database accountEmailDatabase,
	emailValidator accountEmailValidator,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	notifier AccountNotifier,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// Parse request body
		var req api.UpdateAccountEmailRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The change requires the current password, as the password change beside it does (#404).
		// An empty one is refused before the account is read and charges nothing: no password was
		// compared, so charging it would let a caller spend the budget without guessing (#219, #719).
		if req.CurrentPassword == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordRequired, nil), "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Load user
		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Verify the current password before anything is said about the address, so a caller
		// without it cannot learn whether an address is registered. A wrong one spends the budget
		// PUT /api/v1/account/password and PUT /api/v1/account/otp share, since all three verify
		// the same secret, and writes auth_failed_pwd (#719 decision 6).
		if !passwordhash.Verify(user.PasswordHash, req.CurrentPassword) {
			credentialFailures.RecordCredentialFailure(r)
			auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})

			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}

		// The address the account already has changes nothing. Saving it would clear the
		// verified flag, and with it the account's password recovery, over an idle re-save of
		// the form (#404).
		email := strings.ToLower(strings.TrimSpace(req.Email))
		if email == user.Email {
			writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)})
			return
		}

		// Validate email (server-side rules; confirmation is a UI concern)
		if validationErr := emailValidator.ValidateEmailChange(r.Context(), email, user.Subject); validationErr != nil {
			writeValidationError(w, r, validationErr)
			return
		}

		// A narrow write, not the row loaded above: writing that back would undo a concurrent
		// disable, password change or OTP change. And a conditional one, on the address and the
		// verified flag read above, so of concurrent changes from that read exactly one is made:
		// each of the others answers 409 and sends nothing, where every one of them used to
		// notify a previous address one verification had made eligible once (#404).
		changed, err := database.TrySetUserEmail(r.Context(), nil, user.ID, user.Email, user.EmailVerified, email)
		if err != nil {
			writeEmailTakenOrInternalServerError(w, r, err)
			return
		}
		if !changed {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		// What the write matched, so what the notice below is decided on is what the row held
		// when this request changed it, not merely what it held when the request read it.
		previousEmail := user.Email
		previousEmailVerified := user.EmailVerified
		user.Email = email
		user.EmailVerified = false
		user.EmailVerificationCodeEncrypted = nil
		user.UpdatedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

		// Audit
		auditLogger.Log(r.Context(), audit.EventUpdatedOwnEmail, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})

		// Response
		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)

		// The notice goes to the address the account had, which is what warns an account holder
		// whose password was stolen (#404 decisions 9 and 11). It names neither the new address,
		// which whoever reads the old mailbox has no business learning, nor carries a link. The
		// notifier sends only to a verified address: any caller may set an address they do not
		// hold and then change away from it, so an unverified one would let them mail any address
		// on demand, one password-checked request per message (#404).
		notifier.Send(r, accountnotice.EmailAddressChanged, accountnotice.Recipient{
			UserID:        user.ID,
			Email:         previousEmail,
			EmailVerified: previousEmailVerified,
			Name:          personname.FullName(user.GivenName, user.MiddleName, user.FamilyName),
			PageLanguage:  user.PageLanguage,
			Locale:        user.Locale,
		})
	}
}
