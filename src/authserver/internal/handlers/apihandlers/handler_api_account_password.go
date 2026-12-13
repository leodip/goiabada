package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// accountPasswordDatabase is what the account password endpoint needs: the caller's user row, read
// again under its lock in the write's transaction for the notice, and the hash write.
//
// It embeds the revocation port because a password change revokes the credentials issued under
// the old one.
type accountPasswordDatabase interface {
	revocation.Database

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	SetUserPasswordHash(ctx context.Context, tx *sql.Tx, userID int64, passwordHash string) error
}

// HandleAccountPasswordPut - PUT /api/v1/account/password
func HandleAccountPasswordPut(
	database accountPasswordDatabase,
	passwordValidator PasswordValidator,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtToken, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// Decode request
		var req api.UpdateAccountPasswordRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate required fields: only an empty password is missing; whitespace-only
		// passwords are compared and judged by the password policy (#719).
		if req.CurrentPassword == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordRequired, nil), "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		if req.NewPassword == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountNewPasswordRequired, nil), "VALIDATION_ERROR", http.StatusBadRequest)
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

		// Verify current password
		if !passwordhash.Verify(user.PasswordHash, req.CurrentPassword) {
			// The only branch that is a guess at the password, which is why it is the only one
			// that spends the budget shared with PUT /api/v1/account/otp and writes
			// auth_failed_pwd (#719 decision 6). A missing token, a blank subject, an undecodable
			// body, a missing field and an unknown user are all refused above without comparing
			// anything, so charging or auditing them would let a caller spend a budget or fill the
			// audit log without ever attempting the credential (#219).
			credentialFailures.RecordCredentialFailure(r)
			auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})

			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}

		// Validate new password against policy
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		words := accountvalidation.AccountWords{Email: user.Email, Username: user.Username, AppName: settings.AppName}
		if validatePasswordErr := passwordValidator.ValidatePassword(settings.PasswordPolicy, req.NewPassword, words); validatePasswordErr != nil {
			writeValidationError(w, r, validatePasswordErr)
			return
		}

		// Hash and update
		passwordHash, err := passwordhash.Hash(req.NewPassword)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// The ONE site that preserves a session (#106 decision 4): the user changing their own
		// password should not be logged out of the client they are doing it from. exceptSid
		// comes from the validated token's own sid claim, so it cannot be chosen by the caller.
		//
		// It is empty for a bearer that carries no sid, which after decision 9 means any
		// offline or ROPC access token. That is correct rather than a gap: such a token proves
		// no live session to preserve, so the change revokes everything, which is the
		// conservative direction.
		exceptSid := strings.TrimSpace(jwtToken.StringClaim("sid"))

		// Narrow write, not a full-row UpdateUser: the user model was loaded before the
		// password was validated, so writing every column back would undo a concurrent admin
		// disable (decision 14).
		//
		// The row the write replaces is read first, under its lock, for the notice below: it goes to
		// the address the account has as the change commits, not the one read before the password
		// was checked, which a concurrent address change or verification may have moved (#724).
		// Assigned on every attempt, since a deadlock reruns the body.
		//
		// The sessions it ends are particular ones, the user's others, so each app on each of them
		// that was still valid is told of that session, and the kept session's apps and the grants
		// are told nothing (#784 decision 3).
		var current *record.User
		notice := revocation.LogoutNotice{Subject: user.Subject, Live: sessionLive(settings)}
		result, err := revocation.RevokeUserAuthStateTx(r.Context(), database, user.ID, exceptSid, notice,
			func(tx *sql.Tx) error {
				var readErr error
				if current, readErr = database.GetUserByIDForUpdate(r.Context(), tx, user.ID); readErr != nil {
					return readErr
				}
				return database.SetUserPasswordHash(r.Context(), tx, user.ID, passwordHash)
			})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Emit the post-commit audit events. The pre-existing one is unchanged, per decision 7: every
		// existing event stays exactly as it is, the revocation gets its own so revocations are
		// queryable as a class rather than spread across four generic event types, and any
		// forgotten remembered browsers add a summary event.
		auditLogger.Log(r.Context(), audit.EventChangedPassword, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})
		revocation.LogRevokedUserAuthState(r.Context(), auditLogger, user.ID,
			revocation.ReasonPasswordChange, subject, result)
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        user.ID,
			Reason:        audit.RememberedBrowserReasonPasswordChange,
			AffectedCount: result.ForgottenRememberedBrowserCount,
			ActorSource:   audit.RememberedBrowserActorSourceSelf,
			LoggedInUser:  subject,
		})
		logoutTokens.Send(r.Context(), settings.Issuer, result.LogoutDeliveries)

		// Response
		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)

		// The account's address is told, after the commit and the response, so a user whose
		// password someone else changed learns of it (#724). The notifier sends only with SMTP
		// on and to a verified address. A change refused or rolled back above returned before
		// this, and tells nobody.
		notifier.Send(r, accountnotice.PasswordChanged, accountnotice.To(current))
	}
}
