package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// Check before reading credentials and again under the settings lock for
// writes. A site may keep SMTP enabled while collecting no account addresses.
func accountEmailRefusal(settings *record.Settings) *codedRefusal {
	if settings.Identity().Collection == identity.None {
		return &codedRefusal{code: "VALIDATION_ERROR", message: i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil)}
	}
	if !settings.SMTPEnabled {
		return &codedRefusal{code: "SMTP_NOT_ENABLED", message: i18n.NewLocalizedError(errcode.SMTPNotEnabled, nil)}
	}
	return nil
}

// accountEmailDatabase is what the account email endpoints need: the caller's own user row.
type accountEmailDatabase interface {
	identifierLocks
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryStorePendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, fromEmail string,
		fromVerified bool, fromPasswordHash string, fromPendingEmail sql.NullString, fromCodeEncrypted []byte,
		pendingEmail string, codeEncrypted []byte, issuedAt time.Time) (bool, time.Time, error)
}

// accountEmailValidator is the self-service change check: presence, format and max length,
// without looking up whether another account holds the address (#947 decision 6).
type accountEmailValidator interface {
	ValidateEmail(email string) error
}

// HandleAccountEmailPut - PUT /api/v1/account/email
func HandleAccountEmailPut(
	pageRenderer PageRenderer,
	database accountEmailDatabase,
	emailValidator accountEmailValidator,
	emailSender EmailSender,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	adminConsoleBaseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// With email off no verification code can be sent, so the self-service email change is
		// refused before reading the account or comparing the password (#947 decision 2).
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if refusal := accountEmailRefusal(settings); refusal != nil {
			writeValidationError(w, r, refusal)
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

		// Verify the current password before anything is said about the address. A wrong one spends
		// the budget PUT /api/v1/account/password and PUT /api/v1/account/otp share, since all
		// three verify the same secret, and writes auth_failed_pwd (#719 decision 6).
		if !passwordhash.Verify(user.PasswordHash, req.CurrentPassword) {
			credentialFailures.RecordCredentialFailure(r)
			auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})

			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}

		// The address the account already has changes nothing, and leaves any pending change
		// pending (#404, #947).
		email := strings.ToLower(strings.TrimSpace(req.Email))
		if email != "" && email == user.Email {
			writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)})
			return
		}

		// Validate address presence, format and max length without checking uniqueness: whether
		// another account holds the address is decided only on confirmation (#947 decision 6).
		if validationErr := emailValidator.ValidateEmail(email); validationErr != nil {
			writeValidationError(w, r, validationErr)
			return
		}

		// Issue a fresh code sealed together with the pending address so no server version can
		// credit it to another mailbox (#947 decision 13).
		verificationCode := generateEmailVerificationCode()
		encrypted, err := dataCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, email))
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to encrypt verification code"))
			return
		}

		// A narrow conditional write: stores pending_email with the sealed code and fresh issued-at
		// only while the row still holds what this request read (including the password hash
		// verified above, so a concurrent password reset invalidates this snapshot), leaving
		// email, email_verified and any password reset link untouched (#947 decisions 1, 3, 7 and 14).
		issuedAt := time.Now().UTC().Truncate(time.Microsecond)
		var stored bool
		var updatedAt time.Time
		err = withLockedIdentifiers(r.Context(), database, user.ID, func(tx *sql.Tx, _ *record.User, current *record.Settings) error {
			if refusal := accountEmailRefusal(current); refusal != nil {
				return refusal
			}
			var writeErr error
			stored, updatedAt, writeErr = database.TryStorePendingEmailChange(r.Context(), tx, user.ID,
				user.Email, user.EmailVerified, user.PasswordHash, user.PendingEmail, user.EmailVerificationCodeEncrypted,
				email, encrypted, issuedAt)

			return writeErr
		})
		var refusal *codedRefusal
		if errors.As(err, &refusal) {
			writeValidationError(w, r, refusal)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to store pending email change"), "user_id", user.ID)
			return
		}
		if !stored {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}

		// Recorded once the pending change is stored, whether or not the verification mail then
		// goes out (#947 decision 9).
		emailDigest := hashutil.HashString(email)
		auditLogger.Log(r.Context(), audit.EventRequestedOwnEmailChange, map[string]interface{}{
			"user_id":        user.ID,
			"email_digest":   emailDigest,
			"logged_in_user": subject,
		})

		// Mail the code at once, greeting the pending address itself so an unproven mailbox learns
		// nothing about the account's name or current address (#947 decisions 7 and 15).
		values := emailtemplate.Values{
			Name:   email,
			Link:   adminConsoleBaseURL + "/account/email-verification",
			Code:   verificationCode,
			Expiry: emailVerificationCodeLifetime,
		}
		emailReq := r.WithContext(i18n.WithRecipientLanguage(r.Context(), user.PageLanguage, user.Locale))
		message, err := pageRenderer.RenderEmail(emailReq, emailtemplate.VerificationCode, values)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to render the verification email"), "user_id", user.ID)
			return
		}

		input := &emaildelivery.SendEmailInput{
			To:       email,
			Subject:  message.Subject,
			HTMLBody: message.HTML,
		}
		if _, err := emailSender.SendEmail(r.Context(), emaildelivery.SMTPConfigFromSettings(settings), input); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to send verification email"), "user_id", user.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventSentEmailVerificationMessage, map[string]interface{}{
			"user_id":        user.ID,
			"email_digest":   emailDigest,
			"logged_in_user": subject,
		})

		user.PendingEmail = sql.NullString{String: email, Valid: true}
		user.EmailVerificationCodeEncrypted = encrypted
		user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: issuedAt, Valid: true}
		user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// accountEmailPendingDatabase is what cancelling a pending email change needs: reading the
// caller's own user row and conditionally clearing its pending email change.
type accountEmailPendingDatabase interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryCancelPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, email string,
		pendingEmail string, codeEncrypted []byte, lapsedBefore time.Time) (bool, time.Time, error)
}

// HandleAccountEmailPendingDelete - DELETE /api/v1/account/email/pending
//
// Cancels an active pending self-service email change with its code, asking for no password and
// working whether or not SMTP is enabled (#947 decisions 3, 5, 9 and 16). With nothing pending (or
// a change that has lapsed), answers 200 with the user, changes nothing (keeping any verification
// code waiting for the current address in place) and writes no audit entry.
func HandleAccountEmailPendingDelete(
	database accountEmailPendingDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		now := time.Now().UTC()
		pendingEmail := user.ActivePendingEmail(now)
		if pendingEmail == "" {
			writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)})
			return
		}

		cancelled, updatedAt, err := database.TryCancelPendingEmailChange(r.Context(), nil, user.ID, user.Email,
			pendingEmail, user.EmailVerificationCodeEncrypted, record.PendingEmailChangeLapsedBefore(now))
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to cancel pending email change"), "user_id", user.ID)
			return
		}
		if !cancelled {
			current, rereadErr := database.GetUserBySubject(r.Context(), nil, subject)
			if rereadErr != nil {
				writeInternalServerError(w, r, rereadErr)
				return
			}
			if current == nil {
				writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
			if current.ActivePendingEmail(time.Now().UTC()) == "" {
				writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(current)})
				return
			}
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}

		auditLogger.Log(r.Context(), audit.EventCancelledOwnEmailChange, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})

		user.PendingEmail = sql.NullString{}
		user.EmailVerificationCodeEncrypted = nil
		user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

		writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)})
	}
}
