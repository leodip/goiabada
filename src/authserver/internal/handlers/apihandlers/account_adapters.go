package apihandlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

// deferredAccountNotifier adapts apihandlers.AccountNotifier to
// accountops.AccountNotifier while buffering decided notices until Flush runs
// in a handler defer after the HTTP response has been written (#724).
type deferredAccountNotifier struct {
	r        *http.Request
	notifier AccountNotifier
	pending  []pendingAccountNotice
}

type pendingAccountNotice struct {
	notice accountnotice.Notice
	to     accountnotice.Recipient
}

func deferNotices(r *http.Request, notifier AccountNotifier) *deferredAccountNotifier {
	return &deferredAccountNotifier{r: r, notifier: notifier}
}

func (n *deferredAccountNotifier) Send(notice accountnotice.Notice, to accountnotice.Recipient) {
	n.pending = append(n.pending, pendingAccountNotice{notice: notice, to: to})
}

func (n *deferredAccountNotifier) Flush() {
	if n == nil || n.notifier == nil {
		return
	}
	for _, p := range n.pending {
		n.notifier.Send(n.r, p.notice, p.to)
	}
	n.pending = nil
}

// requestEmailRenderer adapts PageRenderer to accountops.EmailRenderer using
// the request's base metadata and the recipient-language context passed by
// accountops.
type requestEmailRenderer struct {
	r        *http.Request
	renderer PageRenderer
}

func (a requestEmailRenderer) RenderEmail(ctx context.Context, email *emailtemplate.Email, values emailtemplate.Values) (emailtemplate.Message, error) {
	return a.renderer.RenderEmail(a.r.WithContext(ctx), email, values)
}

// requestCredentialFailureRecorder adapts CredentialFailureRecorder to
// accountops.CredentialFailureRecorder for non-password credential failures
// inside accountops.
type requestCredentialFailureRecorder struct {
	r        *http.Request
	recorder CredentialFailureRecorder
}

func (a requestCredentialFailureRecorder) RecordCredentialFailure() {
	if a.recorder != nil {
		a.recorder.RecordCredentialFailure(a.r)
	}
}

// verifyAccountPassword checks a submitted password against user.PasswordHash
// at the API handler edge, charging the failure bucket and auditing
// EventAuthFailedPwd only when a non-empty password fails comparison.
func verifyAccountPassword(
	w http.ResponseWriter,
	r *http.Request,
	user *record.User,
	subject string,
	password string,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	wrongErrCode string,
) bool {
	if password == "" {
		writeLocalizedError(w, r, i18n.NewLocalizedError(wrongErrCode, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
		return false
	}
	if !passwordhash.Verify(user.PasswordHash, password) {
		credentialFailures.RecordCredentialFailure(r)
		auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})
		writeLocalizedError(w, r, i18n.NewLocalizedError(wrongErrCode, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
		return false
	}
	return true
}

// writeAccountOpsError maps typed accountops errors to the Account API's
// existing HTTP status codes, wire error codes, and localized descriptions,
// falling through to writeInternalServerError for unexpected faults.
func writeAccountOpsError(w http.ResponseWriter, r *http.Request, err error, attrs ...any) {
	var coded *accountops.CodedError
	if errors.As(err, &coded) {
		writeLocalizedError(w, r, coded.Message, coded.Code, http.StatusBadRequest)
		return
	}
	var localizedErr *i18n.LocalizedError
	if errors.As(err, &localizedErr) {
		writeValidationError(w, r, localizedErr)
		return
	}
	var errorDetail *oauth.ErrorDetail
	if errors.As(err, &errorDetail) {
		writeValidationError(w, r, errorDetail)
		return
	}

	switch {
	case errors.Is(err, accountops.ErrUserNotFound), errors.Is(err, accountops.ErrAccountGone):
		writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
	case errors.Is(err, accountops.ErrSessionNotFound):
		writeJSONError(w, "User session not found", "NOT_FOUND", http.StatusNotFound)
	case errors.Is(err, accountops.ErrClientNotFound):
		writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
	case errors.Is(err, accountops.ErrNothingHeldWithClient):
		writeJSONError(w, "The user holds nothing with this client", "NOT_FOUND", http.StatusNotFound)
	case errors.Is(err, accountops.ErrConsentNotFound):
		writeJSONError(w, "Consent not found", "NOT_FOUND", http.StatusNotFound)
	case errors.Is(err, accountops.ErrForbidden):
		writeJSONError(w, "Forbidden", "FORBIDDEN", http.StatusForbidden)
	case errors.Is(err, accountops.ErrConcurrentUpdate):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
	case errors.Is(err, accountops.ErrEmailVerificationChanged):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationAccountChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
	case errors.Is(err, accountops.ErrEmailAlreadyExists):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailAlreadyExists, nil), "EMAIL_ALREADY_EXISTS", http.StatusConflict)
	case errors.Is(err, accountops.ErrUsernameTaken):
		writeUsernameTaken(w, r)
	case errors.Is(err, accountops.ErrUsernameInvalid):
		writeUsernameInvalid(w, r)
	case errors.Is(err, accountops.ErrPasswordReplaced):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrAuthenticatorReplaced):
		writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeOTPIncorrectCode, nil), "INVALID_OTP_CODE", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrSecondFactorRequired):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeRequired, nil), "OTP_CODE_REQUIRED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrLastAdministrator):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountDeletionLastAdministrator, nil), "LAST_ADMINISTRATOR", http.StatusConflict)
	case errors.Is(err, accountops.ErrAccountDeletionDisabled):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountDeletionDisabled, nil), "ACCOUNT_DELETION_DISABLED", http.StatusForbidden)
	case errors.Is(err, accountops.ErrOTPAlreadyEnabled):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPAlreadyEnabled, nil), "OTP_ALREADY_ENABLED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPNotEnabled):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.UserOTPNotEnabled, nil), "OTP_NOT_ENABLED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPEnrollmentNotPending):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPEnrollmentNotPending, nil), "OTP_ENROLLMENT_NOT_PENDING", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPCodeRequired):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeRequired, nil), "OTP_CODE_REQUIRED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPCodeInvalid):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeInvalid, nil), "INVALID_OTP_CODE", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPIncorrectCode):
		writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeOTPIncorrectCode, nil), "INVALID_OTP_CODE", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPClockAhead):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.OTPClockAhead, nil), "OTP_CLOCK_AHEAD", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrRecoveryCodesNotFound):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RecoveryCodesNotFound, nil), "RECOVERY_CODES_NOT_FOUND", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrTwoFactorNotEnabled):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.TwoFactorNotEnabled, nil), "TWO_FACTOR_NOT_ENABLED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrVerificationCodeInvalid):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationCodeInvalid, nil), "INVALID_OR_EXPIRED_VERIFICATION_CODE", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrInvalidRecoveryCode):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.OTPIncorrectRecoveryCode, nil), "INVALID_RECOVERY_CODE", http.StatusBadRequest)
	default:
		writeInternalServerError(w, r, err, attrs...)
	}
}
