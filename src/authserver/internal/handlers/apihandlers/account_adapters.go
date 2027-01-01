package apihandlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

// maxAccountMutationBodyBytes bounds the Tier-2b mutation request bodies that are buffered to
// inspect raw JSON keys for removed password fields (and secretKey on PUT /otp) before decoding.
const maxAccountMutationBodyBytes = 64 * 1024

// errAccountGone is kept as an alias for Admin API handlers and existing tests.
var errAccountGone = accountops.ErrAccountGone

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
// inside accountops (such as email verification codes).
type requestCredentialFailureRecorder struct {
	r        *http.Request
	recorder CredentialFailureRecorder
}

func (a requestCredentialFailureRecorder) RecordCredentialFailure() {
	if a.recorder != nil {
		a.recorder.RecordCredentialFailure(a.r)
	}
}

// decodeAccountMutationBody reads and validates a Tier-2b Account API JSON body, refusing removed
// password fields (password / currentPassword, matched case-insensitively to match encoding/json's
// previous struct decoding, even when null) loudly with 400 PASSWORD_FIELD_NOT_ACCEPTED (#1278).
// When checkSecretKey is true (PUT /api/v1/account/otp), an exact secretKey member is refused with
// 400 SECRET_KEY_NOT_ACCEPTED (#247). When allowEmpty is true (DELETE /email, POST /recovery-codes,
// DELETE /recovery-codes), an empty or whitespace-only body is accepted without error.
func decodeAccountMutationBody(w http.ResponseWriter, r *http.Request, dst any, allowEmpty, checkSecretKey bool) bool {
	if r.Body == nil {
		if allowEmpty {
			return true
		}
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAccountMutationBodyBytes))
	if err != nil {
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return false
	}
	if allowEmpty && len(bytes.TrimSpace(body)) == 0 {
		return true
	}

	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawFields); err != nil || rawFields == nil {
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return false
	}

	if checkSecretKey {
		if _, sent := rawFields["secretKey"]; sent {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPSecretKeyNotAccepted, nil), "SECRET_KEY_NOT_ACCEPTED", http.StatusBadRequest)
			return false
		}
	}
	for k := range rawFields {
		if strings.EqualFold(k, "password") || strings.EqualFold(k, "currentPassword") {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordFieldNotAccepted, nil), "PASSWORD_FIELD_NOT_ACCEPTED", http.StatusBadRequest)
			return false
		}
	}

	if dst != nil {
		if err := json.Unmarshal(body, dst); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return false
		}
	}
	return true
}

// writeAccountOpsError maps typed accountops errors to the Account API's
// HTTP status codes, wire error codes, and localized descriptions,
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
	case errors.Is(err, accountops.ErrConcurrentUpdate), errors.Is(err, accountops.ErrPasswordReplaced):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
	case errors.Is(err, accountops.ErrEmailVerificationChanged):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationAccountChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
	case errors.Is(err, accountops.ErrEmailAlreadyExists):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailAlreadyExists, nil), "EMAIL_ALREADY_EXISTS", http.StatusConflict)
	case errors.Is(err, accountops.ErrUsernameTaken):
		writeUsernameTaken(w, r)
	case errors.Is(err, accountops.ErrUsernameInvalid):
		writeUsernameInvalid(w, r)
	case errors.Is(err, accountops.ErrOTPAlreadyEnabled):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPAlreadyEnabled, nil), "OTP_ALREADY_ENABLED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPNotEnabled):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.UserOTPNotEnabled, nil), "OTP_NOT_ENABLED", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPEnrollmentNotPending):
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPEnrollmentNotPending, nil), "OTP_ENROLLMENT_NOT_PENDING", http.StatusBadRequest)
	case errors.Is(err, accountops.ErrOTPCodeRequired):
		apiresponse.WriteErrorAt(w, i18n.NewLocalizedError(errcode.AccountOTPCodeRequired, nil).Localize(r.Context()), "OTP_CODE_REQUIRED", jsonPointer("otpCode"), http.StatusBadRequest)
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
	default:
		writeInternalServerError(w, r, err, attrs...)
	}
}
