package accountops

import (
	"errors"

	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/core/i18n"
)

// Domain sentinel errors returned by accountops operations and mapped by HTTP
// adapters to localized responses without string matching.
var (
	ErrUserNotFound             = errors.New("user not found")
	ErrAccountGone              = errors.New("the account was deleted after it was read")
	ErrSessionNotFound          = errors.New("user session not found")
	ErrClientNotFound           = errors.New("client not found")
	ErrNothingHeldWithClient    = errors.New("the user holds nothing with this client")
	ErrConsentNotFound          = errors.New("consent not found")
	ErrForbidden                = errors.New("forbidden")
	ErrConcurrentUpdate         = errors.New("account changed since loaded")
	ErrEmailVerificationChanged = errors.New("account changed before email verification could complete")
	ErrPasswordReplaced         = errors.New("the password was replaced after it was checked")
	ErrAuthenticatorReplaced    = errors.New("the authenticator was replaced after its code was checked")
	ErrSecondFactorRequired     = errors.New("two-factor authentication was turned on after the account was read")
	ErrLastAdministrator        = permissions.ErrLastAdministrator
	ErrAccountDeletionDisabled  = errors.New("account deletion is disabled")
	ErrEmailAlreadyExists       = errors.New("email already exists")
	ErrUsernameTaken            = errors.New("username is already taken")
	ErrUsernameInvalid          = errors.New("username is invalid")
	ErrOTPAlreadyEnabled        = errors.New("two-factor authentication is already enabled")
	ErrOTPNotEnabled            = errors.New("two-factor authentication is not enabled")
	ErrOTPEnrollmentNotPending  = errors.New("no pending OTP enrollment")
	ErrOTPCodeRequired          = errors.New("OTP code is required")
	ErrOTPCodeInvalid           = errors.New("OTP code is invalid")
	ErrOTPIncorrectCode         = errors.New("OTP code is incorrect")
	ErrOTPClockAhead            = errors.New("OTP code is from the next step")
	ErrRecoveryCodesNotFound    = errors.New("recovery codes not found")
	ErrTwoFactorNotEnabled      = errors.New("two-factor authentication is not enabled")
	ErrVerificationCodeInvalid  = errors.New("verification code is invalid or expired")
	ErrInvalidRecoveryCode      = errors.New("recovery code is invalid")
	ErrUserContextRequired      = errors.New("user-bound access token required")
	ErrInsufficientScope        = errors.New("insufficient scope")
)

// CodedError carries a wire error_code that differs from the catalog key of its
// localized message (for example SMTP_NOT_ENABLED or VALIDATION_ERROR with a
// specific localized sentence).
type CodedError struct {
	Code    string
	Message *i18n.LocalizedError
}

func (e *CodedError) Error() string {
	return e.Message.Error()
}

func (e *CodedError) Unwrap() error {
	return e.Message
}

// TokenInvalidError indicates a bearer token failed expiration validation
// inside a write transaction.
type TokenInvalidError struct {
	Err error
}

func (e *TokenInvalidError) Error() string {
	return "access token is no longer valid"
}

func (e *TokenInvalidError) Unwrap() error {
	return e.Err
}

// TokenNotLiveError indicates liveness.AccessTokenTx refused a bearer token
// inside a write transaction.
type TokenNotLiveError struct {
	Verdict liveness.Verdict
}

func (e *TokenNotLiveError) Error() string {
	return "access token is no longer live"
}
