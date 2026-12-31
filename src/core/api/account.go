package api

// GetAccountProfileResponse is the account API's answer to GET /api/v1/account/profile. Kept
// separate from GetUserResponse so the Admin API's callerCan object stays on GET
// /api/v1/admin/users/{id} alone (#1131).
type GetAccountProfileResponse struct {
	User UserResponse `json:"user"`
}

// UpdateAccountPasswordRequest is used by the account (self-service) API to
// change the currently authenticated user's password. Confirmation comes from
// RFC 9470 fresh sign-in rather than a confirmation password (#1278); requests
// carrying password or currentPassword are refused with 400 PASSWORD_FIELD_NOT_ACCEPTED.
type UpdateAccountPasswordRequest struct {
	NewPassword string `json:"newPassword" put:"required"`
}

// UpdateAccountOTPRequest is used by the account (self-service) API to
// enable or disable OTP for the currently authenticated user. Confirmation
// comes from RFC 9470 fresh sign-in rather than a confirmation password (#1278);
// when enabling, the server validates the OTP code against the enrollment it
// issued at GET /api/v1/account/otp/enrollment.
//
// There is deliberately no SecretKey, Password, or CurrentPassword field. A
// request carrying secretKey is refused with 400 SECRET_KEY_NOT_ACCEPTED (#247),
// and one carrying password or currentPassword is refused with 400
// PASSWORD_FIELD_NOT_ACCEPTED (#1278).
type UpdateAccountOTPRequest struct {
	Enabled bool   `json:"enabled" put:"required"`
	OTPCode string `json:"otpCode,omitempty" put:"conditional"`
}

// UpdateAccountOTPResponse is the account API's answer to PUT /api/v1/account/otp: the user and,
// when the user enrolled their first second factor, the set of recovery codes created with the
// authenticator. The set is in this response only, so a caller shows it now or never (#257).
type UpdateAccountOTPResponse struct {
	User          UserResponse `json:"user"`
	RecoveryCodes []string     `json:"recoveryCodes,omitempty"`
}

// AccountRecoveryCodesResponse describes the account's set without revealing any codes.
type AccountRecoveryCodesResponse struct {
	Eligible  bool `json:"eligible"`
	Total     int  `json:"total"`
	Remaining int  `json:"remaining"`
	LockedOut bool `json:"lockedOut"`
}

// CreateAccountRecoveryCodesResponse carries the new set of recovery codes. The set is in this
// response only, so a caller shows it now or never (#257).
type CreateAccountRecoveryCodesResponse struct {
	RecoveryCodes []string `json:"recoveryCodes"`
}

// AccountOTPEnrollmentResponse contains the enrollment QR code image (base64)
// and the secret key to set up TOTP in an authenticator app.
type AccountOTPEnrollmentResponse struct {
	Base64Image string `json:"base64Image"`
	SecretKey   string `json:"secretKey"`
}

// UpdateAccountEmailRequest is used by the account (self-service) API to
// update the currently authenticated user's email address. Confirmation comes
// from RFC 9470 fresh sign-in rather than a confirmation password (#1278);
// requests carrying password or currentPassword are refused with 400
// PASSWORD_FIELD_NOT_ACCEPTED.
type UpdateAccountEmailRequest struct {
	Email string `json:"email" put:"required"`
}

// VerifyAccountEmailRequest is used by the account (self-service) API to
// verify the currently authenticated user's email address using a code
// sent via email.
type VerifyAccountEmailRequest struct {
	VerificationCode string `json:"verificationCode"`
}

// AccountEmailVerificationSendResponse is returned by the account API when
// requesting that a verification email be sent.
type AccountEmailVerificationSendResponse struct {
	EmailVerificationSent bool   `json:"emailVerificationSent"`
	EmailDestination      string `json:"emailDestination"`
	TooManyRequests       bool   `json:"tooManyRequests"`
	WaitInSeconds         int    `json:"waitInSeconds"`
	EmailVerified         bool   `json:"emailVerified"`
}

// UpdateAccountPhoneRequest is used by the account (self-service) API to
// update the currently authenticated user's phone number. The server will
// always set PhoneNumberVerified to false upon change.
type UpdateAccountPhoneRequest struct {
	PhoneCountryUniqueID string `json:"phoneCountryUniqueId" put:"required"`
	PhoneNumber          string `json:"phoneNumber" put:"required"`
}

// AccountLogoutRequest is used by clients to request a prepared logout operation.
// The auth server will validate the inputs, mint a short-lived id_token_hint and
// return either a form_post instruction set or a redirect URL.
type AccountLogoutRequest struct {
	PostLogoutRedirectURI string `json:"postLogoutRedirectUri"`
	State                 string `json:"state,omitempty"`
	ClientIdentifier      string `json:"clientIdentifier,omitempty"`
	// ResponseMode selects which of the two response shapes the endpoint answers.
	// AccountLogoutResponseModeFormPost asks for AccountLogoutFormPostResponse; every other
	// value, absent and empty included, answers AccountLogoutRedirectResponse.
	ResponseMode string `json:"responseMode,omitempty"`
}

// AccountLogoutResponseModeFormPost is the one value of AccountLogoutRequest.ResponseMode that
// changes what /api/v1/account/logout-request answers. It is declared here, in the package both
// modules share, because the auth server compares against it and the admin console sends it: two
// literals in two modules is a disagreement nothing in the build can see, and a console that
// misspelt it would silently go back to putting the id_token_hint in a top-level URL (#350).
const AccountLogoutResponseModeFormPost = "form_post"

// AccountLogoutFormPostResponse instructs the client to POST to the OP's
// end-session endpoint with the given parameters. This avoids placing
// id_token_hint into the URL where it could leak via logs or referrer.
type AccountLogoutFormPostResponse struct {
	Method   string            `json:"method"`   // always "POST"
	Endpoint string            `json:"endpoint"` // e.g., {authserver}/auth/logout
	Params   map[string]string `json:"params"`   // id_token_hint, post_logout_redirect_uri, state
}

// AccountLogoutRedirectResponse provides a ready-to-follow URL for logout.
// This is simpler but exposes the token in the URL.
type AccountLogoutRedirectResponse struct {
	LogoutURL string `json:"logoutUrl"`
}

// ChangeUsernameRequest requires an explicit new value, including for removal.
// Confirmation comes from RFC 9470 fresh sign-in rather than a confirmation
// password (#1278).
type ChangeUsernameRequest struct {
	Username *string `json:"username" put:"required"`
}
