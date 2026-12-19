package record

import (
	"database/sql"
	"time"
)

// PendingEmailChangeLifetime is how long a pending self-service email change stays live after its
// latest verification code was issued (#947 decision 4). A change whose latest code is exactly
// this old is still pending; once older, every reader treats it as absent, and the cleanup worker
// sweeps the row.
const PendingEmailChangeLifetime = 24 * time.Hour

// PendingEmailChangeLapsedBefore is the one cutoff for a lapsed pending email change: one whose
// latest code was issued before the instant it returns has lapsed (#947 decision 4). A change
// issued exactly at the returned instant is still live.
func PendingEmailChangeLapsedBefore(now time.Time) time.Time {
	return now.Add(-PendingEmailChangeLifetime)
}

// OTPConsecutiveFailureLimit is the number of consecutive failed attempts against one
// enrolled authenticator that NIST SP 800-63B section 3.2.2 allows before the verifier
// SHALL disable it, which in Goiabada is the count a wrong or replayed code advances, a
// successful verification clears, and a fresh enrolment -- the rebind -- clears too
// (#489). The password is deliberately outside it: the account-wide password budget
// stays a rate, because a count a stranger can trip by knowing an email address would
// turn a one-hour denial into an indefinite one (#89, #489).
const OTPConsecutiveFailureLimit = 100

// RecoveryCodeConsecutiveFailureLimit disables the current set independently of TOTP.
const RecoveryCodeConsecutiveFailureLimit = 100

type User struct {
	ID                             int64        `db:"id" fieldtag:"pk"`
	CreatedAt                      sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt                      sql.NullTime `db:"updated_at"`
	Enabled                        bool         `db:"enabled"`
	Subject                        string       `db:"subject"`
	Username                       string       `db:"username"`
	GivenName                      string       `db:"given_name"`
	MiddleName                     string       `db:"middle_name"`
	FamilyName                     string       `db:"family_name"`
	Nickname                       string       `db:"nickname"`
	Website                        string       `db:"website"`
	Gender                         string       `db:"gender"`
	Email                          string       `db:"email"`
	EmailVerified                  bool         `db:"email_verified"`
	EmailVerificationCodeEncrypted []byte       `db:"email_verification_code_encrypted"`
	EmailVerificationCodeIssuedAt  sql.NullTime `db:"email_verification_code_issued_at"`
	ZoneInfoCountryName            string       `db:"zone_info_country_name"`
	ZoneInfo                       string       `db:"zone_info"`
	Locale                         string       `db:"locale"`
	PageLanguage                   string       `db:"page_language"`
	BirthDate                      sql.NullTime `db:"birth_date"`
	PhoneNumberCountryUniqueID     string       `db:"phone_number_country_uniqueid"`
	PhoneNumberCountryCallingCode  string       `db:"phone_number_country_callingcode"`
	PhoneNumber                    string       `db:"phone_number"`
	PhoneNumberVerified            bool         `db:"phone_number_verified"`
	AddressLine1                   string       `db:"address_line1"`
	AddressLine2                   string       `db:"address_line2"`
	AddressLocality                string       `db:"address_locality"`
	AddressRegion                  string       `db:"address_region"`
	AddressPostalCode              string       `db:"address_postal_code"`
	AddressCountry                 string       `db:"address_country"`
	PasswordHash                   string       `db:"password_hash"`
	OTPSecretEncrypted             []byte       `db:"otp_secret_encrypted"`
	OTPEnabled                     bool         `db:"otp_enabled"`
	ForgotPasswordCodeEncrypted    []byte       `db:"forgot_password_code_encrypted"`
	ForgotPasswordCodeIssuedAt     sql.NullTime `db:"forgot_password_code_issued_at"`
	// ForgotPasswordCodeHash is an unsalted SHA-256 of the outstanding reset code, and
	// the only way the reset link finds this row: the link carries the code and nothing
	// else, so no email address travels in it and no part of it needs percent-encoding
	// (#112). Empty means no code is outstanding, which is unreachable from any real
	// code because SHA-256 hex is always 64 characters. The encrypted column beside it
	// stays: it is what proves a submitted code matches, where this one only locates the
	// row.
	ForgotPasswordCodeHash string `db:"forgot_password_code_hash"`
	// AuthStateGeneration is the authoritative per-user authentication generation:
	// credentials authenticated under generation N cannot create or use
	// authentication state once the user advances to N+1. Tagged dont-update so that
	// UpdateUser, which writes every other column from the model it is handed, can never
	// regress it from a stale model. No production code calls UpdateUser any more, and
	// golangci-lint's forbidigo holds it, but the data and integration tiers
	// seed fixtures through it (#471). It advances only through
	// IncrementUserAuthStateGeneration (#106).
	AuthStateGeneration int64 `db:"auth_state_generation" fieldtag:"dont-update"`
	// LastOTPStep is the most recently consumed TOTP time step, 0 meaning none has
	// been consumed: a step is Unix seconds divided by 30, so any real one is around
	// 6e7, and the column default is unambiguous. It is what makes a code one-time-use
	// (#111, RFC 6238 5.2). Tagged
	// dont-update for the same reason AuthStateGeneration is: a whole-row write from a
	// model read before a claim would write the pre-claim value over it. The OTP
	// enrolment used to do exactly that to its own claim, before #471 made it a narrow
	// compare-and-set. It moves only through TryConsumeUserOTPStep,
	// TryConsumeEnrolledUserOTPStep and ResetUserOTPStep.
	LastOTPStep int64 `db:"last_otp_step" fieldtag:"dont-update"`
	// Level2Generation is the authoritative per-user counter of level-2 configuration changes:
	// it advances by one every time a level-2 credential is established or removed, and never
	// otherwise. A session whose own snapshot differs from it owes a level 2 re-prompt.
	// Being per user rather than per session is what makes "every session of this user"
	// one statement, which the boolean it replaced could never do (#242, #1109 decision 6).
	//
	// Tagged dont-update for the same reason AuthStateGeneration and LastOTPStep are: in
	// the ordinary update set, a whole-row write from a stale model would regress the
	// counter and silently discharge every session's obligation. It advances only through
	// IncrementUserLevel2Generation. The db tag keeps otp_config_generation for schema
	// compatibility.
	Level2Generation int64 `db:"otp_config_generation" fieldtag:"dont-update"`
	// OTPConsecutiveFailures is how many attempts against the enrolled authenticator have
	// failed without a successful verification between them, and at
	// OTPConsecutiveFailureLimit the authenticator is disabled until it is rebound
	// (NIST SP 800-63B section 3.2.2, #489). A successful verification clears it, that
	// section's "disregard any previous failed attempts", and so does the fresh enrolment
	// that rebinding is. Only a failed attempt against the enrolled authenticator advances
	// it: the OTP prompt sits behind the password, so a stranger cannot trip it, which is
	// what keeps the lockout-DoS of #89 from applying.
	//
	// Tagged dont-update for the same reason Level2Generation is: in the ordinary
	// update set, a whole-row write from a model read before a verification would write
	// the pre-attempt count back over the row's, silently unlocking a disabled
	// authenticator. It moves only through TryConsumeEnrolledUserOTPStep, which clears it
	// in the same statement that claims the step, IncrementUserOTPConsecutiveFailures, and
	// ClearUserOTPConsecutiveFailures, which a fresh enrolment calls.
	OTPConsecutiveFailures int64 `db:"otp_consecutive_failures" fieldtag:"dont-update"`
	// RecoveryCodeConsecutiveFailures resets on a successful claim or a change of set.
	RecoveryCodeConsecutiveFailures int64 `db:"recovery_code_consecutive_failures" fieldtag:"dont-update"`
	// OTPEnrollmentSecretEncrypted is the AES-GCM ciphertext of a TOTP enrolment the server
	// has issued but the user has not yet confirmed, and OTPEnrollmentIssuedAt is when it was
	// issued. NULL in both means no enrolment is pending, which is the state of every user who
	// is not part way through one. They are the third pending-credential pair on this table,
	// in the same shape as email verification and forgot password, and they are cleared the
	// moment the authenticator is established.
	//
	// **The ciphertext is the whole otpauth:// URL, not the base32 seed the column is named
	// for.** The enrolment endpoint has to answer a repeat call with the same QR image, and
	// the image can only be rendered from the URL: otp.RenderQRCodeImage parses an otpauth://
	// URL and refuses a bare secret, and nothing rebuilds a URL from one. The seed comes off
	// the URL with otp.SecretFromKeyURL wherever it is needed, so there is one stored value
	// rather than two that could disagree (#247).
	//
	// Both are tagged dont-update for the reason AuthStateGeneration, LastOTPStep and
	// Level2Generation are, and the hazard is the pair's whole purpose. UpdateUser writes
	// every field not tagged pk or dont-update, from the model it is handed. In the ordinary
	// update set, two concurrent enrolment requests would each see no pending value, issue
	// different seeds and leave only the last one usable, which is exactly the reload bug these
	// columns exist to close; and any full-row write from a model loaded before issuance would
	// erase or resurrect the pending seed. No production code writes a user's whole row any
	// more: every save names its own columns, and golangci-lint's forbidigo
	// refuses a production call to UpdateUser, which stays for the data and integration tiers'
	// fixtures (#471). They move only through TryInstallPendingOTPEnrollment and
	// ClearPendingOTPEnrollment.
	OTPEnrollmentSecretEncrypted []byte       `db:"otp_enrollment_secret_encrypted" fieldtag:"dont-update"`
	OTPEnrollmentIssuedAt        sql.NullTime `db:"otp_enrollment_issued_at" fieldtag:"dont-update"`
	// PendingEmail is the email address waiting for a verification code to confirm a self-service
	// email change, NULL when none is pending (#947 decision 3). It shares the account's existing
	// verification code and issued-at columns, which date the change for PendingEmailChangeLifetime.
	// Tagged dont-update for the same reason OTPEnrollmentSecretEncrypted is: no whole-row save
	// may write a stale or empty value over a pending change.
	PendingEmail sql.NullString `db:"pending_email" fieldtag:"dont-update"`
	// UsernameKey is derived on every username write and never accepted from API clients.
	UsernameKey sql.NullString `db:"username_key"`

	Groups      []Group         `db:"-"`
	Permissions []Permission    `db:"-"`
	Attributes  []UserAttribute `db:"-"`
}

// OTPAuthenticatorDisabled reports whether the user has an authenticator that the
// consecutive-failure count has disabled: OTPEnabled still reads true, and every code is
// refused until it is removed and a new one set up (#489). A count left at the limit after
// a removal disables nothing, since there is no authenticator, and the next one set up
// clears it.
func (u *User) OTPAuthenticatorDisabled() bool {
	return u.OTPEnabled && u.OTPConsecutiveFailures >= OTPConsecutiveFailureLimit
}

// ActivePendingEmail returns the user's pending email address at now, or "" when no change is
// pending, the pending address already equals the current address (as an older pod can leave behind
// during a rolling upgrade), or the change has lapsed: its latest verification code is older than
// PendingEmailChangeLifetime or has no issued-at timestamp (#947 decisions 4 and 13). Every reader
// judges a pending change through this comparison so none can disagree with the cleanup worker's
// sweep.
func (u *User) ActivePendingEmail(now time.Time) string {
	if !u.PendingEmail.Valid || u.PendingEmail.String == "" || u.PendingEmail.String == u.Email {
		return ""
	}
	if !u.EmailVerificationCodeIssuedAt.Valid {
		return ""
	}
	if u.EmailVerificationCodeIssuedAt.Time.Before(PendingEmailChangeLapsedBefore(now)) {
		return ""
	}
	return u.PendingEmail.String
}

// RecoveryCodesLockedOut reports whether the current set has reached its failure limit.
func (u *User) RecoveryCodesLockedOut() bool {
	return u.RecoveryCodeConsecutiveFailures >= RecoveryCodeConsecutiveFailureLimit
}

// ApplyEmailAddress updates the user's email and verification state, clearing any pending email
// change and verification code, and clearing any pending password-reset code whenever the address
// changes or is removed.
func (u *User) ApplyEmailAddress(email string, verified bool) {
	if u.Email != email || email == "" {
		u.ForgotPasswordCodeEncrypted = nil
		u.ForgotPasswordCodeIssuedAt = sql.NullTime{}
		u.ForgotPasswordCodeHash = ""
	}
	u.Email = email
	u.EmailVerified = email != "" && verified
	u.PendingEmail = sql.NullString{}
	u.EmailVerificationCodeEncrypted = nil
	u.EmailVerificationCodeIssuedAt = sql.NullTime{}
}
