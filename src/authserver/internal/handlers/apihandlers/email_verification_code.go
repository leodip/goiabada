package apihandlers

import "github.com/leodip/goiabada/core/securerandom"

// The two halves of an email verification code draw from these. Each letter has probability
// 1/26, as it had when the letter half was a draw over [A-Za-z] upper-cased (#442).
const (
	emailVerificationCodeLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	emailVerificationCodeDigits  = "0123456789"
)

// generateEmailVerificationCode returns the code an email verification check compares
// against: four uppercase letters followed by four digits.
//
// 26^4 x 10^4 is 32.1 bits, up from the 24.1 of the three-plus-three code this replaces. The
// width matters independently of the rate limiter in front of the check, because the limiter
// is off unless a deployment enables it: at a couple of thousand guesses a second the old
// code fell in about an hour, where this one takes on the order of a fortnight. Entropy
// protects every deployment; the limiter protects the ones that configured it (#219).
//
// The alphabet is single-case on purpose. The comparison accepts a code in either case, so
// an alphabet carrying both would halve the space and let two distinct codes compare equal.
//
// One function for both call sites, the account's own verification and the admin-triggered
// one, so the format cannot drift between the code that is sent and the code that is
// checked.
func generateEmailVerificationCode() string {
	return securerandom.StringFromAlphabet(4, emailVerificationCodeLetters) +
		securerandom.StringFromAlphabet(4, emailVerificationCodeDigits)
}

// pendingEmailVerificationCodePrefix marks an encrypted verification code payload as belonging to
// a pending email change rather than the account's current address (#947 decision 13). Keeping it
// lowercase guarantees that an older server during a rolling upgrade, which compares against
// strings.ToUpper(submitted), can never accept a pending change's code for the current address.
const pendingEmailVerificationCodePrefix = "pending:"

// sealPendingEmailVerificationCode binds code to pendingEmail so the encrypted value stored in
// users.email_verification_code_encrypted names the mailbox it was mailed to (#947 decision 13).
// A code for the current address is stored bare, as before.
func sealPendingEmailVerificationCode(code string, pendingEmail string) string {
	return pendingEmailVerificationCodePrefix + pendingEmail + "\n" + code
}
