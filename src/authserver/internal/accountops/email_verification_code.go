package accountops

import (
	"strings"
	"time"

	"github.com/leodip/goiabada/core/securerandom"
)

// EmailVerificationCodeLifetime is how long an email verification code verifies,
// and also the resend cooldown for self-service verification sends (#542, #947).
const EmailVerificationCodeLifetime = 5 * time.Minute

const (
	emailVerificationCodeLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	emailVerificationCodeDigits  = "0123456789"
)

// GenerateEmailVerificationCode returns a fresh email verification code: four
// uppercase ASCII letters followed by four ASCII digits (32.1 bits, #219).
// Shared by initial self-service email change requests, verification code
// resends, and admin-triggered code generation so the format cannot drift.
func GenerateEmailVerificationCode() string {
	return securerandom.StringFromAlphabet(4, emailVerificationCodeLetters) +
		securerandom.StringFromAlphabet(4, emailVerificationCodeDigits)
}

// pendingEmailVerificationCodePrefix marks an encrypted verification code
// payload as belonging to a pending email change rather than the account's
// current address (#947 decision 13). Keeping it lowercase guarantees an older
// server comparing against strings.ToUpper(submitted) can never accept a
// pending change's code for the current address.
const pendingEmailVerificationCodePrefix = "pending:"

// SealPendingEmailVerificationCode binds code to pendingEmail so the encrypted
// value stored in users.email_verification_code_encrypted names the mailbox it
// was mailed to (#947 decision 13).
func SealPendingEmailVerificationCode(code string, pendingEmail string) string {
	return pendingEmailVerificationCodePrefix + pendingEmail + "\n" + code
}

// OpenEmailVerificationCode parses the decrypted payload stored in
// users.email_verification_code_encrypted (#947 decision 13).
//
// A pending email change's code is sealed as "pending:<address>\n<code>" and
// opens with forPending=true and pendingEmail=<address>. A code for the current
// address is stored bare and opens with forPending=false and pendingEmail="".
// An empty or malformed payload returns ok=false so it never matches anything.
func OpenEmailVerificationCode(plaintext string) (code string, pendingEmail string, forPending bool, ok bool) {
	if plaintext == "" {
		return "", "", false, false
	}
	if strings.HasPrefix(plaintext, pendingEmailVerificationCodePrefix) {
		rest := strings.TrimPrefix(plaintext, pendingEmailVerificationCodePrefix)
		addr, c, found := strings.Cut(rest, "\n")
		if !found || addr == "" || c == "" {
			return "", "", false, false
		}
		return c, addr, true, true
	}
	return plaintext, "", false, true
}
