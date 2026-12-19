package apihandlers

import "github.com/leodip/goiabada/authserver/internal/accountops"

// Forwarding wrappers over accountops' email verification code helpers for
// admin-triggered verification code generation and existing handler tests.
const emailVerificationCodeLifetime = accountops.EmailVerificationCodeLifetime

func generateEmailVerificationCode() string {
	return accountops.GenerateEmailVerificationCode()
}

func sealPendingEmailVerificationCode(code string, pendingEmail string) string {
	return accountops.SealPendingEmailVerificationCode(code, pendingEmail)
}

func openEmailVerificationCode(plaintext string) (code string, pendingEmail string, forPending bool, ok bool) {
	return accountops.OpenEmailVerificationCode(plaintext)
}
