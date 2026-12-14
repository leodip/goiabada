// Package clientsecret holds ValidateSecret, the one rule for a confidential
// client's secret. The auth server's Admin API authentication save, its
// rotate-admin-console-secret recovery action, the first start's seed and the
// admin console's startup check all apply it, so none of them can disagree on
// which secrets are accepted (#952, #1033).
//
// It is a leaf of core/errs and the standard library because both applications
// link it: the admin console is a separate Go module and cannot import the auth
// server's internal packages.
package clientsecret

import "github.com/leodip/goiabada/core/errs"

const (
	// MinLength and MaxLength bound a confidential client's secret
	// (RFC 6749 section 10.10, #952, #1033 decision 3).
	MinLength = 60
	MaxLength = 255
)

// ValidateSecret checks that secret is 60 to 255 characters, each an ASCII
// letter, digit, '-', '_' or '.'.
func ValidateSecret(secret string) error {
	if len(secret) < MinLength || len(secret) > MaxLength {
		return errs.Errorf("client secret must be between %d and %d characters", MinLength, MaxLength)
	}
	for i := 0; i < len(secret); i++ {
		c := secret[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return errs.New("client secret may contain only letters, digits, '-', '_' and '.'")
	}
	return nil
}
