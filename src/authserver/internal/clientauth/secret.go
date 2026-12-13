package clientauth

import "github.com/leodip/goiabada/core/errs"

const (
	// ClientSecretMinLength and ClientSecretMaxLength bound a confidential client's secret
	// (RFC 6749 section 10.10, #952, #1033 decision 3).
	ClientSecretMinLength = 60
	ClientSecretMaxLength = 255
)

// ValidateSecret checks that secret meets the client secret rule shared by first-start seeding,
// the Admin API's client authentication save and `rotate-admin-console-secret prepare` (#952,
// #1033): 60 to 255 characters, each an ASCII letter, digit, '-', '_' or '.'.
func ValidateSecret(secret string) error {
	if len(secret) < ClientSecretMinLength || len(secret) > ClientSecretMaxLength {
		return errs.Errorf("client secret must be between %d and %d characters", ClientSecretMinLength, ClientSecretMaxLength)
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
