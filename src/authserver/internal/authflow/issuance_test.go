package authflow

import (
	"reflect"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
)

// TestNewCreateCodeInput_CopiesEveryFieldTheCodeIsWrittenFrom holds the one place /auth/issue hands
// the ceremony to issuance. Issuance names the fields a code is written from and newCreateCodeInput
// copies them, and a field copied from the wrong source or not at all would write a code that
// silently lacks it (#437). Every source field
// carries a distinct value, so a swap between two string fields fails as well as an omission.
func TestNewCreateCodeInput_CopiesEveryFieldTheCodeIsWrittenFrom(t *testing.T) {
	authenticatedAt := time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC)
	otpClaimGeneration := int64(5)
	authContext := ceremony.NewAuthContext(ceremony.Request{
		ClientID:            "client-identifier",
		RedirectURI:         "https://app.example/callback",
		ResponseMode:        "form_post",
		CodeChallenge:       "challenge-value",
		CodeChallengeMethod: "S256",
		State:               "state-value",
		Nonce:               "nonce-value",
		UserAgent:           "user-agent-value",
		IPAddress:           "203.0.113.7",
		DPoPJkt:             "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
		// Ceremony state issuance does not read, set so that copying it anywhere would show.
		CeremonyID: "ceremony-id",
	})
	authContext.Scope = "openid profile email"
	authContext.ConsentedScope = "openid profile"
	authContext.UserID = 42
	authContext.ACRLevel = record.ACRLevel2Optional
	authContext.AuthMethods = "pwd otp"
	authContext.AuthenticatedAt = &authenticatedAt
	authContext.AuthStateGeneration = 9
	authContext.OTPClaimGeneration = &otpClaimGeneration
	authContext.AuthState = ceremony.AuthStateReadyToIssueCode

	got := newCreateCodeInput(authContext, "session-identifier")

	assert.Equal(t, &issuance.CreateCodeInput{
		ClientID:            "client-identifier",
		RedirectURI:         "https://app.example/callback",
		ResponseMode:        "form_post",
		Scope:               "openid profile email",
		ConsentedScope:      "openid profile",
		CodeChallenge:       "challenge-value",
		CodeChallengeMethod: "S256",
		State:               "state-value",
		Nonce:               "nonce-value",
		UserAgent:           "user-agent-value",
		IPAddress:           "203.0.113.7",
		UserID:              42,
		ACRLevel:            record.ACRLevel2Optional,
		AuthMethods:         "pwd otp",
		AuthenticatedAt:     &authenticatedAt,
		AuthStateGeneration: 9,
		SessionIdentifier:   "session-identifier",
		OTPClaim:            otpcredential.OTPClaim{Claimed: true, Generation: &otpClaimGeneration},
		DPoPJkt:             "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
	}, got)

	// A field added to CreateCodeInput and not copied here is left zero, which the literal above
	// would not notice until someone remembered to extend it.
	value := reflect.ValueOf(*got)
	for i := 0; i < value.NumField(); i++ {
		assert.Falsef(t, value.Field(i).IsZero(), "CreateCodeInput.%s is never copied from the ceremony",
			value.Type().Field(i).Name)
	}
}
