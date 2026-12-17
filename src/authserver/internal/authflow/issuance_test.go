package authflow

import (
	"reflect"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	authContext.Level2EvidenceGeneration = &otpClaimGeneration
	authContext.AuthState = ceremony.AuthStateReadyToIssueCode

	got := newCreateCodeInput(authContext, "session-identifier")

	defaultPolicy := signinmethods.Default().DefaultPolicy()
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
		Level2Evidence: signinmethods.Level2Evidence{
			Claimed:    true,
			Generation: &otpClaimGeneration,
			Policy:     &defaultPolicy,
		},
		DPoPJkt: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
	}, got)

	// A field added to CreateCodeInput and not copied here is left zero, which the literal above
	// would not notice until someone remembered to extend it. RememberedBrowser is populated only
	// on marked optional codes and checked directly below.
	value := reflect.ValueOf(*got)
	for i := 0; i < value.NumField(); i++ {
		if value.Type().Field(i).Name == "RememberedBrowser" {
			assert.True(t, value.Field(i).IsZero(), "non-marked code must leave RememberedBrowser nil")
			continue
		}
		assert.Falsef(t, value.Field(i).IsZero(), "CreateCodeInput.%s is never copied from the ceremony",
			value.Type().Field(i).Name)
	}

	// Marked optional code attaches the locked remembered-browser check.
	secret := rememberedbrowser.MintSecret()
	op := &Issuance{
		rememberBrowser: rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true)),
	}
	got.RememberedBrowser = op.newRememberedBrowserIssuanceCheck(&record.Settings{ID: 7}, &record.Client{ID: 11}, authContext, secret)
	require.NotNil(t, got.RememberedBrowser)
	assert.Equal(t, int64(7), got.RememberedBrowser.SettingsID)
	assert.Equal(t, int64(11), got.RememberedBrowser.ClientRowID)
	assert.True(t, got.RememberedBrowser.PresentedSecret.Equal(secret))
	assert.NotNil(t, got.RememberedBrowser.EvaluatePolicy)
}
