package ceremony

import (
	"reflect"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewAuthContext_RequestCopiesWithoutAliasing pins that NewAuthContext stores every field of
// Request, that Request() hands back every field as a copy, and that neither the ui_locales slice
// handed to NewAuthContext nor the one Request() returns aliases what is stored, while nil and
// empty ui_locales stay distinct.
func TestNewAuthContext_RequestCopiesWithoutAliasing(t *testing.T) {
	t.Run("every field round-trips and neither direction aliases ui_locales", func(t *testing.T) {
		inputLocales := []string{"pt-BR", "en"}
		req := Request{
			CeremonyID:                    "ceremony-1",
			ClientID:                      "client-1",
			RedirectURI:                   "https://rp.example/cb",
			ResponseType:                  "code",
			CodeChallengeMethod:           "S256",
			CodeChallenge:                 "challenge-1",
			ResponseMode:                  "query",
			MaxAge:                        "300",
			ACRValuesFromAuthorizeRequest: "urn:goiabada:level2_optional",
			State:                         "state-1",
			Nonce:                         "nonce-1",
			UserAgent:                     "agent/1.0",
			IPAddress:                     "203.0.113.7",
			UILocales:                     inputLocales,
			Prompt:                        "login consent",
			IDTokenHintSub:                "sub-1",
			TargetACRLevel:                "urn:goiabada:level2_mandatory",
			RememberBrowserMaxDays:        30,
			DeferredErrorCode:             "invalid_scope",
			DeferredErrorDescription:      "bad scope",
			RequestedScope:                "openid profile",
			DPoPJkt:                       "thumbprint-1",
			SafeMode:                      true,
			AccountReturnPath:             "/account/password?signed_in_again=1",
			RequireFreshAuth:              true,
			AccountFlowID:                 "delete-flow-1",
		}
		// Guard the literal itself: every field of Request must be non-zero here so an uncopied
		// field in NewAuthContext or Request() cannot hide behind a zero value.
		val := reflect.ValueOf(req)
		for i := range val.NumField() {
			require.Falsef(t, val.Field(i).IsZero(), "Request.%s must be non-zero in the round-trip literal", val.Type().Field(i).Name)
		}

		ac := NewAuthContext(req)

		// Mutating the caller's slice after construction must not affect the stored request.
		inputLocales[0] = "fr"
		got := ac.Request()
		require.Equal(t, Request{
			CeremonyID:                    "ceremony-1",
			ClientID:                      "client-1",
			RedirectURI:                   "https://rp.example/cb",
			ResponseType:                  "code",
			CodeChallengeMethod:           "S256",
			CodeChallenge:                 "challenge-1",
			ResponseMode:                  "query",
			MaxAge:                        "300",
			ACRValuesFromAuthorizeRequest: "urn:goiabada:level2_optional",
			State:                         "state-1",
			Nonce:                         "nonce-1",
			UserAgent:                     "agent/1.0",
			IPAddress:                     "203.0.113.7",
			UILocales:                     []string{"pt-BR", "en"},
			Prompt:                        "login consent",
			IDTokenHintSub:                "sub-1",
			TargetACRLevel:                "urn:goiabada:level2_mandatory",
			RememberBrowserMaxDays:        30,
			DeferredErrorCode:             "invalid_scope",
			DeferredErrorDescription:      "bad scope",
			RequestedScope:                "openid profile",
			DPoPJkt:                       "thumbprint-1",
			SafeMode:                      true,
			AccountReturnPath:             "/account/password?signed_in_again=1",
			RequireFreshAuth:              true,
			AccountFlowID:                 "delete-flow-1",
		}, got)

		// Mutating what Request() returned (both scalar fields and an element of UILocales) must
		// not affect the stored request.
		got.ClientID = "other-client"
		got.UILocales[0] = "de"
		gotAgain := ac.Request()
		assert.Equal(t, "client-1", gotAgain.ClientID)
		assert.Equal(t, []string{"pt-BR", "en"}, gotAgain.UILocales)
	})

	t.Run("nil ui_locales stays nil", func(t *testing.T) {
		ac := NewAuthContext(Request{UILocales: nil})

		assert.Nil(t, ac.Request().UILocales)
	})

	t.Run("empty non-nil ui_locales stays empty and non-nil", func(t *testing.T) {
		ac := NewAuthContext(Request{UILocales: []string{}})

		got := ac.Request().UILocales
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})
}

// TestRequest_RequestsExplicitLevel2ACR pins decision 7 of #1168 against the existing ACR parser:
// either recognized level 2 URN anywhere in acr_values vetoes (even after level 1 or an unknown
// URN), while empty, level 1 alone, ignored unknowns, and malformed lists treated as absent add no
// veto.
func TestRequest_RequestsExplicitLevel2ACR(t *testing.T) {
	testCases := []struct {
		name           string
		acrValues      string
		wantRecognized []record.ACRLevel
		wantVeto       bool
	}{
		{
			name:           "empty",
			acrValues:      "",
			wantRecognized: []record.ACRLevel{},
			wantVeto:       false,
		},
		{
			name:           "level 1 alone",
			acrValues:      "urn:goiabada:level1",
			wantRecognized: []record.ACRLevel{record.ACRLevel1},
			wantVeto:       false,
		},
		{
			name:           "unknown URN ignored",
			acrValues:      "urn:example:unknown",
			wantRecognized: []record.ACRLevel{},
			wantVeto:       false,
		},
		{
			name:           "level 1 beside unknown URN",
			acrValues:      "urn:example:unknown urn:goiabada:level1 urn:other:ignored",
			wantRecognized: []record.ACRLevel{record.ACRLevel1},
			wantVeto:       false,
		},
		{
			name:           "malformed leading space treated as absent",
			acrValues:      " urn:goiabada:level2_optional",
			wantRecognized: []record.ACRLevel{},
			wantVeto:       false,
		},
		{
			name:           "malformed double space treated as absent",
			acrValues:      "urn:goiabada:level1  urn:goiabada:level2_optional",
			wantRecognized: []record.ACRLevel{},
			wantVeto:       false,
		},
		{
			name:           "malformed tab separator treated as absent",
			acrValues:      "urn:goiabada:level1\turn:goiabada:level2_mandatory",
			wantRecognized: []record.ACRLevel{},
			wantVeto:       false,
		},
		{
			name:           "explicit level2_optional alone",
			acrValues:      "urn:goiabada:level2_optional",
			wantRecognized: []record.ACRLevel{record.ACRLevel2Optional},
			wantVeto:       true,
		},
		{
			name:           "explicit level2_mandatory alone",
			acrValues:      "urn:goiabada:level2_mandatory",
			wantRecognized: []record.ACRLevel{record.ACRLevel2Mandatory},
			wantVeto:       true,
		},
		{
			name:           "explicit level2_optional after level 1",
			acrValues:      "urn:goiabada:level1 urn:goiabada:level2_optional",
			wantRecognized: []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Optional},
			wantVeto:       true,
		},
		{
			name:           "explicit level2_mandatory after level 1",
			acrValues:      "urn:goiabada:level1 urn:goiabada:level2_mandatory",
			wantRecognized: []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Mandatory},
			wantVeto:       true,
		},
		{
			name:           "explicit level2_optional after unknown URN",
			acrValues:      "urn:example:unknown urn:goiabada:level2_optional",
			wantRecognized: []record.ACRLevel{record.ACRLevel2Optional},
			wantVeto:       true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{ACRValuesFromAuthorizeRequest: tc.acrValues}
			assert.Equal(t, tc.wantRecognized, req.RecognizedACRValues())
			assert.Equal(t, tc.wantVeto, req.RequestsExplicitLevel2ACR())
		})
	}
}
