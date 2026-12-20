package oauthclient_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/oauth"
)

// Decision 12: the granted scope is read from the token response, matched exactly and
// case-sensitively (RFC 6749 section 3.3), never from inside the access token string (#427).
func TestJWTInfo_HasScope(t *testing.T) {
	testCases := []struct {
		name        string
		accessToken string
		granted     string
		scope       string
		want        bool
	}{
		{"exact match", "", "openid authserver:manage profile", "authserver:manage", true},
		{"absent", "", "openid profile", "authserver:manage", false},
		{"a prefix of a granted scope", "", "authserver:manage-account", "authserver:manage", false},
		{"a scope extending a granted one", "", "authserver:manage", "authserver:manage-account", false},
		{"a substring", "", "authserver:manage", "server:man", false},
		{"a case variant", "", "openid AUTHSERVER:MANAGE", "authserver:manage", false},
		{"empty argument", "", "openid profile", "", false},
		{"empty argument against a doubled space", "", "openid  profile", "", false},
		{"empty grant", "", "", "openid", false},
		{"doubled space, first token", "", "openid  authserver:manage", "openid", true},
		{"doubled space, second token", "", "openid  authserver:manage", "authserver:manage", true},
		{"the scope only inside the access token string", "authserver:manage", "openid", "authserver:manage", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			info := oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: tc.accessToken, Scope: tc.granted},
			}

			assert.Equal(t, tc.want, info.HasScope(tc.scope))
		})
	}
}
