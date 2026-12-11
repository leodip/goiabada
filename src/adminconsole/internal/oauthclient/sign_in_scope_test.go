package oauthclient_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
)

func TestJWTInfo_Abilities(t *testing.T) {
	t.Parallel()

	info := oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{Scope: "openid authserver:manage-users authserver:read-audit-log"},
	}
	held := info.Abilities()
	assert.True(t, held.Has(abilities.UsersFind))
	assert.True(t, held.Has(abilities.UsersExport))
	assert.False(t, held.Has(abilities.FullAdministrator))
	assert.True(t, info.HasAbility(abilities.UsersExport))
	assert.False(t, info.HasAbility(abilities.FullAdministrator))
}

func TestSignInScope(t *testing.T) {
	t.Parallel()

	const legacyDefault = "authserver:manage authserver:manage-account email openid profile"

	t.Run("nil or empty console scopes falls back to legacy five", func(t *testing.T) {
		assert.Equal(t, legacyDefault, oauthclient.SignInScope(nil))
		assert.Equal(t, legacyDefault, oauthclient.SignInScope(&api.PublicSettingsResponse{}))
		assert.Equal(t, legacyDefault, oauthclient.SignInScope(&api.PublicSettingsResponse{
			AdminConsoleScopes: []string{"", "   "},
		}))
	})

	t.Run("advertised sixteen console scopes plus the four always-sent scopes", func(t *testing.T) {
		got := oauthclient.SignInScope(&api.PublicSettingsResponse{
			AdminConsoleScopes: abilities.AdminAPIScopes(),
		})
		assert.Equal(t,
			"authserver:admin-read authserver:grant-permissions authserver:manage authserver:manage-account "+
				"authserver:manage-branding authserver:manage-clients authserver:manage-keys "+
				"authserver:manage-legal-documents authserver:manage-resources authserver:manage-roles "+
				"authserver:manage-settings authserver:manage-users authserver:read-audit-log "+
				"authserver:read-clients authserver:read-settings authserver:read-users "+
				"authserver:support-users email openid profile",
			got)
	})

	t.Run("deduplicates and trims advertised scopes without adding authserver:manage if omitted", func(t *testing.T) {
		got := oauthclient.SignInScope(&api.PublicSettingsResponse{
			AdminConsoleScopes: []string{" authserver:read-users ", "authserver:read-users", "", "openid"},
		})
		assert.Equal(t, "authserver:manage-account authserver:read-users email openid profile", got)
	})
}
