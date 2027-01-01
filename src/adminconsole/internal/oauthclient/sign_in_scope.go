package oauthclient

import (
	"sort"
	"strings"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
)

// SignInScope returns the space-delimited OAuth scope string the console's sign-ins request for
// settings: the four scopes every sign-in sends (openid, email, profile and
// authserver:manage-account) plus the console scopes /api/public/settings advertises, or
// authserver:manage alone when settings lists none (as against an older auth server, #1127
// decisions 3 and 4). Route scopes are never added, and the ordinary sign-in, Sign in again and
// every step-up call this from the request's own settings rather than fixing it at startup.
func SignInScope(settings *api.PublicSettingsResponse) string {
	// "profile" is required for the name claims to be emitted in the ID token
	// (see userclaims.Mapper.AddOpenIDConnectClaims), which the renderer reads for the signed-in
	// user the menu names. The console's page language is not read from a claim: the sign-in
	// copies it from the Account API into the session (#631 decision 7).
	scopeSet := map[string]bool{
		"openid":  true,
		"email":   true,
		"profile": true,
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier: true,
	}

	addedConsoleScope := false
	if settings != nil {
		for _, raw := range settings.AdminConsoleScopes {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			scopeSet[s] = true
			addedConsoleScope = true
		}
	}
	if !addedConsoleScope {
		scopeSet[builtin.AuthServerResourceIdentifier+":"+builtin.ManagePermissionIdentifier] = true
	}

	scopes := make([]string, 0, len(scopeSet))
	for s := range scopeSet {
		scopes = append(scopes, s)
	}
	sort.Strings(scopes)
	return strings.Join(scopes, " ")
}
