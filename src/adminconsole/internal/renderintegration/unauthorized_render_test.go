package renderintegration

import (
	"regexp"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// #1127 decision 19: the unauthorized page carries data-page="console-unauthorized", the rewritten
// heading, title and body sentence, and Sign in again (posting return_to to /auth/sign-in-again)
// beside Go to the home page and Sign out to use another account, in every built-in locale.
func TestRender_UnauthorizedPage(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Goiabada"}

	t.Run("English with return_to", func(t *testing.T) {
		out := renderPageWithScope(t, sharedRenderer, "/unauthorized", "/layouts/no_menu_layout.html", "/unauthorized.html",
			map[string]interface{}{"returnTo": "/admin/users/7/authentication"}, nil, "openid", "en", settings)

		assert.Contains(t, out, `data-page="console-unauthorized"`)
		assert.Contains(t, out, `<title>Access denied – Goiabada</title>`)
		assert.Contains(t, out, `<h1 class="auth-title">Access denied</h1>`)
		assert.Contains(t, out, `You don&#39;t have access to this page. If you were given access after you signed in, sign in again.`)
		assert.Contains(t, out, `<form method="post" action="/auth/sign-in-again">`)
		assert.Contains(t, out, `<input type="hidden" name="return_to" value="/admin/users/7/authentication">`)
		assert.Contains(t, out, `Sign in again</button>`)
		assert.Contains(t, out, `href="/">Go to the home page</a>`)
		assert.Contains(t, out, `action="/auth/logout"`)
		assert.Contains(t, out, `Sign out to use another account</button>`)
	})

	t.Run("without return_to omits hidden input", func(t *testing.T) {
		out := renderPageWithScope(t, sharedRenderer, "/unauthorized", "/layouts/no_menu_layout.html", "/unauthorized.html",
			map[string]interface{}{"returnTo": ""}, nil, "openid", "en", settings)

		assert.NotContains(t, out, `name="return_to"`)
		assert.Contains(t, out, `action="/auth/sign-in-again"`)
	})

	t.Run("signed-in non-admin hides Home link when Account Hub is disabled and shows it when enabled", func(t *testing.T) {
		claims := jwt.MapClaims{"sub": "user-1", "email": "user@example.test"}
		off := renderPageWithScope(t, sharedRenderer, "/unauthorized", "/layouts/no_menu_layout.html", "/unauthorized.html",
			map[string]interface{}{"returnTo": ""}, claims, "openid authserver:manage-account", "en",
			&api.PublicSettingsResponse{AppName: "Goiabada", AccountHubEnabled: false})
		assert.NotContains(t, off, `href="/">Go to the home page</a>`)

		on := renderPageWithScope(t, sharedRenderer, "/unauthorized", "/layouts/no_menu_layout.html", "/unauthorized.html",
			map[string]interface{}{"returnTo": ""}, claims, "openid authserver:manage-account", "en",
			&api.PublicSettingsResponse{AppName: "Goiabada", AccountHubEnabled: true})
		assert.Contains(t, on, `href="/">Go to the home page</a>`)
	})

	t.Run("translated in every built-in locale with no leaked catalog keys", func(t *testing.T) {
		leakedKey := regexp.MustCompile(`adminconsole\.[a-z_.]+`)
		for _, locale := range i18n.CatalogTags() {
			out := renderPageWithScope(t, sharedRenderer, "/unauthorized", "/layouts/no_menu_layout.html", "/unauthorized.html",
				map[string]interface{}{"returnTo": "/admin/users"}, nil, "openid", locale, settings)

			assert.Empty(t, leakedKey.FindString(out), "%s: catalog key leaked", locale)
			if locale != "en" {
				assert.NotContains(t, out, "Access denied", "%s: title must be translated", locale)
				assert.NotContains(t, out, "If you were given access after you signed in", "%s: body must be translated", locale)
				assert.NotContains(t, out, "Sign in again", "%s: button must be translated", locale)
			}
		}
	})
}
