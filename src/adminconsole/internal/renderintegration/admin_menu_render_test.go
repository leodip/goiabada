package renderintegration

import (
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func partialAccessRenderer() *render.Renderer {
	pa := render.NewPageAccess(map[string][]abilities.Ability{
		"/admin/clients":                   {abilities.ClientsRead},
		"/admin/resources":                 {abilities.ResourcesRead},
		"/admin/groups":                    {abilities.GroupsRead},
		"/admin/roles":                     {abilities.RolesRead},
		"/admin/users":                     {abilities.UsersFind},
		"/admin/legal-documents":           {abilities.LegalDocumentsRead},
		"/admin/settings/audit-log-viewer": {abilities.AuditLogRead, abilities.AuditLogSettingsRead},
		"/admin/settings/general":          {abilities.SettingsRead},
		"/admin/settings/sign-in-methods":  {abilities.SettingsRead},
		"/admin/settings/remember-browser": {abilities.SettingsRead},
		"/admin/settings/branding":         {abilities.BrandsRead},
		"/admin/settings/sessions":         {abilities.SettingsRead},
		"/admin/settings/tokens":           {abilities.SettingsRead},
		"/admin/settings/keys":             {abilities.KeysRead},
		"/admin/settings/email":            {abilities.SettingsRead},
		"/admin/settings/turnstile":        {abilities.SettingsRead},
		"/admin/settings/audit-logs":       {abilities.AuditLogSettingsRead},
	})
	return render.New(web.TemplateFS(), web.StaticFS()).WithPageAccess(pa)
}

func TestRender_AdminMenu_ShowsOnlyOpenEntriesAndHidesEmptySections(t *testing.T) {
	renderer := partialAccessRenderer()
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	bind := map[string]interface{}{"clients": []api.ClientResponse{}}

	t.Run("support-users sees only Users and no Settings heading or empty list", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/users", "/layouts/menu_layout.html", "/admin_clients.html",
			bind, nil, "openid authserver:support-users", "en", settings)

		assert.Contains(t, out, `href="/admin/users"`)
		assert.NotContains(t, out, `href="/admin/clients"`)
		assert.NotContains(t, out, `href="/admin/groups"`)
		assert.NotContains(t, out, `href="/admin/roles"`)
		assert.NotContains(t, out, `id="nav-section-settings"`)
		assert.NotContains(t, out, `aria-labelledby="nav-section-settings"`)
		assert.NotContains(t, out, `href="/admin/settings/general"`)
		assert.NotContains(t, out, `href="/admin/settings/sign-in-methods"`)
		assert.NotContains(t, out, `href="/admin/settings/remember-browser"`)
	})

	t.Run("manage-branding sees only Branding under Settings and no empty main list", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/branding", "/layouts/menu_layout.html", "/admin_clients.html",
			bind, nil, "openid authserver:manage-branding", "en", settings)

		assert.Contains(t, out, `id="nav-section-settings"`)
		assert.Contains(t, out, `href="/admin/settings/branding"`)
		assert.NotContains(t, out, `href="/admin/settings/general"`)
		assert.NotContains(t, out, `href="/admin/settings/sign-in-methods"`)
		assert.NotContains(t, out, `href="/admin/settings/remember-browser"`)
		assert.NotContains(t, out, `href="/admin/clients"`)
		assert.NotContains(t, out, `<ul class="nav-list">`)
	})

	t.Run("read-settings sees Sign-in methods right after General and before Remembered browsers", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html", "/admin_clients.html",
			bind, nil, "openid authserver:read-settings", "en", settings)

		genIdx := strings.Index(out, `href="/admin/settings/general"`)
		simIdx := strings.Index(out, `href="/admin/settings/sign-in-methods"`)
		rbIdx := strings.Index(out, `href="/admin/settings/remember-browser"`)
		brandIdx := strings.Index(out, `href="/admin/settings/branding"`)
		assert.Positive(t, genIdx)
		assert.Greater(t, simIdx, genIdx, "Sign-in methods must appear after General")
		assert.Greater(t, rbIdx, simIdx, "Remembered browsers must appear after Sign-in methods")
		assert.Greater(t, brandIdx, rbIdx, "Remembered browsers must appear before Branding")
		assert.Contains(t, out, `href="/admin/settings/sign-in-methods" aria-current="page"`)
	})
}

func TestRender_AdministrationLinkFollowsCanOpenAdmin(t *testing.T) {
	renderer := partialAccessRenderer()
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	claims := jwt.MapClaims{"sub": "u1", "email": "user@example.test"}

	t.Run("verification always offers recovery help and reserves operator help for administrators", func(t *testing.T) {
		for _, admin := range []bool{false, true} {
			scope := "openid authserver:manage-account"
			if admin {
				scope += " authserver:support-users"
			}
			out := renderPageWithScope(t, renderer, "/admin/users/7/authentication", "/layouts/no_menu_layout.html", "/verify.html",
				map[string]any{"verificationReason": "adminconsole.step_up.skipped"},
				jwt.MapClaims{"sub": "u1", "amr": []string{"pwd", "remembered_browser"}}, scope, "en", settings)
			assert.Contains(t, out, "Verify your identity to continue.")
			assert.Contains(t, out, "ask an administrator for help")
			assert.Equal(t, admin, strings.Contains(out, "Help for the last administrator"))
		}
	})

	t.Run("home page shows Administration for partial admin and hides it for account-only user", func(t *testing.T) {
		homeBind := func() map[string]interface{} {
			return map[string]interface{}{
				"AuthServerBaseURL": "https://auth.example",
				"AdminLink":         "/admin",
				"IsAuthenticated":   true,
				"LoggedInUser":      "user@example.test",
				"LogoutLink":        "/auth/logout",
				"SessionEnded":      false,
			}
		}

		partial := renderPageWithScope(t, renderer, "/", "/layouts/no_menu_layout.html", "/index.html",
			homeBind(), claims, "openid authserver:support-users authserver:manage-account", "en", settings)
		assert.Contains(t, partial, `href="/admin"`)
		assert.NotContains(t, partial, `href="/account/profile"`)

		accountOnly := renderPageWithScope(t, renderer, "/", "/layouts/no_menu_layout.html", "/index.html",
			homeBind(), claims, "openid authserver:manage-account", "en", settings)
		assert.NotContains(t, accountOnly, `href="/admin"`)
	})

	t.Run("user menu lists /admin and auth-server account card POST launchers for admins and gates delete", func(t *testing.T) {
		for _, delOn := range []bool{true, false} {
			s := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true, AccountDeletionEnabled: delOn}
			partial := renderPageWithScope(t, renderer, "/admin/clients", "/layouts/menu_layout.html", "/admin_clients.html",
				map[string]interface{}{"clients": []api.ClientResponse{}}, claims, "openid authserver:manage-branding authserver:manage-account", "en", s)
			assert.Contains(t, partial, `<a class="user-menu-link" href="/admin">`)
			assert.NotContains(t, partial, `href="/account/profile"`)
			for _, card := range []string{"profile", "picture", "email", "phone", "address", "password", "otp", "recovery-codes", "applications", "legal-documents", "sessions", "data"} {
				assert.Contains(t, partial, `action="/auth/account/`+card+`"`)
			}
			assert.Contains(t, partial, `name="return_to" value="/admin/clients"`)
			assert.Equal(t, delOn, strings.Contains(partial, `action="/auth/account/delete"`))
		}

		accountOnly := renderPageWithScope(t, renderer, "/admin/clients", "/layouts/menu_layout.html", "/admin_clients.html",
			map[string]interface{}{"clients": []api.ClientResponse{}}, claims, "openid authserver:manage-account", "en", settings)
		assert.NotContains(t, accountOnly, `<a class="user-menu-link" href="/admin">`)
		assert.NotContains(t, accountOnly, `action="/auth/account/profile"`)
	})
}
