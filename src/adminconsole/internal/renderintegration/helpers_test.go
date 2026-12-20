package renderintegration

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/locales"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/phonecountries"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/leodip/goiabada/core/timezones"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rawKeyRe matches a leaked catalog key (dotted, in visible HTML).
var (
	rawKeyRe       = regexp.MustCompile(`\b(adminconsole|common|auth|account|admin|consent|validator|handler|email|system)\.[a-z0-9_]+(?:\.[a-z0-9_]+)+`)
	scriptTagRe    = regexp.MustCompile(`(?s)<script.*?</script>`)
	sharedRenderer = render.New(web.TemplateFS(), web.StaticFS()).WithPageAccess(allAdminMenuPageAccess())
)

func withFullAdminJWT() handlertest.Option {
	return handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       "openid authserver:manage",
		},
	})
}

func allAdminMenuPageAccess() *render.PageAccess {
	m := make(map[string][]abilities.Ability, len(render.AdminMenuPaths))
	for _, p := range render.AdminMenuPaths {
		m[p] = []abilities.Ability{abilities.FullAdministrator}
	}
	return render.NewPageAccess(m)
}

func renderMenuPage(t *testing.T, page string, bind map[string]interface{}) string {
	t.Helper()
	return renderWithLayout(t, "/layouts/menu_layout.html", page, bind)
}

// renderWithLayout is renderMenuPage with the layout named, for the one page that is not a menu page: the
// logout form binding renders under no_menu_layout, the same layout the 404 and 500 pages use.
func renderWithLayout(t *testing.T, layout, page string, bind map[string]interface{}) string {
	t.Helper()
	return renderWithLayoutAs(t, layout, page, bind, nil)
}

// renderWithLayoutAs is renderWithLayout with an ID token on the context, which is how every
// authenticated page reaches the renderer in production: middleware.SessionHandler puts an oauthclient.JWTInfo
// there and render.Renderer.RenderTemplate turns its claims into the `loggedInUser` bind that
// menu_layout.html reads for the dropdown label. Passing nil claims is the anonymous request, which
// is what every other case in this package renders and why the label is blank in all of them.
func renderWithLayoutAs(t *testing.T, layout, page string, bind map[string]interface{},
	idTokenClaims jwt.MapClaims) string {

	t.Helper()
	return renderPage(t, layout, page, bind, idTokenClaims, "pt-BR", true)
}

// renderMenuPageIn is renderMenuPage in the locale named and with email on or off, which every page
// reads from the auth server's public settings as smtpEnabled.
func renderMenuPageIn(t *testing.T, page string, bind map[string]interface{}, locale string, smtpEnabled bool) string {
	t.Helper()
	return renderPage(t, "/layouts/menu_layout.html", page, bind, nil, locale, smtpEnabled)
}

func renderPage(t *testing.T, layout, page string, bind map[string]interface{},
	idTokenClaims jwt.MapClaims, locale string, smtpEnabled bool) string {

	t.Helper()
	return renderPageAt(t, "/", layout, page, bind, idTokenClaims, locale, smtpEnabled)
}

// renderMenuPageAt is renderMenuPage requested at the path named, which the menus read as urlPath to
// mark the page the user is on.
func renderMenuPageAt(t *testing.T, path, page string, bind map[string]interface{}) string {
	t.Helper()
	return renderPageAt(t, path, "/layouts/menu_layout.html", page, bind, nil, "pt-BR", true)
}

func renderPageAt(t *testing.T, path, layout, page string, bind map[string]interface{},
	idTokenClaims jwt.MapClaims, locale string, smtpEnabled bool) string {

	t.Helper()
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: smtpEnabled}
	return renderPageWith(t, path, layout, page, bind, idTokenClaims, locale, settings)
}

// renderPageWith is renderPageAt with the auth server's public settings named whole, for a page
// that reads one of them beside smtpEnabled, such as accountDeletionEnabled.
func renderPageWith(t *testing.T, path, layout, page string, bind map[string]interface{},
	idTokenClaims jwt.MapClaims, locale string, settings *api.PublicSettingsResponse) string {

	t.Helper()
	return renderPageWithScope(t, sharedRenderer, path, layout, page, bind, idTokenClaims, "openid authserver:manage", locale, settings)
}

// renderPageWithScope renders a page through renderer with the granted token scope named (empty
// for an anonymous request with no JWTInfo on the context).
func renderPageWithScope(t *testing.T, renderer *render.Renderer, path, layout, page string, bind map[string]interface{},
	idTokenClaims jwt.MapClaims, scope, locale string, settings *api.PublicSettingsResponse) string {
	t.Helper()
	return renderPageWithPolicy(t, renderer, path, layout, page, bind, idTokenClaims, scope, locale, settings, "")
}

func renderPageWithPolicy(t *testing.T, renderer *render.Renderer, path, layout, page string, bind map[string]interface{},
	idTokenClaims jwt.MapClaims, scope, locale string, settings *api.PublicSettingsResponse, policy string) string {

	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req = req.WithContext(reqctx.WithAdminVerification(req.Context(), policy))
	req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
	if idTokenClaims != nil || scope != "" {
		jwtInfo := oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{Scope: scope},
		}
		if idTokenClaims != nil {
			jwtInfo.IDToken = &oauth.JWTToken{Claims: idTokenClaims}
		}
		req = req.WithContext(reqctx.WithJWTInfo(req.Context(), jwtInfo))
	}
	req = req.WithContext(i18n.WithLocale(req.Context(), true, locale))

	w := httptest.NewRecorder()
	err := renderer.RenderTemplate(w, req, layout, page, bind)
	require.NoErrorf(t, err, "render %s in %s (template referenced data the bind lacks?)", page, locale)

	out := w.Body.String()
	// <html lang> must reflect the active locale.
	assert.Containsf(t, out, `lang="`+locale+`"`, "%s: <html lang> not localized", page)
	// No raw catalog key should leak into visible HTML (scripts hold the JS
	// bootstrap keys legitimately, so strip them first).
	visible := scriptTagRe.ReplaceAllString(out, "")
	if leak := rawKeyRe.FindString(visible); leak != "" {
		t.Errorf("%s: raw i18n key leaked into visible HTML: %q", page, leak)
	}
	return out
}

// assertListScriptSendsTheLoadedList is the check a list page edited in the page owes: the page
// draws the list as stored, in rows, and its script reads them once, as it loads, into loaded
// through read, sends that copy with every save under the form's data-expected-key, and never edits
// it. A copy taken later, or edited, would send the administrator's edited list as the loaded one
// and every save would pass the check (#428).
func assertListScriptSendsTheLoadedList(t *testing.T, script, loaded, read string) {
	t.Helper()
	b, err := fs.ReadFile(web.StaticFS(), script)
	require.NoError(t, err)
	source := string(b)

	copyTaken := "\nconst " + loaded + " = " + read + ";\n"
	require.Contains(t, source, copyTaken, "%s keeps a copy of the list as drawn, read as it loads", script)
	assert.Regexp(t, `body\[[A-Za-z]+\.dataset\.expectedKey\] = `+loaded+`;`, source,
		"%s sends that copy as the list it loaded", script)
	assert.NotRegexp(t, loaded+`\.(push|splice|pop|shift|unshift|sort|reverse|fill|copyWithin)\(`, source)
	assert.NotRegexp(t, loaded+`\s*=[^=]`, strings.Replace(source, copyTaken, "", 1))
}

// assertBuiltInPermissionHelpBlock verifies that an editable permission picker page embeds the
// local presentation JSON block built from the single exact-pair rule (authserver and
// builtin.AuthServerPermissionIdentifiers) in lang (#1192 decision 1).
func assertBuiltInPermissionHelpBlock(t *testing.T, out, lang string) {
	t.Helper()
	const startTag = `<script type="application/json" id="builtInPermissionHelp">`
	start := strings.Index(out, startTag)
	require.NotEqual(t, -1, start, "editable permission picker must embed #builtInPermissionHelp JSON block")
	rest := out[start+len(startTag):]
	end := strings.Index(rest, `</script>`)
	require.NotEqual(t, -1, end, "#builtInPermissionHelp script block must close cleanly")

	var got struct {
		Resource    string            `json:"resource"`
		Label       string            `json:"label"`
		Permissions map[string]string `json:"permissions"`
	}
	require.NoError(t, json.Unmarshal([]byte(rest[:end]), &got))

	ctx := i18n.WithPageLanguage(context.Background(), lang)
	const labelKey = "adminconsole.admin_common.builtin_permission_help.label"
	wantLabel := i18n.T(ctx, labelKey)
	require.NotEmpty(t, wantLabel)
	require.NotEqual(t, labelKey, wantLabel)

	assert.Equal(t, builtin.AuthServerResourceIdentifier, got.Resource)
	assert.Equal(t, wantLabel, got.Label)

	identifiers := builtin.AuthServerPermissionIdentifiers()
	assert.Len(t, got.Permissions, len(identifiers))
	assert.Contains(t, got.Permissions, builtin.ManageAccountPermissionIdentifier)
	assert.Contains(t, got.Permissions, builtin.BrowserSessionsPermissionIdentifier)
	assert.Contains(t, got.Permissions, builtin.AdminReadPermissionIdentifier)
	for _, id := range identifiers {
		wantHelp := render.BuiltInPermissionHelp(ctx, builtin.AuthServerResourceIdentifier, id)
		require.NotEmptyf(t, wantHelp, "%s: missing BuiltInPermissionHelp for %s", lang, id)
		assert.Equalf(t, wantHelp, got.Permissions[id], "%s: embedded help mismatch for %s", lang, id)
	}
}

func newPageLanguageStore(t *testing.T) *sessionstore.ServerSideStore {
	t.Helper()
	store, err := sessionstore.NewServerSideStore(sessiontest.NewMemoryBackend(), sessionkeys.JWT, false,
		sessionstore.BrowserSessionCookie, sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		}, nil)
	require.NoError(t, err)
	return store
}

var pageLanguageSelectRe = regexp.MustCompile(`(?s)(<select[^>]*id="pageLanguage"[^>]*>)(.*?)</select>`)

func deletionOn(on bool) *api.PublicSettingsResponse {
	return &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true, AccountDeletionEnabled: on}
}

func applicationRows(t *testing.T, out string) []string {
	t.Helper()
	body := regexp.MustCompile(`(?s)<tbody>(.*?)</tbody>`).FindStringSubmatch(out)
	require.NotNil(t, body, "the page draws no table body")
	return regexp.MustCompile(`(?s)<tr>.*?</tr>`).FindAllString(body[1], -1)
}

func scopeHints(fragment string) []string {
	var scopes []string
	for _, m := range regexp.MustCompile(`<span class="code-hint" dir="ltr">([^<]*)</span>`).FindAllStringSubmatch(fragment, -1) {
		scopes = append(scopes, m[1])
	}
	return scopes
}

func profileBind() map[string]interface{} {
	return map[string]interface{}{
		"user":              &api.UserResponse{ID: 7},
		"callerCan":         api.UserCallerCanResponse{Change: true},
		"timezones":         timezones.All(),
		"locales":           locales.All(),
		"page":              "1",
		"query":             "",
		"savedSuccessfully": false,
	}
}

func phoneBind() map[string]interface{} {
	return map[string]interface{}{
		"user":                         &api.UserResponse{ID: 7},
		"callerCan":                    api.UserCallerCanResponse{Change: true},
		"selectedPhoneCountryUniqueId": "PRT_0",
		"phoneNumber":                  "912 345 678",
		"phoneCountries":               phonecountries.All(),
		"page":                         "1",
		"query":                        "",
		"savedSuccessfully":            false,
	}
}
