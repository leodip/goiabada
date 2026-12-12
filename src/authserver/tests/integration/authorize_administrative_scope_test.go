package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The crafted link of #499, driven end to end. An ordinary client with consent off sends a signed-in
// administrator a link asking for authserver:manage; before #499 it got a code, and from it a token
// carrying the administrator's whole Admin API authority, with no screen shown. Now only a client
// allowed to request the administrative scopes may obtain one, and any other is answered
// invalid_scope with no code, through the paths every validation failure at /auth/authorize already
// takes: at once to a signed-in browser and to prompt=none, after the sign-in to a signed-out one
// (#499 decisions 1, 7 and 9).

// administrativeScopeRedirectURI is the crafted link's client's callback, with no query of its own
// so the answer can be compared as a string.
const administrativeScopeRedirectURI = "https://crafted.example.com/callback"

// administrativeScopeRefusal is the refusal's description, byte for byte, as #499 decision 7 words it.
const administrativeScopeRefusal = "The client is not allowed to request the administrative scope 'authserver:manage'."

// administrativeScopeState is the state the crafted link carries.
const administrativeScopeState = "crafted-state"

// administrativeScopeFixture is an administrator, a browser, and a consent-off client with the
// authorization code flow and the implicit grant on, administrator-registered so its redirects are
// emitted.
type administrativeScopeFixture struct {
	client   *record.Client
	user     *record.User
	password string
	browser  *http.Client
}

func newAdministrativeScopeFixture(t *testing.T, allowed bool) *administrativeScopeFixture {
	t.Helper()

	implicit := true
	client := &record.Client{
		ClientIdentifier:            "crafted-link-client-" + fake.LetterN(8),
		Enabled:                     true,
		AuthorizationCodeEnabled:    true,
		ImplicitGrantEnabled:        &implicit,
		ConsentRequired:             false,
		DefaultACRLevel:             record.ACRLevel1,
		AdministrativeScopesAllowed: allowed,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil,
		&record.RedirectURI{ClientID: client.ID, URI: administrativeScopeRedirectURI}))

	user, password := newSignInAdministrator(t)
	return &administrativeScopeFixture{client: client, user: user, password: password, browser: createHTTPClient(t)}
}

// newSignInAdministrator is a user holding authserver:manage, and its password.
func newSignInAdministrator(t *testing.T) (*record.User, string) {
	t.Helper()

	password := fake.Password(10)
	passwordHashed := hashTestPassword(t, password)
	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), PasswordHash: passwordHashed}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	assignPermissionToUser(t, user.ID, authServerPermissionID(t, builtin.ManagePermissionIdentifier))
	return user, password
}

// craftedLink is the authorization request the issue describes, for responseType, with extra
// appended as it is.
func (f *administrativeScopeFixture) craftedLink(responseType string, extra string) string {
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + f.client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(administrativeScopeRedirectURI) +
		"&response_type=" + url.QueryEscape(responseType) +
		"&scope=" + url.QueryEscape("openid authserver:manage") +
		"&state=" + administrativeScopeState +
		"&nonce=" + fake.LetterN(8)
	if responseType == "code" {
		destURL += "&code_challenge_method=S256&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier)
	}
	return destURL + extra
}

// signIn gives the browser a valid session, through the same client asking for openid alone, which
// is what an administrator who used this client before holds.
func (f *administrativeScopeFixture) signIn(t *testing.T) {
	t.Helper()

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + f.client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(administrativeScopeRedirectURI) +
		"&response_type=code&scope=openid&state=sign-in" +
		"&code_challenge_method=S256&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier)
	resp := f.signInFrom(t, destURL)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Location"), "code=", "the sign-in completes with a code")
}

// signInFrom drives a ceremony that needs the password from its authorization request to
// /auth/issue, and answers /auth/issue's response.
func (f *administrativeScopeFixture) signInFrom(t *testing.T, destURL string) *http.Response {
	t.Helper()

	resp, err := f.browser.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, f.browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, f.browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	resp = authenticateWithPassword(t, f.browser, location, resp, f.user.Email, f.password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, f.browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, f.browser, location)
	defer func() { _ = resp.Body.Close() }()
	location = assertRedirect(t, resp, "/auth/issue")
	return loadPage(t, f.browser, location)
}

// get loads destURL in the fixture's browser without following redirects.
func (f *administrativeScopeFixture) get(t *testing.T, destURL string) *http.Response {
	t.Helper()
	resp, err := f.browser.Get(destURL)
	require.NoError(t, err)
	return resp
}

// administrativeScopeRefusedRows is the administrative_scope_refused rows naming clientIdentifier.
func administrativeScopeRefusedRows(t *testing.T, clientIdentifier string) []map[string]any {
	t.Helper()

	readerToken, readerClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, readerClient.ID) })
	logs := requireAuditLogs(t, readerToken, "auditEvent="+audit.EventAdministrativeScopeRefused+"&size=200")

	rows := []map[string]any{}
	for _, entry := range logs.AuditLogs {
		var details map[string]any
		require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
		if details["client_identifier"] == clientIdentifier {
			rows = append(rows, details)
		}
	}
	return rows
}

// assertRefusedAtAuthorize holds the rows naming the fixture's client to the one row a refusal at
// /auth/authorize leaves for a signed-in browser.
func (f *administrativeScopeFixture) assertRefusedAtAuthorize(t *testing.T) {
	t.Helper()
	rows := administrativeScopeRefusedRows(t, f.client.ClientIdentifier)
	require.Len(t, rows, 1, "one row for the refusal")
	assert.Equal(t, map[string]any{
		"client_id":         float64(f.client.ID),
		"client_identifier": f.client.ClientIdentifier,
		"scopes":            []any{"authserver:manage"},
		"checkpoint":        "authorize",
		"user_id":           float64(f.user.ID),
	}, rows[0])
}

// The issue's scenario: a signed-in administrator follows the link. The client is answered at once,
// as any refused request from a signed-in browser is, with invalid_scope and no code, and the attempt
// is recorded against the administrator it was aimed at.
func TestAuthorize_AdministrativeScope_RefusedForASignedInBrowser(t *testing.T) {
	requireDatabaseAuditLogs(t)
	f := newAdministrativeScopeFixture(t, false)
	f.signIn(t)

	resp := f.get(t, f.craftedLink("code", ""))
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, administrativeScopeRedirectURI+"?error=invalid_scope"+
		"&error_description="+url.QueryEscape(administrativeScopeRefusal)+
		"&state="+administrativeScopeState+issParam(t), resp.Header.Get("Location"))
	f.assertRefusedAtAuthorize(t)
}

// prompt=none: nothing is displayed and the client is answered at once (OIDC Core 3.1.2.1), the
// same refusal and the same row.
func TestAuthorize_AdministrativeScope_RefusedForPromptNone(t *testing.T) {
	requireDatabaseAuditLogs(t)
	f := newAdministrativeScopeFixture(t, false)
	f.signIn(t)

	resp := f.get(t, f.craftedLink("code", "&prompt=none"))
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, administrativeScopeRedirectURI+"?error=invalid_scope"+
		"&error_description="+url.QueryEscape(administrativeScopeRefusal)+
		"&state="+administrativeScopeState+issParam(t), resp.Header.Get("Location"))
	f.assertRefusedAtAuthorize(t)
}

// The implicit flow is refused at the same check, in the fragment, with no token.
func TestAuthorize_AdministrativeScope_RefusedForTheImplicitFlow(t *testing.T) {
	requireDatabaseAuditLogs(t)
	f := newAdministrativeScopeFixture(t, false)
	f.signIn(t)

	for _, responseType := range []string{"token", "id_token token"} {
		t.Run(responseType, func(t *testing.T) {
			resp := f.get(t, f.craftedLink(responseType, ""))
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusFound, resp.StatusCode)
			assert.Equal(t, administrativeScopeRedirectURI+"#error=invalid_scope"+
				"&error_description="+url.QueryEscape(administrativeScopeRefusal)+
				"&state="+administrativeScopeState+issParam(t), resp.Header.Get("Location"))
		})
	}

	rows := administrativeScopeRefusedRows(t, f.client.ClientIdentifier)
	require.Len(t, rows, 2, "one row for each refusal")
	for _, row := range rows {
		assert.Equal(t, "authorize", row["checkpoint"])
		assert.InDelta(t, float64(f.user.ID), row["user_id"], 0)
	}
}

// A signed-out browser is not redirected anywhere before it signs in (RFC 9700 4.11.2): the refusal
// is parked behind the password and delivered after it, the ceremony creating no session and no
// code. Nobody had authenticated when the request was refused, so it leaves no audit row.
func TestAuthorize_AdministrativeScope_RefusedForASignedOutBrowserAfterTheSignIn(t *testing.T) {
	requireDatabaseAuditLogs(t)
	f := newAdministrativeScopeFixture(t, false)

	resp := driveDeferral(t, f.browser, f.craftedLink("code", ""), f.user, f.password)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, administrativeScopeRedirectURI+"?error=invalid_scope"+
		"&error_description="+url.QueryEscape(administrativeScopeRefusal)+
		"&state="+administrativeScopeState+issParam(t), resp.Header.Get("Location"))
	assert.Empty(t, administrativeScopeRefusedRows(t, f.client.ClientIdentifier),
		"a refusal nobody had authenticated for leaves no audit row")
}

// The same link from a client an operator has allowed gets its code, carrying the scope.
func TestAuthorize_AdministrativeScope_AnAllowedClientGetsTheCode(t *testing.T) {
	requireDatabaseAuditLogs(t)
	f := newAdministrativeScopeFixture(t, true)

	resp := f.signInFrom(t, f.craftedLink("code", ""))
	defer func() { _ = resp.Body.Close() }()

	codeVal, state := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, administrativeScopeState, state)
	code := loadCodeFromDatabase(t, codeVal)
	assert.Equal(t, "openid authserver:manage", code.Scope)
	assert.Equal(t, f.user.ID, code.User.ID)
	assert.Empty(t, administrativeScopeRefusedRows(t, f.client.ClientIdentifier))
}

// The admin console's own client signs in as the console does: every console scope the auth server
// advertises plus the four every sign-in sends, the response mode it uses, no consent screen, and a
// code narrowed to the administrative permission the person holds (#499, #1139). The user holds
// manage-account too, as every user does from creation, and the code carries it with no consent
// stored: the admin console's client is the one client the manage-account consent is not owed to
// (#509 decision 2).
func TestAuthorize_AdministrativeScope_TheAdminConsoleClientSignsInWithNoConsentScreen(t *testing.T) {
	password := fake.Password(10)
	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), PasswordHash: hashTestPassword(t, password)}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	assignPermissionToUser(t, user.ID, authServerPermissionID(t, builtin.SupportUsersPermissionIdentifier))
	assignPermissionToUser(t, user.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
	browser := createHTTPClient(t)
	callback := appConfig.AdminConsole.BaseURL + "/auth/callback"

	// The admin console's request, as its oauthclient.SignInScope builds it from the console scopes
	// /api/public/settings advertises.
	public, err := createHTTPClient(t).Get(appConfig.AuthServer.BaseURL + "/api/public/settings")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, public.StatusCode)
	var settings api.PublicSettingsResponse
	require.NoError(t, json.NewDecoder(public.Body).Decode(&settings))
	_ = public.Body.Close()
	require.Contains(t, settings.AdminConsoleScopes, "authserver:support-users")
	requested := append([]string{"authserver:manage-account", "email", "openid", "profile"}, settings.AdminConsoleScopes...)
	sort.Strings(requested)
	scope := strings.Join(requested, " ")
	state := fake.LetterN(16)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
		"client_id":             {builtin.AdminConsoleClientIdentifier},
		"redirect_uri":          {callback},
		"response_mode":         {"form_post"},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
		"state":                 {state},
		"nonce":                 {fake.LetterN(16)},
		"scope":                 {scope},
	}.Encode()

	resp, err := browser.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	resp = authenticateWithPassword(t, browser, location, resp, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	// level2_optional, and the user has no authenticator, so level 2 is skipped.
	location = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	// Straight to /auth/issue: no consent screen.
	location = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, browser, location)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode, "form_post answers with the auto-submitting page")
	doc, err := goquery.NewDocumentFromReader(resp.Body)
	require.NoError(t, err)
	codeVal, ok := doc.Find(`input[name="code"]`).Attr("value")
	require.True(t, ok, "the page posts a code")
	postedState, _ := doc.Find(`input[name="state"]`).Attr("value")
	assert.Equal(t, state, postedState)
	assert.True(t, strings.HasPrefix(doc.Find("form").AttrOr("action", ""), callback))

	code := loadCodeFromDatabase(t, codeVal)
	assert.Equal(t, builtin.AdminConsoleClientIdentifier, code.Client.ClientIdentifier)
	assert.ElementsMatch(t, []string{"authserver:manage-account", "authserver:support-users", "email", "openid", "profile"},
		strings.Fields(code.Scope))
	assert.Equal(t, user.ID, code.User.ID)
	consent, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, user.ID, code.Client.ID)
	require.NoError(t, err)
	assert.Nil(t, consent, "no consent was asked for or stored")
}

// One of the eleven narrower administrative permissions (#1126 decision 3 and 5): on a user's
// behalf, a client with AdministrativeScopesAllowed off is refused with invalid_scope, and once
// the switch is on, the client gets the code and an access token carrying the scope.
func TestAuthorize_AdministrativeScope_ANewAdministrativePermission(t *testing.T) {
	requireDatabaseAuditLogs(t)

	const scope = "authserver:read-users"
	const refusal = "The client is not allowed to request the administrative scope 'authserver:read-users'."

	newFixture := func(t *testing.T, allowed bool) *administrativeScopeFixture {
		t.Helper()
		client := &record.Client{
			ClientIdentifier:            "narrow-admin-client-" + fake.LetterN(8),
			Enabled:                     true,
			IsPublic:                    true,
			AuthorizationCodeEnabled:    true,
			ConsentRequired:             false,
			DefaultACRLevel:             record.ACRLevel1,
			AdministrativeScopesAllowed: allowed,
		}
		require.NoError(t, database.CreateClient(context.Background(), nil, client))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
		require.NoError(t, database.CreateRedirectURI(context.Background(), nil,
			&record.RedirectURI{ClientID: client.ID, URI: administrativeScopeRedirectURI}))

		password := fake.Password(10)
		user := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), PasswordHash: hashTestPassword(t, password)}
		require.NoError(t, database.CreateUser(context.Background(), nil, user))
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
		assignPermissionToUser(t, user.ID, authServerPermissionID(t, "read-users"))

		return &administrativeScopeFixture{client: client, user: user, password: password, browser: createHTTPClient(t)}
	}

	authorizeURL := func(clientIdentifier string) string {
		return appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + clientIdentifier +
			"&redirect_uri=" + url.QueryEscape(administrativeScopeRedirectURI) +
			"&response_type=code" +
			"&scope=" + url.QueryEscape("openid "+scope) +
			"&state=" + administrativeScopeState +
			"&nonce=" + fake.LetterN(8) +
			"&code_challenge_method=S256&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier)
	}

	t.Run("refused while switch is off", func(t *testing.T) {
		f := newFixture(t, false)
		f.signIn(t)

		resp := f.get(t, authorizeURL(f.client.ClientIdentifier))
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusFound, resp.StatusCode)
		assert.Equal(t, administrativeScopeRedirectURI+"?error=invalid_scope"+
			"&error_description="+url.QueryEscape(refusal)+
			"&state="+administrativeScopeState+issParam(t), resp.Header.Get("Location"))
		rows := administrativeScopeRefusedRows(t, f.client.ClientIdentifier)
		require.Len(t, rows, 1, "one row for the refusal")
		assert.Equal(t, []any{scope}, rows[0]["scopes"])
	})

	t.Run("issued in the access token once switch is on", func(t *testing.T) {
		f := newFixture(t, true)

		resp := f.signInFrom(t, authorizeURL(f.client.ClientIdentifier))
		defer func() { _ = resp.Body.Close() }()

		codeVal, state := getCodeAndStateFromURL(t, resp)
		assert.Equal(t, administrativeScopeState, state)

		tokens := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {f.client.ClientIdentifier},
			"code":          {codeVal},
			"redirect_uri":  {administrativeScopeRedirectURI},
			"code_verifier": {testCodeVerifier},
		})
		require.Nil(t, tokens["error"], "unexpected refusal at redemption: %v", tokens["error_description"])
		accessToken, ok := tokens["access_token"].(string)
		require.True(t, ok, "code exchange should return an access token")
		assert.Contains(t, strings.Fields(decodeJWTPayload(t, accessToken)["scope"].(string)), scope)
		assert.Empty(t, administrativeScopeRefusedRows(t, f.client.ClientIdentifier))
	})
}
