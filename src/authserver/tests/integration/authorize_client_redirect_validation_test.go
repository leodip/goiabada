package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorize_ValidateClientAndRedirectURI_ClientIDIsMissing(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/"

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	errorMsg := doc.Find("p#errorMsg").Text()
	assert.Equal(t, "The client_id parameter is missing.", errorMsg)
}

func TestAuthorize_ValidateClientAndRedirectURI_ClientDoesNotExist(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=does_not_exist"

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	errorMsg := doc.Find("p#errorMsg").Text()
	assert.Equal(t, "Invalid client_id parameter. The application does not exist.", errorMsg)
}

func TestAuthorize_ValidateClientAndRedirectURI_ClientIsDisabled(t *testing.T) {
	client := &record.Client{
		ClientIdentifier: "test-client-" + fake.LetterN(8),
		Enabled:          false,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	errorMsg := doc.Find("p#errorMsg").Text()
	assert.Equal(t, "Invalid client_id parameter. The application is disabled.", errorMsg)
}

// #573 item 3 turned this refusal around: a client whose code flow is off is no longer answered
// on the page but at its redirect URI, so the request that reaches the page answers only the
// missing redirect_uri, and the code-flow message is gone from the page entirely. The delivery
// to the client is pinned beside the other deferrals, in authorize_deferred_error_test.go.
func TestAuthorize_ValidateClientAndRedirectURI_TheCodeFlowIsNoLongerAPageAnswer(t *testing.T) {
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: false,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	errorMsg := doc.Find("p#errorMsg").Text()
	assert.Equal(t, "The redirect_uri parameter is missing.", errorMsg)
	assert.NotContains(t, errorMsg, "authorization code flow",
		"the code flow refusal must not be rendered on the page anymore (#573)")
}

func TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsMissing(t *testing.T) {
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	// RFC 6749 section 3.1: a parameter sent without a value is treated as omitted.
	for _, tc := range []struct {
		name  string
		extra string
	}{
		{"absent", ""},
		{"empty value", "&redirect_uri="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier + tc.extra

			httpClient := createHTTPClient(t)

			resp, err := httpClient.Get(destURL)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Empty(t, resp.Header.Get("Location"))

			doc, err := goquery.NewDocumentFromReader(resp.Body)
			if err != nil {
				t.Fatal(err)
			}

			errorMsg := doc.Find("p#errorMsg").Text()
			assert.Equal(t, "The redirect_uri parameter is missing.", errorMsg)
		})
	}
}

// TestAuthorize_ValidateClientAndRedirectURI_MissingRedirectURIWithOneRegistered checks a request
// that omits redirect_uri against a client with exactly one registered redirect URI.
//
// OpenID Connect Core 1.0 section 3.1.2.1 makes redirect_uri REQUIRED when scope includes openid,
// so refusing that request on the page is required by the specification rather than a deviation.
// Refusing a request without the openid scope as well is Goiabada's own rule (stricter than
// RFC 6749 section 4.1.1, which makes redirect_uri optional when a single URI is registered).
func TestAuthorize_ValidateClientAndRedirectURI_MissingRedirectURIWithOneRegistered(t *testing.T) {
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{
		ClientID: client.ID,
		URI:      "https://app.example.com/callback",
	}))

	resource := createResourceWithID(t, "res-"+fake.LetterN(8))
	perm := createPermissionWithID(t, resource.ID, "read")
	oauthOnlyScope := resource.ResourceIdentifier + ":" + perm.PermissionIdentifier

	for _, tc := range []struct {
		name  string
		scope string
	}{
		// OpenID Connect Core 1.0 section 3.1.2.1: redirect_uri is REQUIRED.
		{name: "OpenID Connect request requires redirect_uri", scope: "openid"},
		// Goiabada's own rule: redirect_uri is required even without openid (RFC 6749 section 4.1.1 leaves it optional).
		{name: "plain OAuth 2.0 request without openid scope is also refused", scope: oauthOnlyScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
				"&response_type=code" +
				"&code_challenge_method=S256" +
				"&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier) +
				"&scope=" + url.QueryEscape(tc.scope) +
				"&state=" + fake.LetterN(8)

			resp, err := createHTTPClient(t).Get(destURL)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Empty(t, resp.Header.Get("Location"), "must not redirect when redirect_uri is omitted")

			doc, err := goquery.NewDocumentFromReader(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, "The redirect_uri parameter is missing.", doc.Find("p#errorMsg").Text())
		})
	}
}

// TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses pins RFC 9700 sections
// 2.1 and 4.1.3 on the wire: a requested redirect URI is matched against the client's registered
// https URI by exact string comparison, and every near miss is refused on the page with no
// Location header (RFC 6749 section 4.1.2.1).
func TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses(t *testing.T) {
	const registeredURI = "https://app.example.com/callback"
	implicitAllowed := true
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ImplicitGrantEnabled:     &implicitAllowed,
		DefaultACRLevel:          record.ACRLevel1,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{
		ClientID: client.ID,
		URI:      registeredURI,
	}))

	authorizeURL := func(redirectURI, responseType string) string {
		q := url.Values{
			"client_id":     {client.ClientIdentifier},
			"redirect_uri":  {redirectURI},
			"response_type": {responseType},
			"scope":         {"openid"},
			"state":         {fake.LetterN(8)},
		}
		if responseType == "code" {
			q.Set("code_challenge_method", "S256")
			q.Set("code_challenge", oauth.GeneratePKCECodeChallenge(testCodeVerifier))
		}
		return appConfig.AuthServer.BaseURL + "/auth/authorize/?" + q.Encode()
	}

	t.Run("exact registered URI goes on to sign-in", func(t *testing.T) {
		resp, err := createHTTPClient(t).Get(authorizeURL(registeredURI, "code"))
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		assertRedirect(t, resp, "/auth/level1")
	})

	const notRegisteredMsg = "Invalid redirect_uri parameter. The application does not have this redirect URI registered."
	for _, tc := range []struct {
		name         string
		redirectURI  string
		responseType string
		wantMsg      string
	}{
		{name: "trailing slash", redirectURI: registeredURI + "/", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "path case", redirectURI: "https://app.example.com/Callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "host case", redirectURI: "https://APP.EXAMPLE.COM/callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "scheme case", redirectURI: "HTTPS://app.example.com/callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "percent-encoded path", redirectURI: "https://app.example.com/c%61llback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "dot segment", redirectURI: "https://app.example.com/x/../callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "userinfo", redirectURI: "https://user@app.example.com/callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "host suffix", redirectURI: "https://app.example.com.evil.example/callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "extra path segment", redirectURI: registeredURI + "/x", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "extra trailing char", redirectURI: registeredURI + "x", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "added query", redirectURI: registeredURI + "?extra=1", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "explicit :443", redirectURI: "https://app.example.com:443/callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "different host", redirectURI: "https://other.example.com/callback", responseType: "code", wantMsg: notRegisteredMsg},
		{name: "implicit flow trailing slash", redirectURI: registeredURI + "/", responseType: "token", wantMsg: notRegisteredMsg},
		// RFC 9700 section 2.6: plain http off loopback is refused before the registered list is read.
		{
			name:         "plain http off loopback",
			redirectURI:  "http://app.example.com/callback",
			responseType: "code",
			wantMsg:      "Invalid redirect_uri parameter. The redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := createHTTPClient(t).Get(authorizeURL(tc.redirectURI, tc.responseType))
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Empty(t, resp.Header.Get("Location"), "a near miss must be refused on the page, never redirected")

			doc, err := goquery.NewDocumentFromReader(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, tc.wantMsg, doc.Find("p#errorMsg").Text())
		})
	}
}

// TestAuthorize_ValidateClientAndRedirectURI_WildcardIsNotAPattern pins RFC 9700 section 4.1:
// wildcard characters in a registered redirect URI are never treated as a pattern. Registration
// either refuses the URI or stores it literally; either way, any concrete URI the pattern would
// match is refused on the page with no Location header.
func TestAuthorize_ValidateClientAndRedirectURI_WildcardIsNotAPattern(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "redir-wildcard-")
	putURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	patterns := []string{
		"https://*.example.com/callback",
		"https://app.example.com/*",
	}
	for _, pattern := range patterns {
		t.Run("register "+pattern, func(t *testing.T) {
			before := readRedirectURIs(t, accessToken, client.ID)
			resp := makeAPIRequest(t, "PUT", putURL, accessToken, api.UpdateClientRedirectURIsRequest{
				RedirectURIs:         append(append([]string{}, before...), pattern),
				ExpectedRedirectURIs: before,
			})
			defer func() { _ = resp.Body.Close() }()

			switch resp.StatusCode {
			case http.StatusOK:
				var updated api.UpdateClientResponse
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&updated))
				assert.Contains(t, readRedirectURIs(t, accessToken, client.ID), pattern,
					"an accepted wildcard URI must be stored literally")
			case http.StatusBadRequest:
				assert.NotContains(t, readRedirectURIs(t, accessToken, client.ID), pattern,
					"a refused wildcard URI must not be stored")
			default:
				t.Fatalf("unexpected registration status %d for %q", resp.StatusCode, pattern)
			}
		})
	}

	// Also seed the literal patterns directly if registration refused them, so the matcher's own
	// refusal is always exercised on the wire.
	stored := readRedirectURIs(t, accessToken, client.ID)
	for _, pattern := range patterns {
		found := false
		for _, u := range stored {
			if u == pattern {
				found = true
				break
			}
		}
		if !found {
			require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{
				ClientID: client.ID,
				URI:      pattern,
			}))
		}
	}

	const notRegisteredMsg = "Invalid redirect_uri parameter. The application does not have this redirect URI registered."
	for _, candidate := range []string{
		"https://app.example.com/callback",
		"https://sub.example.com/callback",
		"https://app.example.com/other",
	} {
		t.Run("refuses "+candidate, func(t *testing.T) {
			q := url.Values{
				"client_id":             {client.ClientIdentifier},
				"redirect_uri":          {candidate},
				"response_type":         {"code"},
				"code_challenge_method": {"S256"},
				"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
				"scope":                 {"openid"},
				"state":                 {fake.LetterN(8)},
			}
			resp, err := createHTTPClient(t).Get(appConfig.AuthServer.BaseURL + "/auth/authorize/?" + q.Encode())
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Empty(t, resp.Header.Get("Location"), "a wildcard match must never produce a Location redirect")

			doc, err := goquery.NewDocumentFromReader(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, notRegisteredMsg, doc.Find("p#errorMsg").Text())
		})
	}
}

func TestAuthorize_ValidateClientAndRedirectURI_ClientDoesNotHaveRedirectURI(t *testing.T) {
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier + "&redirect_uri=" + fake.URL()

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	errorMsg := doc.Find("p#errorMsg").Text()
	assert.Equal(t, "Invalid redirect_uri parameter. The application does not have this redirect URI registered.", errorMsg)
}

// TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsNotAbsolute owns the RFC 6749
// section 4.1.2.1 pin for the absolute-URI gate: "If the request fails due to a missing,
// invalid, or mismatching redirection URI [...] the authorization server SHOULD inform the
// resource owner of the error and MUST NOT automatically redirect the user-agent to the
// invalid redirection URI."
//
// The URI is REGISTERED on the client and then requested, which is what makes this case
// about the gate rather than about the matcher: with the gate removed the value matches its
// own registration exactly, validation succeeds, and the ceremony goes on to emit it as a
// protocol-relative Location that hands the authorization code to evil.example.
//
// Asserting the absence of a Location header is the reason this lives at the integration
// tier rather than in the validator's unit table. createHTTPClient sets CheckRedirect to
// http.ErrUseLastResponse, so a 302 would be observed here rather than followed, and no
// request to evil.example is ever attempted by the test itself (#122).
func TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsNotAbsolute(t *testing.T) {
	const nonAbsoluteURI = "//evil.example/cb"

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	err = database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: nonAbsoluteURI})
	if err != nil {
		t.Fatal(err)
	}

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(nonAbsoluteURI)

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, resp.Header.Get("Location"), "the authorization server must not redirect to an invalid redirection URI")

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	errorMsg := doc.Find("p#errorMsg").Text()
	assert.Equal(t, "Invalid redirect_uri parameter. The redirect URI must be an absolute URI: a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host.", errorMsg)
}

// The seven assertions above are the regression guard for the English catalog: since #213 the
// refusal page reads its title and its message out of the catalog rather than out of Go literals,
// and those seven prove the sentences survived the move byte for byte.
//
// This is the other half, and it is deliberately one condition rather than seven. Catalog parity
// across locales is proved once by TestCatalog_ParityEnPtBR, and falling back to English on an
// unknown locale is proved once by TestT_UnknownLocaleFallsBackToEnglish, both in src/core/i18n.
// What neither can prove is that the request's ui_locales reaches THIS page, which is the whole
// defect: the page was wired to render whatever it was handed and was handed an English literal.
// Seven Portuguese assertions would be the parity test again, in a slower tier, and would couple
// this file to seven translations.
//
// Both the title and the message are asserted. They fail independently: the title regresses if the
// Go literal comes back, and the message regresses if the handler renders EnglishFallback() instead
// of Localize(), which no English assertion in this file can see.
func TestAuthorize_ValidateClientAndRedirectURI_RendersInTheRequestedLocale(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=does_not_exist&ui_locales=pt-BR"

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	title := strings.TrimSpace(doc.Find("h1").First().Text())
	assert.Equal(t, "Não foi possível autorizar", title,
		"the refusal page title did not render in pt-BR; ui_locales did not reach it")
	assert.NotEqual(t, "Unable to authorize", title,
		"the refusal page title is still the English literal")

	errorMsg := doc.Find("p#errorMsg").Text()
	assert.Equal(t, "Parâmetro client_id inválido. O aplicativo não existe.", errorMsg,
		"the refusal page message did not render in pt-BR; the handler is rendering the English fallback rather than the request locale")
}

// TestAuthorize_ValidateClientAndRedirectURI_StoredPlainHTTPIsRefused pins RFC 9700 section 2.6
// at the authorization endpoint: authorization responses "MUST NOT be transmitted over unencrypted
// network connections". A redirect URI that is plain http off the loopback interface, stored before
// intake began refusing the shape (#575), is refused on the "Unable to authorize" page, and nothing
// is sent to it: no Location, so neither a code nor an error reaches the client (#590). The row is
// inserted directly, since no intake accepts one. It is a complete, valid request otherwise, so the
// refusal is the redirect URI's alone.
func TestAuthorize_ValidateClientAndRedirectURI_StoredPlainHTTPIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name         string
		stored       string
		responseType string
	}{
		{"the authorization code flow", "http://app.example.com/callback", "code"},
		{"an uppercase scheme", "HTTP://app.example.com/callback", "code"},
		{"the implicit flow", "http://app.example.com/callback", "id_token token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			implicitAllowed := true
			client := &record.Client{
				ClientIdentifier:         "test-client-" + fake.LetterN(8),
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				ImplicitGrantEnabled:     &implicitAllowed,
				DefaultACRLevel:          record.ACRLevel1,
			}
			require.NoError(t, database.CreateClient(context.Background(), nil, client))
			require.NoError(t, database.CreateRedirectURI(context.Background(), nil,
				&record.RedirectURI{ClientID: client.ID, URI: tc.stored}))

			destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
				"&redirect_uri=" + url.QueryEscape(tc.stored) +
				"&response_type=" + url.QueryEscape(tc.responseType) +
				"&code_challenge_method=S256" +
				"&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier) +
				"&scope=openid" +
				"&state=" + fake.LetterN(8) +
				"&nonce=" + fake.LetterN(8)

			httpClient := createHTTPClient(t)
			resp, err := httpClient.Get(destURL)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Empty(t, resp.Header.Get("Location"), "nothing may be sent to a plain-http redirect URI off loopback")

			doc, err := goquery.NewDocumentFromReader(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, "Unable to authorize", strings.TrimSpace(doc.Find("h1").First().Text()))
			assert.Equal(t, "Invalid redirect_uri parameter. The redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).",
				doc.Find("p#errorMsg").Text())
		})
	}
}

// TestAuthorize_ValidateClientAndRedirectURI_StoredLoopbackHTTPStillReceivesTheCode is the other
// side of that refusal: RFC 8252 section 7.3's loopback exception. A plain-http redirect URI on
// localhost or [::1] runs the whole ceremony and the code arrives at it, so a refusal page, an error
// page or a deferred error would each stop it short of /auth/issue (#590). The port flexibility
// on 127.0.0.1 is TestToken_AuthCode_LoopbackEphemeralPort's.
func TestAuthorize_ValidateClientAndRedirectURI_StoredLoopbackHTTPStillReceivesTheCode(t *testing.T) {
	for _, stored := range []string{"http://localhost:7777/callback", "http://[::1]/callback"} {
		t.Run(stored, func(t *testing.T) {
			client := &record.Client{
				ClientIdentifier:         "test-client-" + fake.LetterN(8),
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				DefaultACRLevel:          record.ACRLevel1,
			}
			require.NoError(t, database.CreateClient(context.Background(), nil, client))
			require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: stored}))

			password := fake.Password(8)
			passwordHashed := hashTestPassword(t, password)
			user := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), PasswordHash: passwordHashed}
			require.NoError(t, database.CreateUser(context.Background(), nil, user))

			requestState := fake.LetterN(8)
			destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
				"&redirect_uri=" + url.QueryEscape(stored) +
				"&response_type=code" +
				"&code_challenge_method=S256" +
				"&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier) +
				"&scope=openid" +
				"&state=" + requestState +
				"&nonce=" + fake.LetterN(8)

			httpClient := createHTTPClient(t)
			resp, err := httpClient.Get(destURL)
			require.NoError(t, err)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation := assertRedirect(t, resp, "/auth/level1")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/pwd")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, user.Email, password)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/completed")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/issue")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			require.Equal(t, http.StatusFound, resp.StatusCode)
			location, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, stored, location.Scheme+"://"+location.Host+location.Path,
				"the code goes to the stored loopback http redirect URI")
			code, stateVal := getCodeAndStateFromURL(t, resp)
			assert.NotEmpty(t, code)
			assert.Equal(t, requestState, stateVal)
		})
	}
}
