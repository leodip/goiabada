package integration

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registeredQueryRedirectURI is a redirect URI registered with a query component of its own, which
// RFC 6749 section 3.1.2 expressly permits: the endpoint URI "MAY include an
// "application/x-www-form-urlencoded" formatted query component, which MUST be retained when adding
// additional query parameters".
//
// Its two fields do different jobs. "state=fixed" is a field the server is about to answer with, so
// it must be replaced rather than joined by a second one; before #146 the emitters called
// url.Values.Add and the client received both, with url.Values.Get returning the registered "fixed"
// as the CSRF token it was supposed to compare against. "lang=en" is a field the server never
// writes, so it must arrive exactly as registered.
const registeredQueryRedirectURI = "https://app.example.com/callback?state=fixed&lang=en"

// registeredQueryState is the state the client actually sends. Every character here has to survive
// the request parse, the auth context in the session cookie, the codes row and the escape on the way
// out: the space and the "+" because url.QueryEscape maps them onto each other, and "/" and "=" so
// that a base64 CSRF token, which is what RFC 9700 section 4.7.1 describes clients putting here,
// round-trips byte for byte. RFC 6749 section 4.1.2 requires "the exact value received from the
// client".
const registeredQueryState = "csrf a+b/c="

// registeredQueryStateEscaped is registeredQueryState as it must appear on the wire.
const registeredQueryStateEscaped = "csrf+a%2Bb%2Fc%3D"

// TestAuthorize_RegisteredQuery_SuccessRedirectCarriesOneState drives a whole authorization to the
// code redirect against a client whose registered redirect URI already carries a "state", and
// compares the emitted Location as a string.
//
// The unit tests around writeResponseParams hand-build a record.Code, so they assume a
// query-bearing redirect URI can be registered and then matched back by
// ValidateClientAndRedirectURI at all. This is the only tier that shows it (#146, decision 9).
func TestAuthorize_RegisteredQuery_SuccessRedirectCarriesOneState(t *testing.T) {
	client, user, password := newRegisteredQueryClient(t)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(registeredQueryRedirectURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=" + url.QueryEscape(registeredQueryState) +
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
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusFound, resp.StatusCode)
	location := resp.Header.Get("Location")

	// The code is read out of the response because only the server knows it. state is never read
	// this way: url.Values.Get returns the first of two, which is the registered value, so a
	// parsed read of the field under test would pass against the defect this case exists to catch.
	issued, err := url.Parse(location)
	require.NoError(t, err)
	code := issued.Query().Get("code")
	require.Len(t, code, 128)

	assert.Len(t, issued.Query()["state"], 1, "exactly one state must reach the client, got %q", location)
	assert.Equal(t,
		fmt.Sprintf("https://app.example.com/callback?lang=en&code=%s&state=%s", code, registeredQueryStateEscaped)+issParam(t),
		location)
}

// TestAuthorize_RegisteredQuery_ErrorRedirectCarriesOneState is the same assertion on the error
// redirect, which is the one #146 was reported against.
//
// prompt=none with no session is the cheapest of the sixteen error redirects:
// authflow.SilentAuthentication answers login_required on its first check, so there is no ceremony to
// walk and nothing about the error's cause is under test here, only the shape of the URI it is
// delivered in.
func TestAuthorize_RegisteredQuery_ErrorRedirectCarriesOneState(t *testing.T) {
	client, _, _ := newRegisteredQueryClient(t)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(registeredQueryRedirectURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=" + url.QueryEscape(registeredQueryState) +
		"&nonce=" + fake.LetterN(8) +
		"&prompt=none"

	// A fresh cookie jar, so this request carries no session and the silent authentication cannot
	// succeed.
	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusFound, resp.StatusCode)
	location := resp.Header.Get("Location")

	refused, err := url.Parse(location)
	require.NoError(t, err)

	assert.Len(t, refused.Query()["state"], 1, "exactly one state must reach the client, got %q", location)
	assert.Equal(t,
		"https://app.example.com/callback?lang=en&error=login_required"+
			"&error_description=User+authentication+is+required"+
			"&state="+registeredQueryStateEscaped+issParam(t),
		location)
}

// newRegisteredQueryClient creates a client whose only registered redirect URI carries a query, plus
// a user able to complete a level1 ceremony for it. It lives here rather than in
// fixture_helpers_test.go because this file is its only reader.
func newRegisteredQueryClient(t *testing.T) (*record.Client, *record.User, string) {
	client := &record.Client{
		ClientIdentifier:         "registered-query-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel1,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	err = database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{
		ClientID: client.ID,
		URI:      registeredQueryRedirectURI,
	})
	require.NoError(t, err)

	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	err = database.CreateUser(context.Background(), nil, user)
	require.NoError(t, err)

	return client, user, password
}

// RFC 6749 sections 3.1 and 4.1.2: a granted authorization request comes back with the code in the
// query (no fragment) and the state echoed byte for byte (including characters URLs treat specially),
// and omits the state parameter entirely when none or an empty value was sent.
func TestAuthorize_CodeResponse_StateEchoedExactlyAndOmittedWhenAbsent(t *testing.T) {
	browser, client, redirectURI, _ := createSessionWithACRLevel1(t)
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)
	client.ClientSecretEncrypted = clientSecretEncrypted
	require.NoError(t, database.UpdateClient(context.Background(), nil, client))

	issueCode := func(t *testing.T, rawQuery string) *url.URL {
		t.Helper()
		resp, err := browser.Get(appConfig.AuthServer.BaseURL + "/auth/authorize/?" + rawQuery)
		require.NoError(t, err)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
		resp = loadPage(t, browser, redirectLocation)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		redirectLocation = assertRedirect(t, resp, "/auth/completed")
		resp = loadPage(t, browser, redirectLocation)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		redirectLocation = assertRedirect(t, resp, "/auth/issue")
		resp = loadPage(t, browser, redirectLocation)
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusFound, resp.StatusCode)
		issued, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, redirectURI.URI, issued.Scheme+"://"+issued.Host+issued.Path)
		assert.Empty(t, issued.Fragment, "nothing in the fragment for response_type=code")
		return issued
	}

	baseParams := func() url.Values {
		return url.Values{
			"client_id":             {client.ClientIdentifier},
			"redirect_uri":          {redirectURI.URI},
			"response_type":         {"code"},
			"code_challenge_method": {"S256"},
			"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
			"scope":                 {"openid"},
		}
	}

	t.Run("every URL-special character survives untouched and the code redeems", func(t *testing.T) {
		const state = `a b+c&d=e%f#g"h\i~j/k?l`
		params := baseParams()
		params.Set("state", state)

		issued := issueCode(t, params.Encode())

		assert.Equal(t, []string{state}, issued.Query()["state"])
		code := issued.Query().Get("code")
		require.NotEmpty(t, code)
		for i := 0; i < len(code); i++ {
			assert.True(t, code[i] >= 0x20 && code[i] <= 0x7E, "code byte %d (%q) must be VSCHAR", i, code[i])
		}

		status, body := postFormToTokenEndpoint(t, url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"code":          {code},
			"redirect_uri":  {redirectURI.URI},
			"code_verifier": {testCodeVerifier},
		})
		assert.Equal(t, http.StatusOK, status, "%v", body)
		assert.NotEmpty(t, body["access_token"])
	})

	t.Run("absent state returns no state parameter", func(t *testing.T) {
		issued := issueCode(t, baseParams().Encode())

		assert.NotEmpty(t, issued.Query().Get("code"))
		assert.NotContains(t, issued.Query(), "state")
	})

	t.Run("empty state parameter is treated as omitted", func(t *testing.T) {
		issued := issueCode(t, baseParams().Encode()+"&state=")

		assert.NotEmpty(t, issued.Query().Get("code"))
		assert.NotContains(t, issued.Query(), "state")
	})
}
