package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/server"
	"github.com/leodip/goiabada/authserver/internal/sessionbackend"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// httpsAuthServerFixture runs the real auth server middleware chain and route table over real TLS
// (httptest.NewTLSServer) backed by the integration tier's real database and server-side session
// store (#1172 decision 1). It lets integration tests exercise Secure cookies, __Host- cookies,
// HSTS, real CSRF checks, and real token signature verification with either ClosedGate (normal
// build behavior) or EnabledGate (isolated remembered-browser journeys).
type httpsAuthServerFixture struct {
	t            *testing.T
	server       *httptest.Server
	baseURL      string
	sessionStore *sessionstore.ConditionalStore
	tokenParser  *signingkeys.TokenParser
}

func newHTTPSAuthServerFixture(t *testing.T, gate rememberbrowser.Gate) *httpsAuthServerFixture {
	t.Helper()

	ts := httptest.NewUnstartedServer(nil)
	baseURL := "https://" + ts.Listener.Addr().String()

	cfg := *appConfig
	cfg.AuthServer.BaseURL = baseURL
	cfg.AuthServer.InternalBaseURL = ""
	cfg.AuthServer.TrustProxyHeaders = false
	cfg.AuthServer.LogHTTPRequests = false
	cfg.AuthServer.LogSQL = false
	cfg.AuthServer.MetricsEnabled = false
	require.True(t, cfg.AuthServer.IsCookieSecure(), "HTTPS integration fixture must have IsCookieSecure() == true")

	currentKeys, previousKeys, err := cfg.AuthServer.SessionKeys()
	require.NoError(t, err)

	backend := sessionbackend.NewAuthServerBackend(database)
	baseStore, err := sessionstore.NewServerSideStore(
		backend,
		sessionkeys.SessionIdentifier,
		cfg.AuthServer.IsCookieSecure(),
		sessionstore.PersistentCookie(sessionbackend.NewKeepSignedIn(database)).
			WithMaxLifetime(sessionbackend.NewMaxLifetime(database)),
		currentKeys,
		previousKeys,
	)
	require.NoError(t, err)
	condStore, err := sessionstore.NewConditionalStore(baseStore, backend)
	require.NoError(t, err)

	proofChecker, err := dpop.NewChecker(baseURL)
	require.NoError(t, err)
	var prevAuthKey []byte
	if previousKeys != nil {
		prevAuthKey = previousKeys.AuthenticationKey
	}
	tokenProofs := handlers.TokenProofs{
		Checker: proofChecker,
		Nonces:  dpop.NewNonces(currentKeys.AuthenticationKey, prevAuthKey),
		Replays: database,
	}

	var (
		handler            http.Handler
		stopBackgroundWork func() bool
	)
	func() {
		// Server construction clones http.DefaultTransport.(*http.Transport) for its Turnstile and
		// back-channel clients; temporarily unwrap the SQLite process-gate wrapper during this
		// synchronous setup call so the in-process server clones the real *http.Transport.
		if wrapped, ok := http.DefaultTransport.(integrationGateRoundTripper); ok {
			http.DefaultTransport = wrapped.base
			defer func() { http.DefaultTransport = wrapped }()
		}
		handler, stopBackgroundWork = server.NewTestHandler(database, condStore, dataCipher, &cfg, tokenProofs, gate)
	}()
	ts.Config.Handler = handler
	ts.StartTLS()
	require.Equal(t, baseURL, ts.URL)

	t.Cleanup(func() {
		ts.Close()
		assert.True(t, stopBackgroundWork(), "isolated HTTPS auth server background work must drain cleanly")
	})

	return &httpsAuthServerFixture{
		t:            t,
		server:       ts,
		baseURL:      baseURL,
		sessionStore: condStore,
		tokenParser:  signingkeys.NewTokenParser(database),
	}
}

// newBrowser creates a real TLS HTTP client with a real cookie jar trusting the fixture's TLS
// certificate and disabling automatic redirects so tests inspect every ceremony hop and cookie.
// Its transport intentionally omits sqliteProcessGate's RLock because the in-process server writes
// to database directly.
func (f *httpsAuthServerFixture) newBrowser() *http.Client {
	f.t.Helper()

	jar, err := cookiejar.New(nil)
	require.NoError(f.t, err)

	baseTransport, ok := f.server.Client().Transport.(*http.Transport)
	require.True(f.t, ok)
	transport := baseTransport.Clone()
	f.t.Cleanup(transport.CloseIdleConnections)

	return &http.Client{
		Jar:       jar,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (f *httpsAuthServerFixture) authorizeURL(client *record.Client, redirectURI string, scope string,
	codeChallenge string, state string, nonce string) string {
	return f.authorizeURLWithExtra(client, redirectURI, scope, codeChallenge, state, nonce, nil)
}

func (f *httpsAuthServerFixture) authorizeURLWithExtra(client *record.Client, redirectURI string, scope string,
	codeChallenge string, state string, nonce string, extra url.Values) string {
	params := url.Values{
		"client_id":             {client.ClientIdentifier},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {codeChallenge},
		"scope":                 {scope},
		"state":                 {state},
		"nonce":                 {nonce},
	}
	for k, vals := range extra {
		params[k] = append([]string(nil), vals...)
	}
	return f.baseURL + "/auth/authorize?" + params.Encode()
}

// consoleClient returns the seeded admin-console-client, its decrypted secret, and its registered
// callback redirect URI for HTTPS integration flows that exercise Admin and console-only Account
// endpoints with real remembered-browser grants.
func (f *httpsAuthServerFixture) consoleClient() (*record.Client, string, string) {
	f.t.Helper()
	console, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(f.t, err)
	require.NotNil(f.t, console)
	require.True(f.t, console.AllowRememberedBrowser, "seeded admin console client must allow remembered browsers")
	secret, err := dataCipher.Decrypt(console.ClientSecretEncrypted)
	require.NoError(f.t, err)
	return console, secret, appConfig.AdminConsole.BaseURL + "/auth/callback"
}

// startStepUpToOTP initiates a prompt=login acr_values=urn:goiabada:level2_optional authorization
// on browser, submits user's password, and stops on GET /auth/otp returning the rendered OTP page,
// its URL, the PKCE verifier, and state.
func (f *httpsAuthServerFixture) startStepUpToOTP(browser *http.Client, client *record.Client,
	redirectURI, scope string, user *record.User, password string) (otpPage *http.Response, otpLoc, codeVerifier, state string) {
	f.t.Helper()

	codeVerifier = testCodeVerifier + "-stepup-" + fake.LetterN(10)
	state = fake.LetterN(10)
	authURL := f.authorizeURLWithExtra(
		client, redirectURI, scope, oauth.GeneratePKCECodeChallenge(codeVerifier), state, fake.LetterN(10),
		url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})
	authResp := f.loadPageRaw(browser, authURL)
	level1Loc := assertRedirect(f.t, authResp, "/auth/level1")
	_ = authResp.Body.Close()

	resp := f.loadPage(browser, level1Loc)
	pwdLoc := assertRedirect(f.t, resp, "/auth/pwd")
	_ = resp.Body.Close()

	pwdPage := f.loadPage(browser, pwdLoc)
	require.Equal(f.t, http.StatusOK, pwdPage.StatusCode)
	resp = f.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
	_ = pwdPage.Body.Close()

	level1DoneLoc := assertRedirect(f.t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = f.loadPage(browser, level1DoneLoc)
	level2Loc := assertRedirect(f.t, resp, "/auth/level2")
	_ = resp.Body.Close()
	resp = f.loadPage(browser, level2Loc)
	otpLoc = assertRedirect(f.t, resp, "/auth/otp")
	_ = resp.Body.Close()

	otpPage = f.loadPageRaw(browser, otpLoc)
	require.Equal(f.t, http.StatusOK, otpPage.StatusCode)
	return otpPage, otpLoc, codeVerifier, state
}

// openRecoveryCodeForm follows the OTP form's "Use a recovery code instead" link over the isolated
// HTTPS fixture and returns the rendered recovery-code form. codePage is closed.
func (f *httpsAuthServerFixture) openRecoveryCodeForm(browser *http.Client, codePage *http.Response) *http.Response {
	f.t.Helper()

	body := readBodyString(f.t, codePage)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(f.t, err)
	require.Equal(f.t, 1, doc.Find(`input[name="otp"]`).Length(), "expected OTP form")
	assert.Zero(f.t, doc.Find(`input[type="checkbox"][name="rememberBrowser"]`).Length(),
		"step-up OTP form must never offer rememberBrowser")
	link := doc.Find(`a[href*="form=recovery-code"]`)
	require.Equal(f.t, 1, link.Length(), "OTP form must link to the recovery-code form")
	href, _ := link.Attr("href")

	form := f.loadPageRaw(browser, f.baseURL+href)
	require.Equal(f.t, http.StatusOK, form.StatusCode)
	return form
}

// submitRecoveryCode posts recoveryCode from formPage to otpURL over HTTPS with matching Origin
// and Referer headers and verifies that no rememberBrowser checkbox is offered on recovery.
func (f *httpsAuthServerFixture) submitRecoveryCode(browser *http.Client, otpURL string,
	formPage *http.Response, recoveryCode string) *http.Response {
	f.t.Helper()

	body := readBodyString(f.t, formPage)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(f.t, err)
	require.Equal(f.t, 1, doc.Find(`input[name="recoveryCode"]`).Length(), "expected recovery-code form")
	assert.Zero(f.t, doc.Find(`input[type="checkbox"][name="rememberBrowser"]`).Length(),
		"recovery-code form must never offer rememberBrowser")
	ceremonyID := doc.Find(`input[name="ceremonyId"]`).AttrOr("value", "")
	require.NotEmpty(f.t, ceremonyID)

	return f.postForm(browser, otpURL, url.Values{
		"recoveryCode": {recoveryCode},
		"ceremonyId":   {ceremonyID},
	})
}

// finishCeremonyFromOTPPost follows an accepted /auth/otp POST redirect through /auth/completed
// (and /auth/keep-signed-in or /auth/consent if shown) to /auth/issue, verifies state, and
// exchanges the authorization code for tokens.
func (f *httpsAuthServerFixture) finishCeremonyFromOTPPost(browser *http.Client, client *record.Client,
	clientSecret, redirectURI string, otpPostResp *http.Response, codeVerifier, wantState string) map[string]interface{} {
	f.t.Helper()

	completedLoc := assertRedirect(f.t, otpPostResp, "/auth/completed")
	_ = otpPostResp.Body.Close()
	resp := f.loadPage(browser, completedLoc)

	var issueLoc string
	if resp.StatusCode == http.StatusFound && urlPath(f.t, resp.Header.Get("Location")) == "/auth/consent" {
		consentLoc := assertRedirect(f.t, resp, "/auth/consent")
		_ = resp.Body.Close()
		consentPage := f.loadPageRaw(browser, consentLoc)
		require.Equal(f.t, http.StatusOK, consentPage.StatusCode)
		consentResp := f.submitConsentAll(browser, consentLoc, consentPage)
		_ = consentPage.Body.Close()
		issueLoc = assertRedirect(f.t, consentResp, "/auth/issue")
		_ = consentResp.Body.Close()
	} else {
		issueLoc = assertRedirect(f.t, resp, "/auth/issue")
		_ = resp.Body.Close()
	}

	issueResp := f.loadPageRaw(browser, issueLoc)
	codeVal, returnedState := getCodeAndStateFromURL(f.t, issueResp)
	_ = issueResp.Body.Close()
	if wantState != "" {
		assert.Equal(f.t, wantState, returnedState)
	}
	return f.exchangeCode(browser, client.ClientIdentifier, clientSecret, codeVal, redirectURI, codeVerifier)
}

func (f *httpsAuthServerFixture) loadPageRaw(browser *http.Client, targetURL string) *http.Response {
	f.t.Helper()
	return loadPageRaw(f.t, browser, targetURL)
}

func (f *httpsAuthServerFixture) loadPage(browser *http.Client, targetURL string) *http.Response {
	f.t.Helper()
	resp := f.loadPageRaw(browser, targetURL)
	if parsed, err := url.Parse(targetURL); err == nil && parsed.Path == "/auth/completed" {
		return f.completeKeepSignedInNoIfAsked(browser, resp)
	}
	return resp
}

func (f *httpsAuthServerFixture) completeKeepSignedInNoIfAsked(browser *http.Client, completedResp *http.Response) *http.Response {
	f.t.Helper()
	if completedResp.StatusCode != http.StatusFound {
		return completedResp
	}
	loc, err := url.Parse(completedResp.Header.Get("Location"))
	if err != nil || loc.Path != "/auth/keep-signed-in" {
		return completedResp
	}

	keepLoc := assertRedirect(f.t, completedResp, "/auth/keep-signed-in")
	_ = completedResp.Body.Close()

	keepPage := f.loadPageRaw(browser, keepLoc)
	require.Equal(f.t, http.StatusOK, keepPage.StatusCode, "GET /auth/keep-signed-in must return 200")
	postResp := f.submitKeepSignedIn(browser, keepLoc, keepPage, "no")
	_ = keepPage.Body.Close()

	completedLoc := assertRedirect(f.t, postResp, "/auth/completed")
	_ = postResp.Body.Close()

	return f.loadPageRaw(browser, completedLoc)
}

func (f *httpsAuthServerFixture) postForm(browser *http.Client, destURL string, formData url.Values) *http.Response {
	f.t.Helper()
	req, err := http.NewRequest(http.MethodPost, destURL, strings.NewReader(formData.Encode()))
	require.NoError(f.t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", destURL)
	req.Header.Set("Origin", f.baseURL)

	resp, err := browser.Do(req)
	require.NoError(f.t, err)
	return resp
}

func (f *httpsAuthServerFixture) submitPassword(browser *http.Client, destURL string, pwdPage *http.Response,
	email string, password string) *http.Response {
	f.t.Helper()
	return f.postForm(browser, destURL, url.Values{
		"email":      {email},
		"password":   {password},
		"ceremonyId": {getCeremonyIDFromPage(f.t, pwdPage)},
	})
}

func (f *httpsAuthServerFixture) submitOTP(browser *http.Client, destURL string, otpPage *http.Response,
	code string, extra url.Values) *http.Response {
	f.t.Helper()
	formData := url.Values{
		"otp":        {code},
		"ceremonyId": {getCeremonyIDFromPage(f.t, otpPage)},
	}
	for k, vals := range extra {
		formData[k] = append([]string(nil), vals...)
	}
	return f.postForm(browser, destURL, formData)
}

func (f *httpsAuthServerFixture) submitKeepSignedIn(browser *http.Client, destURL string, page *http.Response,
	answer string) *http.Response {
	f.t.Helper()
	formData := url.Values{
		"ceremonyId": {getCeremonyIDFromPage(f.t, page)},
	}
	if answer != "" {
		formData.Set("answer", answer)
	}
	return f.postForm(browser, destURL, formData)
}

func (f *httpsAuthServerFixture) exchangeCode(browser *http.Client, clientID, clientSecret, code, redirectURI,
	codeVerifier string) map[string]interface{} {
	f.t.Helper()
	return doPostToTokenEndpoint(f.t, browser, f.baseURL+"/auth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}, func(req *http.Request) {
		req.Header.Set("Origin", f.baseURL)
	})
}

// apiRequest sends an authenticated JSON/empty API request over real TLS to the isolated HTTPS
// auth server using client, tagging it with a unique X-Request-Id for audit correlation.
func (f *httpsAuthServerFixture) apiRequest(client *http.Client, method, path, accessToken string, body any) (*http.Response, string) {
	f.t.Helper()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(f.t, err)
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequest(method, f.baseURL+path, reader)
	require.NoError(f.t, err)
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	requestID := "rb-https-" + fake.LetterN(16)
	req.Header.Set("X-Request-Id", requestID)

	resp, err := client.Do(req)
	require.NoError(f.t, err)
	return resp, requestID
}

// createAdminToken creates an isolated confidential client_credentials client holding the named
// authserver permission and exchanges its credentials over the isolated HTTPS token endpoint.
func (f *httpsAuthServerFixture) createAdminToken(permissionIdentifier string) (string, *record.Client) {
	f.t.Helper()

	ctx := context.Background()
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(f.t, err)

	client := &record.Client{
		ClientIdentifier:         "rb-admin-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(f.t, database.CreateClient(ctx, nil, client))
	f.t.Cleanup(func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	})

	permID := authServerPermissionID(f.t, permissionIdentifier)
	require.NoError(f.t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permID,
	}))

	scope := builtin.AuthServerResourceIdentifier + ":" + permissionIdentifier
	tokens := doPostToTokenEndpoint(f.t, f.newBrowser(), f.baseURL+"/auth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {scope},
	}, func(req *http.Request) {
		req.Header.Set("Origin", f.baseURL)
	})
	accessToken, ok := tokens["access_token"].(string)
	require.True(f.t, ok, "client_credentials token response must include access_token: %v", tokens)
	require.NotEmpty(f.t, accessToken)
	return accessToken, client
}

// auditDetailsByRequestID reads persisted database audit rows for event and requestID and decodes
// each row's JSON details object.
func auditDetailsByRequestID(t *testing.T, event, requestID string) []map[string]any {
	t.Helper()
	logs, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 20, record.AuditLogFilter{
		AuditEvent: event,
		RequestID:  requestID,
	})
	require.NoError(t, err)
	rows := make([]map[string]any, 0, len(logs))
	for _, entry := range logs {
		var details map[string]any
		require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
		rows = append(rows, details)
	}
	return rows
}

// verifyToken verifies the RS256 signature and expiration of an issued JWT against the real
// signing keys in database.
func (f *httpsAuthServerFixture) verifyToken(rawToken string) *oauth.JWTToken {
	f.t.Helper()
	parsed, err := f.tokenParser.DecodeAndValidateTokenString(context.Background(), rawToken, true)
	require.NoError(f.t, err, "issued token must verify against stored signing keys")
	require.NotNil(f.t, parsed)
	return parsed
}

// loadStoredCeremony reads the real persisted AuthContext for the ceremony named in location from
// the fixture's server-side session store using the browser's current HTTPS cookie jar.
func (f *httpsAuthServerFixture) loadStoredCeremony(browser *http.Client, location string) *ceremony.AuthContext {
	f.t.Helper()
	return loadStoredCeremonyForStore(f.t, f.sessionStore, f.baseURL, browser, location)
}

func loadStoredCeremonyForStore(t *testing.T, store *sessionstore.ConditionalStore, baseURL string,
	browser *http.Client, location string) *ceremony.AuthContext {
	t.Helper()

	parsedLoc, err := url.Parse(location)
	require.NoError(t, err)
	ceremonyID := parsedLoc.Query().Get(ceremony.QueryParameter)
	require.NotEmpty(t, ceremonyID, "location %q must carry a ceremony query parameter", location)

	parsedBase, err := url.Parse(baseURL)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, baseURL+"/auth/level1", nil)
	for _, cookie := range browser.Jar.Cookies(parsedBase) {
		req.AddCookie(cookie)
	}

	ceremonyStore := ceremony.NewStore(store, sessionkeys.AuthServerSessionName)
	ac, err := ceremonyStore.HeldAuthContext(req, ceremonyID)
	require.NoError(t, err)
	require.NotNil(t, ac)
	return ac
}

// createIsolatedOptionalClient creates an isolated confidential authorization-code client at
// level2_optional with its own registered https redirect URI and cleanup.
func createIsolatedOptionalClient(t *testing.T, allowRemembered bool) (*record.Client, string, *record.RedirectURI) {
	t.Helper()

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "rb-client-" + fake.LetterN(8),
		ClientSecretEncrypted:    clientSecretEncrypted,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   allowRemembered,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      "https://" + strings.ToLower(fake.LetterN(10)) + ".example.com/callback",
	}
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, redirectURI))
	return client, clientSecret, redirectURI
}

// createIsolatedOTPEnrolledUser creates an isolated enabled user with a hashed password and an
// already enrolled TOTP authenticator.
func createIsolatedOTPEnrolledUser(t *testing.T) (*record.User, string, string) {
	t.Helper()

	password := fake.Password(12)
	email := fake.Email()
	otpSecret := newOTPSecretForTest(t, email)

	user := &record.User{
		Subject:            fake.UUID(),
		Enabled:            true,
		Email:              email,
		PasswordHash:       hashTestPassword(t, password),
		OTPSecretEncrypted: encryptOTPSecretForTest(t, otpSecret),
		OTPEnabled:         true,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	return user, password, otpSecret
}

func cookiesByName(jar http.CookieJar, rawURL string, name string) []*http.Cookie {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var matched []*http.Cookie
	for _, c := range jar.Cookies(parsed) {
		if c.Name == name {
			matched = append(matched, c)
		}
	}
	return matched
}
