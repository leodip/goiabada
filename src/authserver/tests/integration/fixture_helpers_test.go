package integration

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func loadCodeFromDatabase(t *testing.T, codeVal string) *record.Code {
	codeHash := hashutil.HashString(codeVal)
	code, err := database.GetCodeByCodeHash(context.Background(), nil, codeHash, false)
	if err != nil {
		t.Fatal(err)
	}

	err = database.CodeLoadClient(context.Background(), nil, code)
	if err != nil {
		t.Fatal(err)
	}

	err = database.CodeLoadUser(context.Background(), nil, code)
	if err != nil {
		t.Fatal(err)
	}

	return code
}

func createResource(t *testing.T) *record.Resource {
	resource := &record.Resource{
		ResourceIdentifier: "res-" + fake.LetterN(8),
	}
	err := database.CreateResource(context.Background(), nil, resource)
	if err != nil {
		t.Fatal(err)
	}
	return resource
}

func createResourceWithID(t *testing.T, resourceIdentifier string) *record.Resource {
	resource := &record.Resource{
		ResourceIdentifier: resourceIdentifier,
	}
	err := database.CreateResource(context.Background(), nil, resource)
	if err != nil {
		t.Fatal(err)
	}
	return resource
}

func createPermission(t *testing.T, resourceID int64) *record.Permission {
	permission := &record.Permission{
		PermissionIdentifier: "perm-" + fake.LetterN(8),
		ResourceID:           resourceID,
	}
	err := database.CreatePermission(context.Background(), nil, permission)
	if err != nil {
		t.Fatal(err)
	}
	return permission
}

func createPermissionWithID(t *testing.T, resourceID int64, permissionIdentifier string) *record.Permission {
	permission := &record.Permission{
		PermissionIdentifier: permissionIdentifier,
		ResourceID:           resourceID,
	}
	err := database.CreatePermission(context.Background(), nil, permission)
	if err != nil {
		t.Fatal(err)
	}
	return permission
}

func assignPermissionToUser(t *testing.T, userID int64, permissionID int64) {
	userPermission := &record.UserPermission{
		UserID:       userID,
		PermissionID: permissionID,
	}
	err := database.CreateUserPermission(context.Background(), nil, userPermission)
	if err != nil {
		t.Fatal(err)
	}
}

func createSessionWithACRLevel1(t *testing.T) (*http.Client, *record.Client, *record.RedirectURI, *record.User) {
	started := time.Now().UTC()
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel1,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}

	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	if err != nil {
		t.Fatal(err)
	}

	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}

	err = database.CreateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	requestCodeChallenge := randomCodeChallenge()
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)
	requestScope := "openid profile email"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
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

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)

	code := loadCodeFromDatabase(t, codeVal)

	assert.Equal(t, client.ClientIdentifier, code.Client.ClientIdentifier)
	assert.Equal(t, requestCodeChallenge, code.CodeChallenge.String)
	assert.Equal(t, "S256", code.CodeChallengeMethod.String)
	assert.Equal(t, requestScope, code.Scope)
	assert.Equal(t, requestState, code.State)
	assert.Equal(t, requestNonce, code.Nonce)
	assert.Equal(t, redirectURI.URI, code.RedirectURI)
	assert.Equal(t, user.ID, code.User.ID)
	assert.Equal(t, "query", code.ResponseMode)
	assertStampedSince(t, code.AuthenticatedAt, started)
	assert.Equal(t, record.ACRLevel1, code.ACRLevel)
	assert.Equal(t, oidc.AuthMethodPassword.String(), code.AuthMethods)
	assert.False(t, code.Used)

	return httpClient, client, redirectURI, user
}

func createSessionWithACRLevel2Optional(t *testing.T) (*http.Client, *record.Client, *record.RedirectURI, *record.User) {
	started := time.Now().UTC()
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Optional,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}

	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	if err != nil {
		t.Fatal(err)
	}

	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}

	err = database.CreateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	requestCodeChallenge := randomCodeChallenge()
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)
	requestScope := "openid profile email"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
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

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)

	code := loadCodeFromDatabase(t, codeVal)

	assert.Equal(t, client.ClientIdentifier, code.Client.ClientIdentifier)
	assert.Equal(t, requestCodeChallenge, code.CodeChallenge.String)
	assert.Equal(t, "S256", code.CodeChallengeMethod.String)
	assert.Equal(t, requestScope, code.Scope)
	assert.Equal(t, requestState, code.State)
	assert.Equal(t, requestNonce, code.Nonce)
	assert.Equal(t, redirectURI.URI, code.RedirectURI)
	assert.Equal(t, user.ID, code.User.ID)
	assert.Equal(t, "query", code.ResponseMode)
	assertStampedSince(t, code.AuthenticatedAt, started)
	assert.Equal(t, record.ACRLevel2Optional, code.ACRLevel)
	assert.Equal(t, oidc.AuthMethodPassword.String(), code.AuthMethods)
	assert.False(t, code.Used)

	return httpClient, client, redirectURI, user
}

func createSessionWithACRLevel2Mandatory(t *testing.T) (*http.Client, *record.Client, *record.RedirectURI, *record.User) {
	started := time.Now().UTC()
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Mandatory,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}

	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	if err != nil {
		t.Fatal(err)
	}

	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	userEmail := fake.Email()
	otpSecret := newOTPSecretForTest(t, userEmail)

	user := &record.User{
		Subject:            fake.UUID(),
		Enabled:            true,
		Email:              fake.Email(),
		PasswordHash:       passwordHashed,
		OTPSecretEncrypted: encryptOTPSecretForTest(t, otpSecret),
		OTPEnabled:         true,
	}

	err = database.CreateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	requestCodeChallenge := randomCodeChallenge()
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)
	requestScope := "openid profile email"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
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

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/otp")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	otpCode := otptest.Code(t, otpSecret, time.Now())
	resp = authenticateWithOTP(t, httpClient, redirectLocation, resp, otpCode)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)

	code := loadCodeFromDatabase(t, codeVal)

	assert.Equal(t, client.ClientIdentifier, code.Client.ClientIdentifier)
	assert.Equal(t, requestCodeChallenge, code.CodeChallenge.String)
	assert.Equal(t, "S256", code.CodeChallengeMethod.String)
	assert.Equal(t, requestScope, code.Scope)
	assert.Equal(t, requestState, code.State)
	assert.Equal(t, requestNonce, code.Nonce)
	assert.Equal(t, redirectURI.URI, code.RedirectURI)
	assert.Equal(t, user.ID, code.User.ID)
	assert.Equal(t, "query", code.ResponseMode)
	assertStampedSince(t, code.AuthenticatedAt, started)
	assert.Equal(t, record.ACRLevel2Mandatory, code.ACRLevel)
	assert.Equal(t, fmt.Sprintf("%s %s", oidc.AuthMethodPassword.String(), oidc.AuthMethodOTP.String()), code.AuthMethods)
	assert.False(t, code.Used)

	return httpClient, client, redirectURI, user
}

// hashTestPassword hashes a fixture user's password with bcrypt at bcrypt.MinCost
// (cost 4). The server reads the cost from the stored hash and verifies it with the
// same code as a production hash, saving the cost-10 work that otherwise dominates
// integration tests. Every hash the server itself writes (registration, password
// reset, password change, an administrator setting a password) stays at full cost.
// Integration tests use this helper rather than passwordhash.Hash for any user they
// write into the database; .golangci.yml's forbidigo rule enforces it in this package.
func hashTestPassword(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return string(hash)
}

// encryptOTPSecretForTest encrypts a TOTP secret with the server's AES key, so a
// test can persist a user whose OTP secret is stored the way production stores
// it (issue #82: encrypted at rest). Set the result on user.OTPSecretEncrypted,
// which is the only column a seed lives in since migration 000048 dropped
// users.otp_secret (#98), and keep the plaintext in a local for generating codes.
func encryptOTPSecretForTest(t *testing.T, plain string) []byte {
	enc, err := dataCipher.Encrypt(plain)
	assert.NoError(t, err)
	return enc
}

// authCodeOptions varies the client and the ceremony createAuthCode runs. Its ZERO VALUE is
// createAuthCode's original behaviour, a confidential client running a PKCE ceremony, so the
// existing call sites pass nothing and are unaffected (#245).
//
// noPKCE has a precondition the caller owns: the seeded Settings.PKCERequired is true, so a
// challenge-less ceremony is refused at /auth/authorize unless pkceRequired is also set to
// false. That is deliberate rather than inferred here, because the two together are exactly
// the misconfiguration the tests are about.
type authCodeOptions struct {
	isPublic     bool
	noPKCE       bool
	pkceRequired *bool
	// user and userPassword run the ceremony as an EXISTING user instead of a freshly created
	// one. Both are required together, because the ceremony goes through the real password form.
	// Their purpose is a fixture no single call can build: one user holding grants on two
	// different clients, which is what proves a client-scoped revocation leaves the user's other
	// clients alone (#245, D2).
	user         *record.User
	userPassword string
	// dpopJkt is the authorization request's dpop_jkt, which binds the code to that DPoP key (#42
	// decision 14), left out when empty.
	dpopJkt string
	// administrativeScopesAllowed enables the client's administrative-scopes allowance switch.
	administrativeScopesAllowed bool
}

func createAuthCode(t *testing.T, clientSecret string, scope string, opts ...authCodeOptions) (*http.Client, *record.Code) {

	var opt authCodeOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:            "test-client-" + fake.LetterN(8),
		Enabled:                     true,
		AuthorizationCodeEnabled:    true,
		IsPublic:                    opt.isPublic,
		ConsentRequired:             false,
		DefaultACRLevel:             record.ACRLevel2Optional,
		ClientSecretEncrypted:       clientSecretEncrypted,
		PKCERequired:                opt.pkceRequired,
		AdministrativeScopesAllowed: opt.administrativeScopesAllowed,
	}
	if opt.isPublic {
		// A public client holds no secret. Leaving the encrypted one on the row would be a
		// fixture that cannot occur in production, and the flip deletes it for that reason.
		client.ClientSecretEncrypted = nil
	}

	err = database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}

	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	if err != nil {
		t.Fatal(err)
	}

	password := opt.userPassword
	user := opt.user
	if user == nil {
		password = fake.Password(8)
		passwordHashed := hashTestPassword(t, password)

		user = &record.User{
			Subject:      fake.UUID(),
			Enabled:      true,
			Email:        fake.Email(),
			PasswordHash: passwordHashed,
		}

		createErr := database.CreateUser(context.Background(), nil, user)
		if createErr != nil {
			t.Fatal(createErr)
		}
	}

	codeVerifier := testCodeVerifier
	requestCodeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code"
	if !opt.noPKCE {
		destURL += "&code_challenge_method=S256" +
			"&code_challenge=" + requestCodeChallenge
	}
	destURL += "&scope=" + url.QueryEscape(scope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce
	if opt.dpopJkt != "" {
		destURL += "&dpop_jkt=" + url.QueryEscape(opt.dpopJkt)
	}

	// A cookie jar of its own, so each ceremony is a browser of its own: two for one user keep
	// two sessions (#564).
	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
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

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)

	code := loadCodeFromDatabase(t, codeVal)
	code.Code = codeVal
	return httpClient, code
}

// registerSignOutRedirectURI adds a fresh address to the client's sign-out redirect URIs and
// returns it. A sign-out returns only to an address on that list, never to one of the client's
// redirect URIs (#147 decision 1), so a test that signs out to an address registers it here.
func registerSignOutRedirectURI(t *testing.T, clientID int64) string {
	t.Helper()
	uri := "https://" + strings.ToLower(fake.LetterN(10)) + ".example.com/signed-out"
	require.NoError(t, database.CreatePostLogoutRedirectURI(context.Background(), nil,
		&record.PostLogoutRedirectURI{ClientID: clientID, URI: uri}))
	return uri
}

// createAuthCodeEnsuringUserScope creates a confidential client and a user, grants the user
// all custom resource:permission scopes contained in the provided scope string, then runs the
// authorization code flow to issue a code for that user and returns (httpClient, code).
// It guarantees custom scopes survive filtering and end up in the token if requested.
func createAuthCodeEnsuringUserScope(t *testing.T, clientSecret string, scope string) (*http.Client, *record.Code) {

	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	// Allowed to request the administrative scopes when the scope names one, as an operator allows a
	// client that legitimately needs them: the tests minting an administrative user token through
	// this fixture are about what the token does, not about which client may obtain one (#499).
	administrative := slices.ContainsFunc(strings.Split(scope, " "), permissions.IsAdministrativeScope)
	client := &record.Client{
		ClientIdentifier:            "acctscope-client-" + fake.LetterN(8),
		Enabled:                     true,
		AuthorizationCodeEnabled:    true,
		IsPublic:                    false,
		ConsentRequired:             false,
		DefaultACRLevel:             record.ACRLevel2Optional,
		ClientSecretEncrypted:       clientSecretEncrypted,
		AdministrativeScopesAllowed: administrative,
	}

	err = database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	redirectURI := &record.RedirectURI{ClientID: client.ID, URI: fake.URL()}
	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	if err != nil {
		t.Fatal(err)
	}

	// Create a user and pre-grant all custom resource scopes requested
	password := fake.Password(10)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), PasswordHash: passwordHashed}
	err = database.CreateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	// The user has consented to the requested scope when it names manage-account, which no client
	// but the admin console's obtains without that consent: the tests minting an Account API token
	// through this fixture are about what the token does, not about how consent is obtained (#509).
	if slices.Contains(strings.Split(scope, " "), "authserver:manage-account") {
		err = database.CreateUserConsent(context.Background(), nil, &record.UserConsent{
			UserID: user.ID, ClientID: client.ID, Scope: scope,
			GrantedAt: sql.NullTime{Time: time.Now().UTC(), Valid: true},
		})
		require.NoError(t, err)
	}

	scopes := strings.Split(scope, " ")
	for _, s := range scopes {
		if s == "" || oidc.IsClaimScope(s) || oidc.IsOfflineAccessScope(s) {
			continue
		}
		parts := strings.Split(s, ":")
		if len(parts) != 2 {
			t.Fatalf("invalid scope format in helper: %s", s)
		}
		resourceIdentifier := parts[0]
		permissionIdentifier := parts[1]

		resource, grantErr := database.GetResourceByResourceIdentifier(context.Background(), nil, resourceIdentifier)
		if grantErr != nil {
			t.Fatal(grantErr)
		}
		if resource == nil {
			t.Fatalf("resource not found: %s", resourceIdentifier)
		}

		perms, grantErr := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		if grantErr != nil {
			t.Fatal(grantErr)
		}
		var sel *record.Permission
		for i := range perms {
			if perms[i].PermissionIdentifier == permissionIdentifier {
				sel = &perms[i]
				break
			}
		}
		if sel == nil {
			t.Fatalf("permission not found: %s:%s", resourceIdentifier, permissionIdentifier)
		}
		grantErr = database.CreateUserPermission(context.Background(), nil, &record.UserPermission{UserID: user.ID, PermissionID: sel.ID})
		if grantErr != nil {
			t.Fatal(grantErr)
		}
	}

	codeVerifier := testCodeVerifier
	requestCodeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape(scope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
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

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)
	code := loadCodeFromDatabase(t, codeVal)
	code.Code = codeVal
	return httpClient, code
}

// Helper function to create a test resource
func createTestResource(t *testing.T, identifier, description string) *record.Resource {
	resource := &record.Resource{
		ResourceIdentifier: identifier,
		Description:        description,
	}
	err := database.CreateResource(context.Background(), nil, resource)
	assert.NoError(t, err)
	return resource
}

// deleteTestUsers removes fixture users and reports a delete that did nothing.
//
// The tier's older idiom was `_ = database.DeleteUser(context.Background(), nil, user.ID)`, which
// hides the two ways a cleanup silently fails to clean up: an insert that never
// happened leaves ID == 0, so the delete matches no row, and an engine that
// refuses the delete says so only in the error. Either way the rows stay, and
// with them every later fixture that reuses an address.
func deleteTestUsers(t *testing.T, users []*record.User) {
	t.Helper()
	for _, user := range users {
		if user == nil {
			continue
		}
		assert.NotZero(t, user.ID, "fixture user %q was never created, so cleanup cannot delete it", user.Email)
		assert.NoError(t, database.DeleteUser(context.Background(), nil, user.ID), "unable to delete fixture user %q", user.Email)
	}
}

// uniqueEmail inserts a random run into addr's local part, making collisions
// unlikely within a run while keeping the fixture label readable in a leftover
// row.
//
// It exists because users.email is UNIQUE and this tier's fixtures spell their
// addresses as descriptive literals, which are only safe while every row carrying
// one is deleted again. Since #433 run-tests.sh drops goiabada_integration before
// each run (and removes the sqlite file), so a leaked row no longer outlives its
// run, but within a run two fixtures sharing a literal still collide if cleanup
// is missed, failing the later test with a UNIQUE violation raised from a fixture
// rather than from the behaviour under test.
func uniqueEmail(addr string) string {
	local, domain, found := strings.Cut(addr, "@")
	if !found {
		panic("uniqueEmail: " + addr + " is not an address")
	}
	// The API rejects a local part over 64 characters and an address over 254
	// (accountvalidation.EmailValidator), and fixtures reach that endpoint, so the
	// run added here is short and the longest address in the tier stays well inside
	// both limits.
	return local + "-" + strings.ToLower(fake.LetterN(8)) + "@" + domain
}

// TestIntegration_UniqueEmailDrawsADistinctAddress pins uniqueEmail itself.
//
// Fixtures exercise uniqueEmail only indirectly, so a helper that returned its
// argument unchanged would leave tests passing as long as no two fixtures shared
// a literal. This test fails if two calls collide, if the label is lost, or if
// the added run pushes the address out of bounds.
func TestIntegration_UniqueEmailDrawsADistinctAddress(t *testing.T) {
	const addr = "testuser@attr-update-validation.test"

	first, second := uniqueEmail(addr), uniqueEmail(addr)
	if first == second {
		t.Fatalf("two calls returned the same address %q, so fixtures still collide", first)
	}
	if first == addr {
		t.Fatalf("the address came back unchanged as %q", first)
	}

	for _, got := range []string{first, second} {
		// The literal survives in the result, which is the whole reason a fixture
		// keeps spelling a descriptive address: a row left behind still names the
		// test that wrote it.
		if !strings.HasPrefix(got, "testuser-") || !strings.HasSuffix(got, "@attr-update-validation.test") {
			t.Errorf("%q does not carry its label: the local part and the domain must both survive", got)
		}
		if strings.Count(got, "@") != 1 {
			t.Errorf("%q is not a single address", got)
		}
		// accountvalidation.EmailValidator refuses a local part over 64 characters
		// and an address over 254, and fixtures reach endpoints that run it. Keep
		// the added run short so even a long descriptive label stays well inside
		// both limits.
		if len(got) > 60 {
			t.Errorf("%q is %d bytes, too long for a short fixture suffix", got, len(got))
		}
	}
}

// uniqueAddressOfLength is a well-formed address of exactly n characters, n at
// least 70, that no other call returns: a local part of 64, the most RFC 5321
// allows, opening with a random run, and a domain of labels of 61 characters or
// fewer ending in .com. It is what the length limits are tested with: 254 is the
// longest address an account holds (#632).
func uniqueAddressOfLength(n int) string {
	local := uniqueLocalPartOfLength(64)
	remaining := n - len(local) - len("@.com")
	var labels []string
	for remaining > 63 {
		labels = append(labels, strings.Repeat("d", 61))
		remaining -= 62
	}
	labels = append(labels, strings.Repeat("d", remaining), "com")
	return local + "@" + strings.Join(labels, ".")
}

// uniqueLocalPartOfLength is a local part of exactly n characters, n at least 14,
// that no other call returns, for the 64-character bound on the part before the @.
func uniqueLocalPartOfLength(n int) string {
	run := "long-" + strings.ToLower(fake.LetterN(8)) + "-"
	return run + strings.Repeat("a", n-len(run))
}

// Helper function to create a test group
func createTestGroup(t *testing.T) *record.Group {
	group := &record.Group{
		GroupIdentifier:      "test-group-" + fake.UUID()[:8],
		Description:          "Test Group",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}
	err := database.CreateGroup(context.Background(), nil, group)
	assert.NoError(t, err)
	return group
}

// Helper function to create a test permission
func createTestPermission(t *testing.T, resourceID int64, identifier, description string) *record.Permission {
	permission := &record.Permission{
		ResourceID:           resourceID,
		PermissionIdentifier: identifier,
		Description:          description,
	}
	err := database.CreatePermission(context.Background(), nil, permission)
	assert.NoError(t, err)
	return permission
}

// ============================================================================
// Client Display Testing Helpers
// ============================================================================

// ClientDisplaySettings holds configuration for test client creation
type ClientDisplaySettings struct {
	ClientIdentifier string
	DisplayName      string
	Description      string
	WebsiteURL       string
	// PrivacyPolicyURL and TermsOfServiceURL are the client's own documents, linked from the
	// consent screen whenever set, with no switch of their own (#622 decision 12).
	PrivacyPolicyURL  string
	TermsOfServiceURL string
	ShowLogo          bool
	ShowDisplayName   bool
	ShowDescription   bool
	ShowWebsiteURL    bool
	UploadLogo        bool // Whether to actually upload a logo
	ConsentRequired   bool
	DefaultACRLevel   record.ACRLevel
}

// createClientWithDisplaySettings creates a client with specified display settings
// and optional logo upload. Returns the created client.
func createClientWithDisplaySettings(t *testing.T, settings ClientDisplaySettings) *record.Client {
	client := &record.Client{
		ClientIdentifier:         settings.ClientIdentifier,
		DisplayName:              settings.DisplayName,
		Description:              settings.Description,
		WebsiteURL:               settings.WebsiteURL,
		PrivacyPolicyURL:         settings.PrivacyPolicyURL,
		TermsOfServiceURL:        settings.TermsOfServiceURL,
		ShowLogo:                 settings.ShowLogo,
		ShowDisplayName:          settings.ShowDisplayName,
		ShowDescription:          settings.ShowDescription,
		ShowWebsiteURL:           settings.ShowWebsiteURL,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          settings.ConsentRequired,
		DefaultACRLevel:          settings.DefaultACRLevel,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	// Upload logo if requested
	if settings.UploadLogo {
		// Create a simple 1x1 PNG image
		logoData := []byte{
			0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
			0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR chunk
			0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
			0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
			0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
			0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
			0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
			0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
			0x42, 0x60, 0x82,
		}

		clientLogo := &record.ClientLogo{
			ClientID: client.ID,
			Logo:     logoData,
		}

		err = database.CreateClientLogo(context.Background(), nil, clientLogo)
		if err != nil {
			t.Fatal(err)
		}
	}

	return client
}
