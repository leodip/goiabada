package integration

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorize_ExistingACRLevel1Session_ACRLevel1Request(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel1.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel1Session_ACRLevel2OptionalRequest_OTPDisabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	user.OTPEnabled = false
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Optional.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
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

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel1Session_ACRLevel2OptionalRequest_OTPEnabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	otpSecret := newOTPSecretForTest(t, user.Email)

	user.OTPEnabled = true
	user.OTPSecretEncrypted = encryptOTPSecretForTest(t, otpSecret)
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Optional.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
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

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel1Session_ACRLevel2MandatoryRequest_OTPDisabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	user.OTPEnabled = false
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/otp")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	otpSecret := getOTPSecretFromEnrollmentPage(t, resp)
	otpCode := otptest.Code(t, otpSecret, time.Now())
	resp = passSetupRecoveryCodes(t, httpClient, authenticateWithOTP(t, httpClient, redirectLocation, resp, otpCode))
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel1Session_ACRLevel2MandatoryRequest_OTPEnabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	// Enable OTP for the user
	otpSecret := newOTPSecretForTest(t, user.Email)

	user.OTPEnabled = true
	user.OTPSecretEncrypted = encryptOTPSecretForTest(t, otpSecret)
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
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

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel2OptionalSession_ACRLevel1Request(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Optional(t)

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel1.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel2OptionalSession_ACRLevel2OptionalRequest_OTPDisabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Optional(t)

	// Ensure OTP is disabled for the user
	user.OTPEnabled = false
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Optional.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel2OptionalSession_ACRLevel2OptionalRequest_OTPEnabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Optional(t)

	// in this test we simulate an existing session where OTP was disabled,
	// then OTP gets enabled, the user logs in again, and is prompted for OTP

	// Ensure OTP is enabled for the user
	otpSecret := newOTPSecretForTest(t, user.Email)

	user.OTPEnabled = true
	user.OTPSecretEncrypted = encryptOTPSecretForTest(t, otpSecret)
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	// The user's authenticator changed out of band, so the counter moves and this session's
	// snapshot is left behind it. Standing in for the enable and disable handlers, which do this
	// inside their own transactions; these cases are about what the ceremony does with a session
	// that owes a re-prompt, not about how it came to owe one (#242).
	advanceOTPConfigGeneration(t, user.ID)

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Optional.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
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

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)

	// The obligation is discharged, and here rather than earlier. /auth/level1completed only
	// compared, /auth/level2 only captured onto the auth context, and /auth/completed is what
	// wrote. A ceremony abandoned before that point would have left the snapshot behind and this
	// same request would prompt for OTP again (#242 decision 3).
	userAfter, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, userAfter.Level2Generation, userSession2.Level2Generation,
		"the session must have caught up with the user's counter after answering the OTP prompt")
}

func TestAuthorize_ExistingACRLevel2OptionalSession_ACRLevel2MandatoryRequest_OTPDisabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Optional(t)

	// Ensure OTP is disabled for the user
	user.OTPEnabled = false
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/otp")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	otpSecret := getOTPSecretFromEnrollmentPage(t, resp)
	otpCode := otptest.Code(t, otpSecret, time.Now())
	resp = passSetupRecoveryCodes(t, httpClient, authenticateWithOTP(t, httpClient, redirectLocation, resp, otpCode))
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)

	// Verify that OTP is now enabled for the user
	updatedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, updatedUser.OTPEnabled)
	assert.NotEmpty(t, updatedUser.OTPSecretEncrypted)
}

func TestAuthorize_ExistingACRLevel2OptionalSession_ACRLevel2MandatoryRequest_OTPEnabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Optional(t)

	// Ensure OTP is enabled for the user
	otpSecret := newOTPSecretForTest(t, user.Email)

	user.OTPEnabled = true
	user.OTPSecretEncrypted = encryptOTPSecretForTest(t, otpSecret)
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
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

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)

	// Verify that OTP is still enabled for the user
	updatedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, updatedUser.OTPEnabled)
	// The stored seed was not rewritten. Compared as ciphertext because migration 000048 dropped
	// users.otp_secret (#98); nothing re-encrypts here, so equal bytes mean an untouched column.
	assert.Equal(t, user.OTPSecretEncrypted, updatedUser.OTPSecretEncrypted)
}

func TestAuthorize_ExistingACRLevel2MandatorySession_ACRLevel1Request(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Mandatory(t)

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel1.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)
}

func TestAuthorize_ExistingACRLevel2MandatorySession_ACRLevel2OptionalRequest_OTPDisabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Mandatory(t)

	// The client's level is a floor that acr_values never lowers (#240), so the request below is at
	// level 2 optional only once the client is. At the helper's level 3 it was a level 3 request
	// from a user with no authenticator, which sets one up now (#542 live check).
	client.DefaultACRLevel = record.ACRLevel2Optional
	err := database.UpdateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	// An administrator turns the user's two-factor authentication off, which lowers the level 3
	// session to what a password alone earns: level 2 optional, "pwd" (#542 decision 1).
	removeAuthenticatorAsAdministrator(t, user.ID)

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]
	assert.Equal(t, record.ACRLevel2Optional, userSession1.ACRLevel)
	assert.Equal(t, oidc.AuthMethodPassword.String(), userSession1.AuthMethods)

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Optional.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// The removal moved the user's OTP generation, so the level 2 question is asked again, and a
	// user with no authenticator answers it by skipping the code (#242 decision 3).
	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	// The level and methods the lowered session holds: the code no longer names the removed
	// authenticator, where it said level 3 and "pwd otp" before the removal lowered the session.
	assert.Equal(t, record.ACRLevel2Optional, code.ACRLevel)
	assert.Equal(t, oidc.AuthMethodPassword.String(), code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)

	// Verify that the user's OTP settings haven't changed
	updatedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	assert.False(t, updatedUser.OTPEnabled)
}

func TestAuthorize_ExistingACRLevel2MandatorySession_ACRLevel2OptionalRequest_OTPEnabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Mandatory(t)

	// As in the OTPDisabled case above: the client's level is a floor acr_values never lowers
	// (#240), so the request is at level 2 optional only once the client is.
	client.DefaultACRLevel = record.ACRLevel2Optional
	err := database.UpdateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	// Ensure OTP is enabled for the user
	if !user.OTPEnabled {
		t.Fatal("Expected user to have OTP enabled")
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Optional.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)

	// Verify that the user's OTP settings haven't changed
	updatedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, updatedUser.OTPEnabled)
	assert.NotEmpty(t, updatedUser.OTPSecretEncrypted)
}

func TestAuthorize_ExistingACRLevel2MandatorySession_ACRLevel2MandatoryRequest_OTPDisabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Mandatory(t)

	// Disable OTP for the user
	user.OTPEnabled = false
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	// Standing in for the disable handlers, which reset the consumed-step marker alongside
	// clearing the secret (#111 decision 4). The direct write above cannot: last_otp_step is
	// tagged dont-update precisely so an ordinary whole-user write can never move it. Without
	// this the enrollment below submits a code from the same time step the session helper
	// already consumed, and the claim refuses it (#111 decision 8).
	err = database.ResetUserOTPStep(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	// The user's authenticator changed out of band, so the counter moves and this session's
	// snapshot is left behind it. Standing in for the enable and disable handlers, which do this
	// inside their own transactions; these cases are about what the ceremony does with a session
	// that owes a re-prompt, not about how it came to owe one (#242).
	advanceOTPConfigGeneration(t, user.ID)

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/otp")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	otpSecret := getOTPSecretFromEnrollmentPage(t, resp)
	otpCode := otptest.Code(t, otpSecret, time.Now())
	resp = passSetupRecoveryCodes(t, httpClient, authenticateWithOTP(t, httpClient, redirectLocation, resp, otpCode))
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)

	// Verify that the user's OTP settings have been updated
	updatedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, updatedUser.OTPEnabled)
	assert.NotEmpty(t, updatedUser.OTPSecretEncrypted)
}

func TestAuthorize_ExistingACRLevel2MandatorySession_ACRLevel2MandatoryRequest_OTPEnabled(t *testing.T) {
	started := time.Now().UTC()
	httpClient, client, redirectURI, user := createSessionWithACRLevel2Mandatory(t)

	// Ensure OTP is enabled for the user
	if !user.OTPEnabled {
		t.Fatal("Expected user to have OTP enabled")
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession1 := userSessions[0]

	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))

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
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	userSessions, err = database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	userSession2 := userSessions[0]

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
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.False(t, code.Used)

	assert.Equal(t, userSession1.ID, userSession2.ID)
	assert.Equal(t, userSession1.SessionIdentifier, userSession2.SessionIdentifier)
	assert.Equal(t, userSession1.Started, userSession2.Started)
	assert.Greater(t, userSession2.LastAccessed, userSession1.LastAccessed)

	// Check that the user's OTP settings remain unchanged
	updatedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, updatedUser.OTPEnabled)
	// The stored seed was not rewritten. Compared as ciphertext because migration 000048 dropped
	// users.otp_secret (#98); nothing re-encrypts here, so equal bytes mean an untouched column.
	assert.Equal(t, user.OTPSecretEncrypted, updatedUser.OTPSecretEncrypted)
}
