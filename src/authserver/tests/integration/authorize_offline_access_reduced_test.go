package integration

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireAuditLogsForUser reads the user's audit rows for event from the admin API, requiring a
// 200 OK response before asserting that the total count matches wantTotal.
func requireAuditLogsForUser(t *testing.T, adminToken, event string, userID int64, wantTotal int, msg string) *api.GetAuditLogsResponse {
	t.Helper()
	auditResp, auditHTTPResp := getAuditLogs(t, adminToken,
		"auditEvent="+event+"&userId="+strconv.FormatInt(userID, 10))
	defer func() { _ = auditHTTPResp.Body.Close() }()
	require.Equal(t, http.StatusOK, auditHTTPResp.StatusCode,
		"audit log query for %s must succeed before asserting count", event)
	require.Equal(t, wantTotal, auditResp.Total, msg)
	return auditResp
}

// When permission filtering drops every permission scope and leaves only offline_access, the
// sign-in has nothing to grant and ends with access_denied across every narrowing checkpoint:
// after sign-in, after legal-documents acceptance, on a silent request, and at the last check
// before issuing (#903 decisions 1 and 2). A grant that keeps another scope beside offline_access
// still yields a code and exchanges for a refresh token.

// TestAuthorize_PermissionsNarrowedToOfflineAccessAlone_ReturnsAccessDenied covers the sign-in
// completion checkpoint: the app asks for offline_access and a permission the user does not hold,
// permission filtering leaves offline_access alone, and /auth/completed ends the sign-in with
// access_denied, no code, no saved consent, and no issuance_refused_scope_denied audit entry.
func TestAuthorize_PermissionsNarrowedToOfflineAccessAlone_ReturnsAccessDenied(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)
	client, redirectURI := createTestClientAndRedirectURI(t)

	password := fake.Password(10)
	passwordHashed, err := passwordhash.Hash(password)
	require.NoError(t, err)
	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))

	// Permission exists, but is deliberately not granted to the user.
	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	deniedScope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	requestState := fake.LetterN(8)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("offline_access "+deniedScope) +
		"&state=" + requestState

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	_ = resp.Body.Close()

	resp = loadPage(t, httpClient, redirectLocation)
	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	_ = resp.Body.Close()

	pwdPage := loadPage(t, httpClient, redirectLocation)
	resp = authenticateWithPassword(t, httpClient, redirectLocation, pwdPage, user.Email, password)
	_ = pwdPage.Body.Close()

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = loadPage(t, httpClient, redirectLocation)
	completedURL := assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()

	completedResp := loadPage(t, httpClient, completedURL)
	defer func() { _ = completedResp.Body.Close() }()

	assert.Equal(t, http.StatusFound, completedResp.StatusCode)
	refusalURL, err := url.Parse(completedResp.Header.Get("Location"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(completedResp.Header.Get("Location"), redirectURI.URI),
		"expected redirect back to client redirect_uri, got %s", completedResp.Header.Get("Location"))
	assert.Equal(t, "access_denied", refusalURL.Query().Get("error"))
	assert.Equal(t, "The user is not authorized to access any of the requested scopes",
		refusalURL.Query().Get("error_description"))
	assert.Equal(t, requestState, refusalURL.Query().Get("state"))
	assert.Empty(t, refusalURL.Query().Get("code"), "no authorization code may be issued")

	assert.Empty(t, consentsOf(t, adminToken, user.ID, client.ID),
		"no consent may be saved when the sign-in is refused after authentication")

	requireAuditLogsForUser(t, adminToken, "issuance_refused_scope_denied", user.ID, 0,
		"a refusal after sign-in writes no issuance_refused_scope_denied audit entry")
}

// TestAuthorize_LegalAcceptance_PermissionsNarrowedToOfflineAccessAlone_ReturnsAccessDenied covers
// the legal-documents checkpoint: the user holds the requested permission at /auth/completed and
// lands on /auth/legal-acceptance; the permission is revoked while they sit there, so accepting the
// document narrows the scope to offline_access alone and ends the sign-in with access_denied.
func TestAuthorize_LegalAcceptance_PermissionsNarrowedToOfflineAccessAlone_ReturnsAccessDenied(t *testing.T) {
	requireDatabaseAuditLogs(t)
	f := newLegalAcceptanceFixture(t)
	f.mustAcceptFor(t, "offline-reduced", "Offline Terms")

	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	permScope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier
	assignPermissionToUser(t, f.user.ID, permission.ID)

	requestState := fake.LetterN(8)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + f.client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(f.redirectURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier) +
		"&scope=" + url.QueryEscape("offline_access "+permScope) +
		"&state=" + requestState

	browser := createHTTPClient(t)
	resp, err := browser.Get(destURL)
	require.NoError(t, err)
	location := assertRedirect(t, resp, "/auth/level1")
	_ = resp.Body.Close()

	resp = loadPage(t, browser, location)
	location = assertRedirect(t, resp, "/auth/pwd")
	_ = resp.Body.Close()

	pwdPage := loadPage(t, browser, location)
	resp = authenticateWithPassword(t, browser, location, pwdPage, f.user.Email, f.password)
	_ = pwdPage.Body.Close()

	location = assertRedirect(t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = loadPage(t, browser, location)
	location = assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()

	completedResp := loadPage(t, browser, location)
	page, stepURL := toStep(t, browser, completedResp)
	defer func() { _ = page.Body.Close() }()
	_, documents := readStep(t, page)
	require.NotEmpty(t, documents)

	// Revoke the permission while the user is reading the legal document.
	userPermissions, err := database.GetUserPermissionsByUserID(context.Background(), nil, f.user.ID)
	require.NoError(t, err)
	revoked := false
	for _, up := range userPermissions {
		if up.PermissionID == permission.ID {
			require.NoError(t, database.DeleteUserPermission(context.Background(), nil, up.ID))
			revoked = true
		}
	}
	require.True(t, revoked)

	submitResp := postStep(t, browser, stepURL, page, versionsOf(documents), false)
	defer func() { _ = submitResp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, submitResp.StatusCode)
	refusalURL, err := url.Parse(submitResp.Header.Get("Location"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(submitResp.Header.Get("Location"), f.redirectURI),
		"expected redirect back to client redirect_uri, got %s", submitResp.Header.Get("Location"))
	assert.Equal(t, "access_denied", refusalURL.Query().Get("error"))
	assert.Equal(t, "The user is not authorized to access any of the requested scopes",
		refusalURL.Query().Get("error_description"))
	assert.Equal(t, requestState, refusalURL.Query().Get("state"))
	assert.Empty(t, refusalURL.Query().Get("code"), "no authorization code may be issued")

	assert.Empty(t, consentsOf(t, f.adminToken, f.user.ID, f.client.ID),
		"no consent may be saved when the sign-in is refused after legal acceptance")

	requireAuditLogsForUser(t, f.adminToken, "issuance_refused_scope_denied", f.user.ID, 0,
		"a refusal after legal acceptance writes no issuance_refused_scope_denied audit entry")
}

// TestAuthorize_SilentRequest_PermissionsNarrowedToOfflineAccessAlone_ReturnsAccessDenied covers
// prompt=none: even when the user already has a saved consent holding offline_access for the
// client, a silent request whose permissions are all dropped leaves offline_access alone and is
// refused with access_denied rather than silently issuing a code, and the existing consent remains
// visible untouched (#903 decisions 1, 2, 10).
func TestAuthorize_SilentRequest_PermissionsNarrowedToOfflineAccessAlone_ReturnsAccessDenied(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	// Seed a stored consent covering offline_access so that, without this check, the silent
	// request would pass consent and issue a code with no page shown.
	earlierGrantTime := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	require.NoError(t, database.CreateUserConsent(context.Background(), nil, &record.UserConsent{
		ClientID:  client.ID,
		UserID:    user.ID,
		Scope:     "offline_access",
		GrantedAt: sql.NullTime{Time: earlierGrantTime, Valid: true},
	}))

	beforeConsents := consentsOf(t, adminToken, user.ID, client.ID)
	require.Len(t, beforeConsents, 1)
	require.NotNil(t, beforeConsents[0].GrantedAt)

	// Permission exists, but is not held by the user.
	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	deniedScope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	requestState := fake.LetterN(8)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("offline_access "+deniedScope) +
		"&state=" + requestState +
		"&prompt=none"

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusFound, resp.StatusCode)
	refusalURL, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(resp.Header.Get("Location"), redirectURI.URI),
		"expected redirect back to client redirect_uri, got %s", resp.Header.Get("Location"))
	assert.Equal(t, "access_denied", refusalURL.Query().Get("error"))
	assert.Equal(t, "The user is not authorized to access any of the requested scopes",
		refusalURL.Query().Get("error_description"))
	assert.Equal(t, requestState, refusalURL.Query().Get("state"))
	assert.Empty(t, refusalURL.Query().Get("code"), "no authorization code may be issued")

	// Decision 10: consents already saved with offline_access alone stay visible as recorded.
	afterConsents := consentsOf(t, adminToken, user.ID, client.ID)
	require.Len(t, afterConsents, 1, "existing offline_access-only consent must remain visible after silent refusal")
	assert.Equal(t, beforeConsents[0].ID, afterConsents[0].ID)
	assert.Equal(t, "offline_access", afterConsents[0].Scope)
	require.NotNil(t, afterConsents[0].GrantedAt)
	assert.Truef(t, beforeConsents[0].GrantedAt.Equal(*afterConsents[0].GrantedAt),
		"existing consent grant time must stay %v, got %v", beforeConsents[0].GrantedAt, afterConsents[0].GrantedAt)

	requireAuditLogsForUser(t, adminToken, "issuance_refused_scope_denied", user.ID, 0,
		"a silent refusal writes no issuance_refused_scope_denied audit entry")
}

// TestAuthorize_PermissionRevokedBeforeIssuance_LeavingOfflineAccessAlone_ReturnsAccessDenied
// covers the last check before issuing (/auth/issue): the user holds the permission when they
// approve consent (saving the consent with offline_access and the permission), and the permission
// is revoked before /auth/issue runs. Issuance refuses with access_denied, writes its
// issuance_refused_scope_denied audit entry, issues no code, and leaves the saved consent as
// recorded (#903 decisions 1 and 2).
func TestAuthorize_PermissionRevokedBeforeIssuance_LeavingOfflineAccessAlone_ReturnsAccessDenied(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)

	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	permScope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	clientSecret := fake.LetterN(32)
	parked := parkOnConsentScreen(t, "offline_access "+permScope,
		clientSecret, testCodeVerifier, []string{permScope})
	defer func() { _ = parked.consentPage.Body.Close() }()

	// Approve both offered scopes (offline_access and permScope).
	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1})
	defer func() { _ = resp.Body.Close() }()

	issueURL := assertRedirect(t, resp, "/auth/issue")

	// Revoke the permission AFTER consent was saved and BEFORE /auth/issue runs.
	userPermissions, err := database.GetUserPermissionsByUserID(context.Background(), nil, parked.user.ID)
	require.NoError(t, err)
	revoked := false
	for _, up := range userPermissions {
		if up.PermissionID == permission.ID {
			require.NoError(t, database.DeleteUserPermission(context.Background(), nil, up.ID))
			revoked = true
		}
	}
	require.True(t, revoked, "the permission must have been granted before it can be revoked")

	issueResp := loadPage(t, parked.httpClient, issueURL)
	defer func() { _ = issueResp.Body.Close() }()

	assert.Equal(t, http.StatusFound, issueResp.StatusCode)
	refusalURL, err := url.Parse(issueResp.Header.Get("Location"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(issueResp.Header.Get("Location"), parked.redirectURI.URI),
		"expected redirect back to client redirect_uri, got %s", issueResp.Header.Get("Location"))
	assert.Equal(t, "access_denied", refusalURL.Query().Get("error"))
	assert.Equal(t, "The user is not authorized to access any of the requested scopes",
		refusalURL.Query().Get("error_description"))
	assert.Equal(t, parked.state, refusalURL.Query().Get("state"))
	assert.Empty(t, refusalURL.Query().Get("code"), "no authorization code may be issued")

	// The consent saved one step earlier stays as recorded: a true account of what the user
	// approved while they held the permission.
	consents := consentsOf(t, adminToken, parked.user.ID, parked.client.ID)
	require.Len(t, consents, 1, "the saved consent must remain as recorded")
	assert.Contains(t, consents[0].Scope, "offline_access")
	assert.Contains(t, consents[0].Scope, permScope)

	// The last check writes its issuance_refused_scope_denied audit entry.
	auditResp := requireAuditLogsForUser(t, adminToken, "issuance_refused_scope_denied", parked.user.ID, 1,
		"refusal at /auth/issue must write an issuance_refused_scope_denied audit entry")
	assert.Contains(t, auditResp.AuditLogs[0].Details, parked.client.ClientIdentifier)
}

// TestAuthorize_OfflineAccessBesideAllowedScope_SucceedsAndExchangesForRefreshToken verifies that
// offline_access beside a scope the user still holds (a held permission or an OIDC scope) keeps
// working: the unheld permission is dropped, consent is approved, a code is issued, and redeeming
// it returns an access token and an offline refresh token.
func TestAuthorize_OfflineAccessBesideAllowedScope_SucceedsAndExchangesForRefreshToken(t *testing.T) {
	resource := createResource(t)
	allowedPermission := createPermission(t, resource.ID)
	deniedPermission := createPermission(t, resource.ID)

	allowedScope := resource.ResourceIdentifier + ":" + allowedPermission.PermissionIdentifier
	deniedScope := resource.ResourceIdentifier + ":" + deniedPermission.PermissionIdentifier

	cases := []struct {
		name           string
		requestScope   string
		grantScopes    []string
		wantInGranted  []string
		wantNotGranted string
		wantIDToken    bool
	}{
		{
			name:           "beside a held permission",
			requestScope:   "offline_access " + allowedScope + " " + deniedScope,
			grantScopes:    []string{allowedScope},
			wantInGranted:  []string{"offline_access", allowedScope},
			wantNotGranted: deniedScope,
			wantIDToken:    false,
		},
		{
			name:           "beside openid",
			requestScope:   "openid offline_access " + deniedScope,
			grantScopes:    nil,
			wantInGranted:  []string{"openid", "offline_access"},
			wantNotGranted: deniedScope,
			wantIDToken:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientSecret := fake.LetterN(32)
			parked := parkOnConsentScreen(t, tc.requestScope, clientSecret, testCodeVerifier, tc.grantScopes)
			defer func() { _ = parked.consentPage.Body.Close() }()

			// Only the two surviving scopes are shown on the consent screen (deniedScope was dropped).
			consentResp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1})
			defer func() { _ = consentResp.Body.Close() }()

			issueURL := assertRedirect(t, consentResp, "/auth/issue")
			issueResp := loadPage(t, parked.httpClient, issueURL)
			defer func() { _ = issueResp.Body.Close() }()

			codeVal, stateVal := getCodeAndStateFromURL(t, issueResp)
			assert.Equal(t, parked.state, stateVal)

			tokenData := postToTokenEndpoint(t, parked.httpClient, appConfig.AuthServer.BaseURL+"/auth/token/",
				url.Values{
					"grant_type":    {"authorization_code"},
					"code":          {codeVal},
					"redirect_uri":  {parked.redirectURI.URI},
					"code_verifier": {testCodeVerifier},
					"client_id":     {parked.client.ClientIdentifier},
					"client_secret": {clientSecret},
				})

			assert.NotEmpty(t, tokenData["access_token"], "expected an access token: %v", tokenData)
			assert.NotEmpty(t, tokenData["refresh_token"], "expected an offline refresh token: %v", tokenData)
			if tc.wantIDToken {
				assert.NotEmpty(t, tokenData["id_token"], "expected an ID token when openid is granted")
			}

			grantedScope, _ := tokenData["scope"].(string)
			for _, want := range tc.wantInGranted {
				assert.Contains(t, grantedScope, want)
			}
			assert.NotContains(t, grantedScope, tc.wantNotGranted)
		})
	}
}

// TestAuthorize_ConsentUntickedToOfflineAccessAlone_ReturnsAccessDeniedAndSavesNoConsent covers
// the user unticking every other scope on the consent screen and approving with only
// offline_access ticked: the sign-in ends with a declined consent's access_denied ("The user did
// not provide consent"), no authorization code is issued, and no consent is saved (#903 decisions
// 3 and 10).
func TestAuthorize_ConsentUntickedToOfflineAccessAlone_ReturnsAccessDeniedAndSavesNoConsent(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)

	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	permScope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	cases := []struct {
		name         string
		requestScope string
		grantScopes  []string
	}{
		{
			name:         "unticking openid leaves offline_access alone",
			requestScope: "offline_access openid",
			grantScopes:  nil,
		},
		{
			name:         "unticking a held permission leaves offline_access alone",
			requestScope: "offline_access " + permScope,
			grantScopes:  []string{permScope},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientSecret := fake.LetterN(32)
			parked := parkOnConsentScreen(t, tc.requestScope, clientSecret, testCodeVerifier, tc.grantScopes)
			defer func() { _ = parked.consentPage.Body.Close() }()

			// Index 0 is offline_access; index 1 (openid or permScope) is left unticked.
			resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0})
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			refusalURL, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(resp.Header.Get("Location"), parked.redirectURI.URI),
				"expected redirect back to client redirect_uri, got %s", resp.Header.Get("Location"))
			assert.Equal(t, "access_denied", refusalURL.Query().Get("error"))
			assert.Equal(t, "The user did not provide consent", refusalURL.Query().Get("error_description"))
			assert.Equal(t, parked.state, refusalURL.Query().Get("state"))
			assert.Empty(t, refusalURL.Query().Get("code"), "no authorization code may be issued")

			assert.Empty(t, consentsOf(t, adminToken, parked.user.ID, parked.client.ID),
				"approving with only offline_access ticked must save no consent")

			requireAuditLogsForUser(t, adminToken, "saved_consent", parked.user.ID, 0,
				"approving with only offline_access ticked must write no saved_consent audit entry")
		})
	}
}

// TestAuthorize_ConsentTickedPermissionsRemovedBeforeSubmission_LeavingOfflineAccessAlone_ReturnsAccessDenied
// covers an administrator removing the user's ticked permissions while they sit on the consent
// screen, so submitting with offline_access and that permission ticked leaves offline_access alone
// after live permission filtering: the sign-in ends with access_denied ("The user is not
// authorized to access any of the requested scopes"), no code is issued, and no consent is saved
// (#903 decisions 2 and 10).
func TestAuthorize_ConsentTickedPermissionsRemovedBeforeSubmission_LeavingOfflineAccessAlone_ReturnsAccessDenied(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)

	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	permScope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	clientSecret := fake.LetterN(32)
	parked := parkOnConsentScreen(t, "offline_access "+permScope,
		clientSecret, testCodeVerifier, []string{permScope})
	defer func() { _ = parked.consentPage.Body.Close() }()

	// Revoke the permission while the user is on the consent screen, BEFORE submission.
	userPermissions, err := database.GetUserPermissionsByUserID(context.Background(), nil, parked.user.ID)
	require.NoError(t, err)
	revoked := false
	for _, up := range userPermissions {
		if up.PermissionID == permission.ID {
			require.NoError(t, database.DeleteUserPermission(context.Background(), nil, up.ID))
			revoked = true
		}
	}
	require.True(t, revoked, "the permission must have been granted before it can be revoked")

	// Submit with both boxes ticked (offline_access and the now-revoked permission).
	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	refusalURL, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(resp.Header.Get("Location"), parked.redirectURI.URI),
		"expected redirect back to client redirect_uri, got %s", resp.Header.Get("Location"))
	assert.Equal(t, "access_denied", refusalURL.Query().Get("error"))
	assert.Equal(t, "The user is not authorized to access any of the requested scopes",
		refusalURL.Query().Get("error_description"))
	assert.Equal(t, parked.state, refusalURL.Query().Get("state"))
	assert.Empty(t, refusalURL.Query().Get("code"), "no authorization code may be issued")

	assert.Empty(t, consentsOf(t, adminToken, parked.user.ID, parked.client.ID),
		"a consent submission reduced to offline_access alone must save no consent")

	requireAuditLogsForUser(t, adminToken, "saved_consent", parked.user.ID, 0,
		"a consent submission reduced to offline_access alone must write no saved_consent audit entry")
}
