package integration

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// In the implicit flow, a response type that asks for an ID token (id_token, id_token token) needs
// openid in the approved scope (#907, #903 decision 9). Approving consent with openid unticked
// ends with access_denied, "The user did not provide consent", signs no token, and saves no
// consent (leaving any earlier consent untouched). response_type=token is untouched: unticking
// openid there still issues the access token for the remaining approved scopes.

func TestImplicitFlow_ConsentUntickedOpenID_ReturnsAccessDeniedAndSavesNoConsent(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)

	for _, responseType := range []string{"id_token", "id_token token"} {
		t.Run(responseType, func(t *testing.T) {
			parked := parkCeremonyOnConsentScreen(t, responseType, "openid profile",
				fake.LetterN(32), testCodeVerifier, nil)
			defer func() { _ = parked.consentPage.Body.Close() }()

			// Index 0 is openid (unticked); index 1 is profile (ticked).
			resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{1})
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			location := resp.Header.Get("Location")
			assert.True(t, strings.HasPrefix(location, parked.redirectURI.URI+"#"),
				"expected implicit refusal in fragment at client redirect_uri, got %s", location)

			errorCode, errorDesc, state := getErrorFromFragment(t, resp)
			assert.Equal(t, "access_denied", errorCode)
			assert.Equal(t, "The user did not provide consent", errorDesc)
			assert.Equal(t, parked.state, state)

			tokens := getTokensFromFragment(t, resp)
			assert.Empty(t, tokens["id_token"], "no ID token may be issued")
			assert.Empty(t, tokens["access_token"], "no access token may be issued")
			assert.Empty(t, tokens["code"], "no authorization code may be issued")

			assert.Empty(t, consentsOf(t, adminToken, parked.user.ID, parked.client.ID),
				"approving without openid must save no consent")

			requireAuditLogsForUser(t, adminToken, "saved_consent", parked.user.ID, 0,
				"approving without openid must write no saved_consent audit entry")
			requireAuditLogsForUser(t, adminToken, "token_issued_implicit_response", parked.user.ID, 0,
				"approving without openid must write no token_issued_implicit_response audit entry")
		})
	}
}

// TestImplicitFlow_ConsentUntickedOpenID_LeavesEarlierConsentUntouched verifies that refusing a
// consent submission missing openid leaves an earlier stored consent row as recorded.
func TestImplicitFlow_ConsentUntickedOpenID_LeavesEarlierConsentUntouched(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)

	parked := parkCeremonyOnConsentScreen(t, "id_token token", "openid profile",
		fake.LetterN(32), testCodeVerifier, nil)
	defer func() { _ = parked.consentPage.Body.Close() }()

	// Seed an earlier consent with a distinguishable scope and earlier grant time so a rewrite
	// with the submitted selection ("profile") would be caught.
	earlierGrantTime := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	require.NoError(t, database.CreateUserConsent(context.Background(), nil, &record.UserConsent{
		ClientID:  parked.client.ID,
		UserID:    parked.user.ID,
		Scope:     "email",
		GrantedAt: sql.NullTime{Time: earlierGrantTime, Valid: true},
	}))

	beforeConsents := consentsOf(t, adminToken, parked.user.ID, parked.client.ID)
	require.Len(t, beforeConsents, 1)
	require.NotNil(t, beforeConsents[0].GrantedAt)

	// Approve with only profile ticked, leaving openid unticked.
	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{1})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	errorCode, errorDesc, state := getErrorFromFragment(t, resp)
	assert.Equal(t, "access_denied", errorCode)
	assert.Equal(t, "The user did not provide consent", errorDesc)
	assert.Equal(t, parked.state, state)

	afterConsents := consentsOf(t, adminToken, parked.user.ID, parked.client.ID)
	require.Len(t, afterConsents, 1, "the earlier consent must stay as recorded")
	assert.Equal(t, beforeConsents[0].ID, afterConsents[0].ID, "the earlier consent row must not be replaced")
	assert.Equal(t, "email", afterConsents[0].Scope, "the earlier scope must not be overwritten with the submitted selection")
	require.NotNil(t, afterConsents[0].GrantedAt)
	assert.Truef(t, beforeConsents[0].GrantedAt.Equal(*afterConsents[0].GrantedAt),
		"the earlier consent grant time must stay %v, got %v", beforeConsents[0].GrantedAt, afterConsents[0].GrantedAt)
}

// TestImplicitFlow_TokenResponseType_ConsentUntickedOpenID_StillIssuesAccessToken verifies that
// response_type=token is untouched: unticking openid still records the remaining approved scopes
// and issues an access token without an ID token (#907, #903 decision 9).
func TestImplicitFlow_TokenResponseType_ConsentUntickedOpenID_StillIssuesAccessToken(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)

	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	permScope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	parked := parkCeremonyOnConsentScreen(t, "token", "openid "+permScope,
		fake.LetterN(32), testCodeVerifier, []string{permScope})
	defer func() { _ = parked.consentPage.Body.Close() }()

	// Index 0 is openid (unticked); index 1 is permScope (ticked).
	consentResp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{1})
	defer func() { _ = consentResp.Body.Close() }()

	issueURL := assertRedirect(t, consentResp, "/auth/issue")
	issueResp := loadPage(t, parked.httpClient, issueURL)
	defer func() { _ = issueResp.Body.Close() }()

	assert.Equal(t, http.StatusFound, issueResp.StatusCode)
	location := issueResp.Header.Get("Location")
	parsed, err := url.Parse(location)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(location, parked.redirectURI.URI+"#"),
		"expected tokens in fragment at client redirect_uri, got %s", location)
	assert.Empty(t, parsed.RawQuery)

	tokens := getTokensFromFragment(t, issueResp)
	assert.Empty(t, tokens["error"])
	assert.NotEmpty(t, tokens["access_token"], "access_token must still be issued for response_type=token")
	assert.Equal(t, "Bearer", tokens["token_type"])
	assert.NotEmpty(t, tokens["expires_in"])
	assert.Equal(t, permScope, tokens["scope"], "granted scope must hold only the approved permission")
	assert.Equal(t, parked.state, tokens["state"])
	assert.Empty(t, tokens["id_token"], "response_type=token issues no ID token")

	claims := decodeJWTPayload(t, tokens["access_token"])
	assert.Equal(t, permScope, claims["scope"])

	consents := consentsOf(t, adminToken, parked.user.ID, parked.client.ID)
	require.Len(t, consents, 1)
	assert.Equal(t, permScope, consents[0].Scope)
}
