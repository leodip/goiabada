package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The endpoints seam for #373: what a caller actually receives from the three session lists.
//
// The other files in this directory each cover one endpoint and decode into the Go struct, which
// cannot see a key the struct no longer declares. Both claims here need the raw body or all three
// endpoints at once, so they live together.

// sessionPresentationKeys are the four pre-rendered strings and the constant isValid that the
// three lists published until #373. Each was derived from an instant in the same payload, in
// English, at the server, at the moment the request was served; isValid was set to true after
// every session for which it would have been false had already been skipped.
var sessionPresentationKeys = []string{
	`"startedAt"`,
	`"durationSinceStarted"`,
	`"lastAccessedAt"`,
	`"durationSinceLastAccessed"`,
	`"isValid"`,
}

// readBody returns the response body as a string, so a key can be looked for rather than decoded.
func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(raw)
}

// adminUserTokenReachingAllThree mints a user-bound access token through the authorization code
// flow, scoped to reach both admin session routes and the account one, and returns the token, the
// user it belongs to and the session the ceremony created, which is the session the token's sid
// names.
//
// A client_credentials admin token cannot stand in: sid is suppressed on that grant, so isCurrent
// is false everywhere under it, which is the other case below rather than this one.
func adminUserTokenReachingAllThree(t *testing.T) (string, *record.User, *record.UserSession) {
	t.Helper()

	scope := "openid " +
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier + " " +
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	accessToken, user := createUserAccessTokenWithScope(t, scope)

	sid := extractSidClaim(t, accessToken)
	require.NotEmpty(t, sid, "a user-bound auth-code token must carry a sid claim")

	session, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, sid)
	require.NoError(t, err)
	require.NotNil(t, session, "the token's sid must name a live session")

	return accessToken, user, session
}

// TestAPISessionLists_PublishNoPresentationFields is decision 1 read off the wire. It asserts on
// the raw body rather than the decoded struct on purpose: once the fields left
// api.UserSessionDetailResponse every existing decode became blind to them, so a producer that
// went on emitting them would leave the whole suite green.
func TestAPISessionLists_PublishNoPresentationFields(t *testing.T) {
	accessToken, user, session := adminUserTokenReachingAllThree(t)

	testClient := &record.Client{
		ClientIdentifier:         "read-surface-client-" + fake.UUID()[:8],
		ClientSecretEncrypted:    []byte("encrypted-secret"),
		Description:              "Read Surface Client",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, testClient))
	defer func() { _ = database.DeleteClient(context.Background(), nil, testClient.ID) }()

	now := time.Now().UTC()
	require.NoError(t, database.CreateUserSessionClient(context.Background(), nil, &record.UserSessionClient{
		UserSessionID: session.ID,
		ClientID:      testClient.ID,
		Started:       now.Add(-time.Hour),
		LastAccessed:  now.Add(-5 * time.Minute),
	}))

	// Non-admin Trusted First-Party user for Tier-2a GET /api/v1/account/sessions (#1278).
	acctToken, _, _ := createTrustedFirstPartyUserAndToken(t)
	acctSid := extractSidClaim(t, acctToken)
	require.NotEmpty(t, acctSid)
	acctSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, acctSid)
	require.NoError(t, err)
	require.NotNil(t, acctSession)
	require.NoError(t, database.CreateUserSessionClient(context.Background(), nil, &record.UserSessionClient{
		UserSessionID: acctSession.ID,
		ClientID:      testClient.ID,
		Started:       now.Add(-time.Hour),
		LastAccessed:  now.Add(-5 * time.Minute),
	}))

	base := appConfig.AuthServer.BaseURL
	for _, tc := range []struct {
		name  string
		url   string
		token string
	}{
		{"admin user sessions", base + "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/sessions", accessToken},
		{"admin client sessions", base + "/api/v1/admin/clients/" + strconv.FormatInt(testClient.ID, 10) + "/sessions", accessToken},
		{"account sessions", base + "/api/v1/account/sessions", acctToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, "GET", tc.url, tc.token, nil)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusOK, resp.StatusCode)
			body := readBody(t, resp)

			for _, key := range sessionPresentationKeys {
				assert.NotContains(t, body, key, "the session list still publishes %s", key)
			}

			// The two survivors and the instants they were derived from are still there, so
			// an empty or errored body cannot be what passed the loop above.
			assert.Contains(t, body, `"isCurrent"`)
			assert.Contains(t, body, `"clientIdentifiers"`)
			assert.Contains(t, body, `"started"`)
			assert.Contains(t, body, `"lastAccessed"`)
		})
	}
}

// TestAPISessionLists_IsCurrentIsTrueOnAllThreeEndpoints is the case decision 1 exists for: the
// field was assigned at the account endpoint and nowhere else, so both admin endpoints answered a
// constant false and nothing failed. Reverting to that leaves this red on two of its three rows.
func TestAPISessionLists_IsCurrentIsTrueOnAllThreeEndpoints(t *testing.T) {
	accessToken, user, session := adminUserTokenReachingAllThree(t)

	testClient := &record.Client{
		ClientIdentifier:         "is-current-client-" + fake.UUID()[:8],
		ClientSecretEncrypted:    []byte("encrypted-secret"),
		Description:              "Is Current Client",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, testClient))
	defer func() { _ = database.DeleteClient(context.Background(), nil, testClient.ID) }()

	now := time.Now().UTC()
	require.NoError(t, database.CreateUserSessionClient(context.Background(), nil, &record.UserSessionClient{
		UserSessionID: session.ID,
		ClientID:      testClient.ID,
		Started:       now.Add(-time.Hour),
		LastAccessed:  now.Add(-5 * time.Minute),
	}))

	// A second live session for the same user, which the token does not name. Without it a
	// producer that set isCurrent true on every row would pass.
	other := createTestUserSession(t, user.ID, fake.UUID())
	defer func() { _ = database.DeleteUserSession(context.Background(), nil, other.ID) }()
	require.NoError(t, database.CreateUserSessionClient(context.Background(), nil, &record.UserSessionClient{
		UserSessionID: other.ID,
		ClientID:      testClient.ID,
		Started:       now.Add(-time.Hour),
		LastAccessed:  now.Add(-5 * time.Minute),
	}))

	// Non-admin Trusted First-Party user with a second session for Tier-2a /api/v1/account/sessions (#1278).
	acctToken, acctUser, _ := createTrustedFirstPartyUserAndToken(t)
	acctSid := extractSidClaim(t, acctToken)
	require.NotEmpty(t, acctSid)
	acctSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, acctSid)
	require.NoError(t, err)
	require.NotNil(t, acctSession)
	acctOther := createTestUserSession(t, acctUser.ID, fake.UUID())
	defer func() { _ = database.DeleteUserSession(context.Background(), nil, acctOther.ID) }()

	base := appConfig.AuthServer.BaseURL
	for _, tc := range []struct {
		name    string
		url     string
		token   string
		current string
		other   string
	}{
		{"admin user sessions", base + "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/sessions", accessToken, session.SessionIdentifier, other.SessionIdentifier},
		{"admin client sessions", base + "/api/v1/admin/clients/" + strconv.FormatInt(testClient.ID, 10) + "/sessions", accessToken, session.SessionIdentifier, other.SessionIdentifier},
		{"account sessions", base + "/api/v1/account/sessions", acctToken, acctSession.SessionIdentifier, acctOther.SessionIdentifier},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, "GET", tc.url, tc.token, nil)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusOK, resp.StatusCode)

			var out api.GetUserSessionsResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))

			byIdentifier := map[string]bool{}
			for _, s := range out.Sessions {
				byIdentifier[s.SessionIdentifier] = s.IsCurrent
			}

			isCurrent, present := byIdentifier[tc.current]
			require.True(t, present, "the caller's own session is missing from the list")
			assert.True(t, isCurrent, "the caller's own session must be marked current")

			wasCurrent, present := byIdentifier[tc.other]
			require.True(t, present, "the second session is missing from the list")
			assert.False(t, wasCurrent, "a session the token does not name must not be marked current")
		})
	}
}

// The other half of the same claim. sid is suppressed on client_credentials tokens, so an admin
// integration holding one has no session of its own, and every row must say so. An implementation
// comparing an empty claim against an empty identifier would mark rows current for a caller that
// has no session at all.
func TestAPIUserSessionsGet_AClientCredentialsTokenMarksNothingCurrent(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	require.Empty(t, extractSidClaim(t, accessToken), "a client_credentials token must carry no sid")

	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("nocurrent@sessions.test"),
		EmailVerified: true,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, testUser))
	defer func() { _ = database.DeleteUser(context.Background(), nil, testUser.ID) }()

	s1 := createTestUserSession(t, testUser.ID, fake.UUID())
	s2 := createTestUserSession(t, testUser.ID, fake.UUID())
	defer func() {
		_ = database.DeleteUserSession(context.Background(), nil, s1.ID)
		_ = database.DeleteUserSession(context.Background(), nil, s2.ID)
	}()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/sessions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var out api.GetUserSessionsResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	require.Len(t, out.Sessions, 2)

	for _, s := range out.Sessions {
		assert.False(t, s.IsCurrent, "session %s marked current for a token with no sid", s.SessionIdentifier)
	}
}
