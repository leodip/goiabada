package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIUserSessionsGet tests the GET /api/v1/admin/users/{id}/sessions endpoint
func TestAPIUserSessionsGet_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@sessions.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Setup: Create test client (inline createTestClientForSessions)
	testClient := &record.Client{
		ClientIdentifier:         "test-client-sessions-" + fake.UUID()[:8],
		ClientSecretEncrypted:    []byte("encrypted-secret"),
		Description:              "Test Client for Sessions",
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 false,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err = database.CreateClient(context.Background(), nil, testClient)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, testClient.ID)
	}()

	// Setup: Create test sessions
	session1 := createTestUserSession(t, testUser.ID, fake.UUID())
	session2 := createTestUserSession(t, testUser.ID, fake.UUID())
	defer func() {
		_ = database.DeleteUserSession(context.Background(), nil, session1.ID)
		_ = database.DeleteUserSession(context.Background(), nil, session2.ID)
	}()

	// Setup: Link sessions to client (inline createTestUserSessionClient)
	now := time.Now().UTC()
	sessionClient1 := &record.UserSessionClient{
		UserSessionID: session1.ID,
		ClientID:      testClient.ID,
		Started:       now.Add(-time.Hour),
		LastAccessed:  now.Add(-time.Minute * 5),
	}
	err = database.CreateUserSessionClient(context.Background(), nil, sessionClient1)
	require.NoError(t, err)
	sessionClient2 := &record.UserSessionClient{
		UserSessionID: session2.ID,
		ClientID:      testClient.ID,
		Started:       now.Add(-time.Hour),
		LastAccessed:  now.Add(-time.Minute * 5),
	}
	err = database.CreateUserSessionClient(context.Background(), nil, sessionClient2)
	require.NoError(t, err)

	// Test: Get user sessions
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/sessions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var getResponse api.GetUserSessionsResponse
	err = json.NewDecoder(resp.Body).Decode(&getResponse)
	require.NoError(t, err)

	// Assert: Should return both sessions
	assert.Len(t, getResponse.Sessions, 2)

	// Verify session data structure
	for _, session := range getResponse.Sessions {
		assert.Positive(t, session.ID)
		assert.NotEmpty(t, session.SessionIdentifier)
		require.NotNil(t, session.Started)
		require.NotNil(t, session.LastAccessed)
		assert.Equal(t, "192.168.1.100", session.IPAddress)
		assert.Equal(t, "Test Device", session.DeviceName)
		assert.Equal(t, "computer", session.DeviceType)
		assert.Equal(t, "linux", session.DeviceOS)
		// The raw header, byte for byte. The three Device* labels beside it are a parser's
		// guess; this is what the row actually stored (#281 decision 6).
		assert.Equal(t, testSessionUserAgent, session.UserAgent)
		assert.Equal(t, testUser.ID, session.UserID)
		assert.Contains(t, session.ClientIdentifiers, testClient.ClientIdentifier)
	}
}

func TestAPIUserSessionsGet_EmptySessions(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user without sessions
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@empty-sessions.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Get user sessions for user with no sessions
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/sessions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var getResponse api.GetUserSessionsResponse
	err = json.NewDecoder(resp.Body).Decode(&getResponse)
	require.NoError(t, err)

	// Assert: Should return empty sessions array
	assert.Empty(t, getResponse.Sessions)
}

func TestAPIUserSessionsGet_UserNotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Get sessions for non-existent user
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/99999/sessions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIUserSessionsGet_InvalidID(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		name           string
		userID         string
		expectedStatus int
	}{
		{"non-numeric ID", "abc", http.StatusBadRequest},
		// An empty segment matches no route, so the group answers 404 (#462 decision 4).
		{"empty ID", "", http.StatusNotFound},
		{"negative ID", "-1", http.StatusNotFound},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + tc.userID + "/sessions"
			resp := makeAPIRequest(t, "GET", url, accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

func TestAPIUserSessionsGet_Unauthorized(t *testing.T) {
	// Setup: Create test user
	testUser := &record.User{
		Subject:    fake.UUID(),
		Enabled:    true,
		Email:      uniqueEmail("testuser@unauth-sessions.test"),
		GivenName:  "Test",
		FamilyName: "User",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Request without access token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/sessions"
	req, err := http.NewRequest("GET", url, nil)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestAPIUserSessionsGet_SessionsWithNoClients(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@no-clients.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Setup: Create test session without client relationship
	session := createTestUserSession(t, testUser.ID, fake.UUID())
	defer func() {
		_ = database.DeleteUserSession(context.Background(), nil, session.ID)
	}()

	// Test: Get user sessions
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/sessions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var getResponse api.GetUserSessionsResponse
	err = json.NewDecoder(resp.Body).Decode(&getResponse)
	require.NoError(t, err)

	// Assert: Should return session with empty client identifiers
	assert.Len(t, getResponse.Sessions, 1)
	assert.Empty(t, getResponse.Sessions[0].ClientIdentifiers)
}

// TestAPIUserSessionDelete tests the DELETE /api/v1/admin/user-sessions/{id} endpoint
func TestAPIUserSessionDelete_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@session-delete.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Setup: Create test session
	session := createTestUserSession(t, testUser.ID, fake.UUID())

	// Test: Delete user session
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/" + strconv.FormatInt(session.ID, 10)
	resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var deleteResponse api.SuccessResponse
	err = json.NewDecoder(resp.Body).Decode(&deleteResponse)
	require.NoError(t, err)

	// Assert: Success response
	assert.True(t, deleteResponse.Success)

	// Verify session was actually deleted from database
	deletedSession, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedSession)
}

// TestAPIUserSessionDelete_TerminatesTheOfflineGrantsOfThatSession is #129's headline claim,
// observed at the highest seam that can see it: the administrator ends a session and the offline
// refresh token authorized through it stops working, without the test reaching into storage to look
// for a marker.
//
// THE SURVIVOR IS THE HALF THAT CARRIES THIS TEST. Without it the case passes against a sweep that
// revokes everything, which is the failure mode #106 exists to keep this one away from: ending one
// session must not sign the user out everywhere. It belongs to the SAME user deliberately, so it
// varies only the session, and so it rejects a user-scoped sweep as well as a table-wide one.
//
// What this cannot prove, by design: that a refresh token created AFTER the termination is also
// refused. The sweep revokes every token that exists at termination, so both mechanisms produce this
// result. The revoked-code marker's distinctive property is stage 8's evidence, and the column itself
// belongs to the data tests.
func TestAPIUserSessionDelete_TerminatesTheOfflineGrantsOfThatSession(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)

	terminated := createOfflineGrant(t)
	survivor := secondOfflineGrantForSameUser(t, terminated, terminated.password)
	require.NotEqual(t, terminated.sessionIdentifier, survivor.sessionIdentifier,
		"the second login must create a DIFFERENT session, or this test proves nothing")

	// Both refresh before the termination, so a later failure is attributable to it and not to a
	// grant that never worked.
	first := terminated.refresh(t)
	require.NotEmpty(t, first["access_token"], "the grant should refresh before termination: %v", first)
	terminated.refreshToken = first["refresh_token"].(string)

	firstSurvivor := survivor.refresh(t)
	require.NotEmpty(t, firstSurvivor["access_token"], "the survivor should refresh before termination: %v", firstSurvivor)
	survivor.refreshToken = firstSurvivor["refresh_token"].(string)

	session, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, terminated.sessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, session)

	deleteURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/" + strconv.FormatInt(session.ID, 10)
	resp := makeAPIRequest(t, "DELETE", deleteURL, adminToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	after := terminated.refresh(t)
	assert.Equal(t, "invalid_grant", after["error"],
		"the offline refresh token of the terminated session must stop working: %v", after)
	assert.Empty(t, after["access_token"])

	stillWorks := survivor.refresh(t)
	assert.NotEmpty(t, stillWorks["access_token"],
		"the same user's OTHER session must be untouched: %v", stillWorks)
}

// deadSessionCases are the two ways a stored session stops being live under the deployment's
// settings, past the idle timeout and past the maximum lifetime, each by a few minutes, as
// timestamps to write onto a session the background worker has not swept yet.
type deadSessionCase struct {
	name         string
	started      time.Time
	lastAccessed time.Time
}

func deadSessionCases(t *testing.T) []deadSessionCase {
	t.Helper()

	// Every caller backdates a user_sessions row past its idle timeout or maximum lifetime and
	// expects that row to stay stored until the action under test runs; keep the background
	// cleanup worker's startup sweep from deleting it mid-fixture (#948 decision 6).
	holdOffCleanupSweep(t)

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	idle := time.Duration(settings.UserSessionIdleTimeoutInSeconds) * time.Second
	lifetime := time.Duration(settings.UserSessionMaxLifetimeInSeconds) * time.Second
	require.Less(t, idle+10*time.Minute, lifetime, "the idle case must be dead by idle time alone")

	now := time.Now().UTC()
	return []deadSessionCase{
		{"past the idle timeout", now.Add(-idle - 10*time.Minute), now.Add(-idle - 5*time.Minute)},
		{"past the maximum lifetime", now.Add(-lifetime - 10*time.Minute), now.Add(-time.Minute)},
	}
}

// killGrantSession writes the case's timestamps onto the browser session the grant was authorized
// through and returns it, still stored.
func killGrantSession(t *testing.T, grant *offlineGrant, dead deadSessionCase) *record.UserSession {
	t.Helper()

	session, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, grant.sessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, session)
	session.Started = dead.started
	session.LastAccessed = dead.lastAccessed
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, session))
	return session
}

// assertDeadSessionNotEnded shows a refused DELETE ended nothing: the session row is still stored
// until the sweep, and the grant authorized through it still refreshes, which the refresh grant
// refuses once either its code or its refresh token is marked revoked.
func assertDeadSessionNotEnded(t *testing.T, grant *offlineGrant, session *record.UserSession) {
	t.Helper()

	stored, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
	require.NoError(t, err)
	assert.NotNil(t, stored, "the session is left for the sweep, not deleted")

	after := grant.refresh(t)
	assert.NotEmpty(t, after["access_token"], "nothing descended from the session is revoked: %v", after)
}

// TestAPIUserSessionDelete_ASessionNoLongerLiveIsNotFound is #651 decision 5's administrative half
// end to end: a session past the idle timeout or the maximum lifetime, still stored, gets the same
// 404 as an id naming no session, and its offline grant is not cut by the DELETE. Its offline
// refresh token outlives it, as expiry's always has; the consent withdrawal and the credential
// change are what cut it.
func TestAPIUserSessionDelete_ASessionNoLongerLiveIsNotFound(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)

	for _, dead := range deadSessionCases(t) {
		t.Run(dead.name, func(t *testing.T) {
			grant := createOfflineGrant(t)
			session := killGrantSession(t, grant, dead)

			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/" + strconv.FormatInt(session.ID, 10)
			resp := makeAPIRequest(t, "DELETE", url, adminToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusNotFound, resp.StatusCode)
			var body api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			assert.Equal(t, "NOT_FOUND", body.ErrorCode)
			assert.Equal(t, "User session not found", body.ErrorDescription, "the answer an id naming no session gets")

			assertDeadSessionNotEnded(t, grant, session)
		})
	}
}

func TestAPIUserSessionDelete_NotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Delete non-existent session
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/99999"
	resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIUserSessionDelete_InvalidID(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		name           string
		sessionID      string
		expectedStatus int
	}{
		{"non-numeric ID", "abc", http.StatusBadRequest},
		{"empty ID", "", http.StatusNotFound}, // DELETE on collection endpoint returns 404
		{"negative ID", "-1", http.StatusNotFound},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/" + tc.sessionID
			resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

func TestAPIUserSessionDelete_Unauthorized(t *testing.T) {
	// Setup: Create test user and session
	testUser := &record.User{
		Subject:    fake.UUID(),
		Enabled:    true,
		Email:      uniqueEmail("testuser@session-delete-unauth.test"),
		GivenName:  "Test",
		FamilyName: "User",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	session := createTestUserSession(t, testUser.ID, fake.UUID())
	defer func() {
		_ = database.DeleteUserSession(context.Background(), nil, session.ID)
	}()

	// Test: Request without access token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/" + strconv.FormatInt(session.ID, 10)
	req, err := http.NewRequest("DELETE", url, nil)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Verify session was not deleted
	stillExists, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
	require.NoError(t, err)
	assert.NotNil(t, stillExists)
}

func TestAPIUserSessionDelete_InvalidToken(t *testing.T) {
	// Setup: Create test user and session
	testUser := &record.User{
		Subject:    fake.UUID(),
		Enabled:    true,
		Email:      uniqueEmail("testuser@session-delete-invalid-token.test"),
		GivenName:  "Test",
		FamilyName: "User",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	session := createTestUserSession(t, testUser.ID, fake.UUID())
	defer func() {
		_ = database.DeleteUserSession(context.Background(), nil, session.ID)
	}()

	// Test: Request with invalid access token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/" + strconv.FormatInt(session.ID, 10)
	resp := makeAPIRequest(t, "DELETE", url, "invalid-token", nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Verify session was not deleted
	stillExists, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
	require.NoError(t, err)
	assert.NotNil(t, stillExists)
}

// Test that sessions are filtered based on validity (following the original handler logic)
func TestAPIUserSessionsGet_OnlyValidSessions(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@valid-sessions.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Setup: Create a valid session (recently accessed)
	validSession := &record.UserSession{
		SessionIdentifier: fake.UUID(),
		Started:           time.Now().UTC().Add(-time.Minute * 30), // Started 30 minutes ago
		LastAccessed:      time.Now().UTC().Add(-time.Minute * 5),  // Last accessed 5 minutes ago
		AuthMethods:       "pwd",
		ACRLevel:          "urn:goiabada:pwd",
		AuthTime:          time.Now().UTC().Add(-time.Minute * 30),
		PasswordAuthTime:  time.Now().UTC().Add(-time.Minute * 30),
		IPAddress:         "192.168.1.100",
		DeviceName:        "Valid Session Device",
		DeviceType:        "computer",
		DeviceOS:          "linux",
		UserID:            testUser.ID,
	}
	err = database.CreateUserSession(context.Background(), nil, validSession)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserSession(context.Background(), nil, validSession.ID)
	}()

	// Setup: Create an expired session (very old last access)
	expiredSession := &record.UserSession{
		SessionIdentifier: fake.UUID(),
		Started:           time.Now().UTC().Add(-time.Hour * 25), // Started 25 hours ago
		LastAccessed:      time.Now().UTC().Add(-time.Hour * 24), // Last accessed 24 hours ago (expired)
		AuthMethods:       "pwd",
		ACRLevel:          "urn:goiabada:pwd",
		AuthTime:          time.Now().UTC().Add(-time.Hour * 25),
		PasswordAuthTime:  time.Now().UTC().Add(-time.Hour * 25),
		IPAddress:         "192.168.1.100",
		DeviceName:        "Expired Session Device",
		DeviceType:        "computer",
		DeviceOS:          "linux",
		UserID:            testUser.ID,
	}
	err = database.CreateUserSession(context.Background(), nil, expiredSession)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserSession(context.Background(), nil, expiredSession.ID)
	}()

	// Test: Get user sessions
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/sessions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var getResponse api.GetUserSessionsResponse
	err = json.NewDecoder(resp.Body).Decode(&getResponse)
	require.NoError(t, err)

	// Assert: Should only return valid session, expired session should be filtered out
	assert.Len(t, getResponse.Sessions, 1)
	assert.Equal(t, validSession.SessionIdentifier, getResponse.Sessions[0].SessionIdentifier)
	assert.Equal(t, "Valid Session Device", getResponse.Sessions[0].DeviceName)
}

// testSessionUserAgent is the raw header every fixture session carries. It is deliberately not
// a string any parser recognises: what the three session endpoints must return is the header
// itself, not a label derived from it (#281).
const testSessionUserAgent = "goiabada-integration-fixture/1.0 (raw header)"

func createTestUserSession(t *testing.T, userID int64, sessionIdentifier string) *record.UserSession {
	session := &record.UserSession{
		SessionIdentifier: sessionIdentifier,
		Started:           time.Now().UTC().Add(-time.Hour),        // Started 1 hour ago
		LastAccessed:      time.Now().UTC().Add(-time.Minute * 30), // Last accessed 30 minutes ago
		AuthMethods:       "pwd",
		ACRLevel:          "urn:goiabada:pwd",
		AuthTime:          time.Now().UTC().Add(-time.Hour),
		PasswordAuthTime:  time.Now().UTC().Add(-time.Hour),
		IPAddress:         "192.168.1.100",
		DeviceName:        "Test Device",
		DeviceType:        "computer",
		DeviceOS:          "linux",
		UserAgent:         testSessionUserAgent,
		UserID:            userID,
	}
	err := database.CreateUserSession(context.Background(), nil, session)
	assert.NoError(t, err)
	return session
}
