package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The browser session endpoint, from outside (#266).
//
// Everything here is judged on the endpoint's own answer. Two cases need a row the
// endpoint will not make, an expired one and one belonging to the auth server, so those
// are written directly as fixtures; nothing asserts on a row afterwards, because storage
// is the data tier's to cover and a test reaching into it would pass with this endpoint
// broken.

func sessionEndpointURL(operation string) string {
	return appConfig.AuthServer.BaseURL + "/api/v1/sessions/" + operation
}

// newTestSessionID mints an identifier the way the store does, so the fixtures below hash
// the same shape of value the endpoint will be handed.
func newTestSessionID(t *testing.T) string {
	buf := make([]byte, 32)
	_, err := rand.Read(buf)
	require.NoError(t, err)
	return hex.EncodeToString(buf)
}

func hashTestSessionID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// createBrowserSessionFixture writes a row the endpoint would not produce: one already
// expired, or one belonging to the other application.
func createBrowserSessionFixture(t *testing.T, owner, id string, expiresAt time.Time) {
	err := database.CreateBrowserSession(context.Background(), nil, &record.BrowserSession{
		Owner:         owner,
		SessionID:     id,
		SessionIDHash: hashTestSessionID(id),
		Data:          "fixture-ciphertext",
		LastAccessed:  time.Now().UTC(),
		ExpiresAt:     expiresAt,
	})
	require.NoError(t, err)
}

// postSessionEndpointNoToken sends a request carrying no Authorization header at all,
// which makeAPIRequest cannot do.
func postSessionEndpointNoToken(t *testing.T, operation string, body interface{}) *http.Response {
	jsonBody, err := json.Marshal(body)
	require.NoError(t, err)

	req, err := http.NewRequest("POST", sessionEndpointURL(operation), bytes.NewReader(jsonBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	return resp
}

// TestAPISessions_NoTokenIsUnauthorized: the endpoint carries session ciphertext, so an
// anonymous caller gets neither session data nor the console verification policy.
func TestAPISessions_NoTokenIsUnauthorized(t *testing.T) {
	for _, operation := range []string{"load", "create", "update", "touch", "delete", "verification-policy"} {
		resp := postSessionEndpointNoToken(t, operation, api.SessionLoadRequest{ID: newTestSessionID(t)})
		func() {
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "operation %s", operation)
		}()
	}
}

// TestAPISessions_WrongScopeIsForbidden: the permission is its own, so an admin API token
// that does not carry it is refused. This is what stops the admin console's secret, or any
// other client's, being a way into everyone's sessions by holding a manage-* scope.
func TestAPISessions_WrongScopeIsForbidden(t *testing.T) {
	accessToken, client := createClientWithGranularScope(t, builtin.AdminReadPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	for _, operation := range []string{"load", "create", "update", "touch", "delete", "verification-policy"} {
		resp := makeAPIRequest(t, "POST", sessionEndpointURL(operation), accessToken,
			api.SessionLoadRequest{ID: newTestSessionID(t)})
		func() {
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusForbidden, resp.StatusCode, "operation %s", operation)
		}()
	}
}

func TestAPISessions_VerificationPolicyIsPrivateToTheConsole(t *testing.T) {
	changeSettings(t, func(s *record.Settings) { s.AdminVerification = record.AdminSelective })
	public, err := createHTTPClient(t).Get(appConfig.AuthServer.BaseURL + "/api/public/settings")
	require.NoError(t, err)
	var fields map[string]any
	decodeSessionBody(t, public, http.StatusOK, &fields)
	assert.NotContains(t, fields, "adminVerification")

	other, client := createClientWithGranularScope(t, builtin.BrowserSessionsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	denied := postSession(t, other, "verification-policy", struct{}{})
	require.Equal(t, http.StatusForbidden, denied.StatusCode)
	assert.Equal(t, "CLIENT_NOT_ALLOWED", errorCodeOf(t, denied))

	console, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, console)
	secret, err := dataCipher.Decrypt(console.ClientSecretEncrypted)
	require.NoError(t, err)
	status, grant := requestClientCredentialsTokenRaw(t, console.ClientIdentifier, secret,
		builtin.AuthServerResourceIdentifier+":"+builtin.BrowserSessionsPermissionIdentifier)
	require.Equal(t, http.StatusOK, status)
	token, _ := grant["access_token"].(string)
	require.NotEmpty(t, token)
	var policy map[string]any
	decodeSessionBody(t, postSession(t, token, "verification-policy", struct{}{}), http.StatusOK, &policy)
	assert.Equal(t, map[string]any{"adminVerification": "selective"}, policy)
}

// TestAPISessions_RoundTrip walks the whole lifecycle the admin console's store will walk:
// create, load, touch, update, load again, delete, and load once more to find it gone.
func TestAPISessions_RoundTrip(t *testing.T) {
	accessToken, client := createClientWithGranularScope(t, builtin.BrowserSessionsPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	id := newTestSessionID(t)
	defer func() {
		_ = database.DeleteBrowserSession(context.Background(), nil, builtin.AdminConsoleSessionName, hashTestSessionID(id))
	}()

	// Create. An unauthenticated session gets the flat pre-authentication lifetime, which
	// is far shorter than the deployment's idle timeout, so the two phases are told apart
	// by the deadline the endpoint chose rather than by reading anything.
	created := postSession(t, accessToken, "create", api.SessionWriteRequest{
		ID:   id,
		Data: "first-ciphertext",
	})
	var createdBody api.SessionWriteResponse
	decodeSessionBody(t, created, http.StatusOK, &createdBody)
	assert.WithinDuration(t, time.Now().UTC().Add(30*time.Minute), createdBody.ExpiresAt, time.Minute)

	// Load returns what was stored, with both timestamps.
	loaded := postSession(t, accessToken, "load", api.SessionLoadRequest{ID: id})
	var loadedBody api.SessionLoadResponse
	decodeSessionBody(t, loaded, http.StatusOK, &loadedBody)
	assert.Equal(t, "first-ciphertext", loadedBody.Data)
	assert.WithinDuration(t, time.Now().UTC(), loadedBody.LastAccessed, time.Minute)
	assert.WithinDuration(t, createdBody.ExpiresAt, loadedBody.ExpiresAt, time.Second)

	// Touch records the session was used and keeps it alive.
	touched := postSession(t, accessToken, "touch", api.SessionTouchRequest{ID: id})
	var touchedBody api.SessionWriteResponse
	decodeSessionBody(t, touched, http.StatusOK, &touchedBody)
	assert.True(t, touchedBody.ExpiresAt.After(time.Now().UTC()))

	// Update replaces the contents, and here the session reports itself authenticated.
	// That boolean is the whole reason the deadline is computed on this side: the admin
	// console cannot read the deployment's session settings, so it says what kind of
	// session it is holding and the auth server says how long that kind lives.
	updated := postSession(t, accessToken, "update", api.SessionWriteRequest{
		ID:            id,
		Data:          "second-ciphertext",
		Authenticated: true,
	})
	var updatedBody api.SessionWriteResponse
	decodeSessionBody(t, updated, http.StatusOK, &updatedBody)

	// Read the settings rather than assuming the defaults: other tests in this package
	// write them, and the claim is that the endpoint follows whatever they say.
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	expectedExpiry := time.Now().UTC().Add(time.Duration(settings.UserSessionIdleTimeoutInSeconds) * time.Second)
	if absolute := time.Now().UTC().Add(time.Duration(settings.UserSessionMaxLifetimeInSeconds) * time.Second); absolute.Before(expectedExpiry) {
		expectedExpiry = absolute
	}
	assert.WithinDuration(t, expectedExpiry, updatedBody.ExpiresAt, time.Minute)

	reloaded := postSession(t, accessToken, "load", api.SessionLoadRequest{ID: id})
	var reloadedBody api.SessionLoadResponse
	decodeSessionBody(t, reloaded, http.StatusOK, &reloadedBody)
	assert.Equal(t, "second-ciphertext", reloadedBody.Data)

	// Delete, then the session is gone rather than empty.
	deleted := postSession(t, accessToken, "delete", api.SessionLoadRequest{ID: id})
	defer func() { _ = deleted.Body.Close() }()
	assert.Equal(t, http.StatusNoContent, deleted.StatusCode)

	gone := postSession(t, accessToken, "load", api.SessionLoadRequest{ID: id})
	defer func() { _ = gone.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, gone.StatusCode)
}

// TestAPISessions_ExpiredSessionIsNotFound: an expired row is answered exactly as an
// absent one. The endpoint tests no date to get this; the read underneath matches only
// rows whose deadline is still ahead, so a session that ran out is already absent before
// the reaper has been anywhere near it.
func TestAPISessions_ExpiredSessionIsNotFound(t *testing.T) {
	accessToken, client := createClientWithGranularScope(t, builtin.BrowserSessionsPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	id := newTestSessionID(t)
	createBrowserSessionFixture(t, builtin.AdminConsoleSessionName, id, time.Now().UTC().Add(-time.Minute))
	defer func() {
		_ = database.DeleteBrowserSession(context.Background(), nil, builtin.AdminConsoleSessionName, hashTestSessionID(id))
	}()

	for _, operation := range []string{"load", "update", "touch"} {
		resp := postSession(t, accessToken, operation, api.SessionWriteRequest{ID: id, Data: "x"})
		func() {
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusNotFound, resp.StatusCode, "operation %s", operation)
		}()
	}
}

// TestAPISessions_AuthServerSessionIsNotFound is the isolation the whole one-table design
// rests on, observed from outside: an identifier naming a live auth server session is
// answered 404, because the owner is not something a request can name.
func TestAPISessions_AuthServerSessionIsNotFound(t *testing.T) {
	accessToken, client := createClientWithGranularScope(t, builtin.BrowserSessionsPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	id := newTestSessionID(t)
	createBrowserSessionFixture(t, sessionkeys.AuthServerSessionName, id, time.Now().UTC().Add(time.Hour))
	defer func() {
		_ = database.DeleteBrowserSession(context.Background(), nil, sessionkeys.AuthServerSessionName, hashTestSessionID(id))
	}()

	// The row is live and the identifier is correct. Only the owner differs.
	for _, operation := range []string{"load", "update", "touch"} {
		resp := postSession(t, accessToken, operation, api.SessionWriteRequest{ID: id, Data: "x"})
		func() {
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusNotFound, resp.StatusCode, "operation %s", operation)
		}()
	}

	// Delete answers 204 whether or not a row was there, so the isolation it needs is
	// that the auth server's row SURVIVES it. That is the one place the row itself is the
	// only available evidence.
	deleted := postSession(t, accessToken, "delete", api.SessionLoadRequest{ID: id})
	defer func() { _ = deleted.Body.Close() }()
	assert.Equal(t, http.StatusNoContent, deleted.StatusCode)

	survivor, err := database.GetBrowserSessionByOwnerAndSessionIDHash(context.Background(), nil,
		sessionkeys.AuthServerSessionName, hashTestSessionID(id), time.Now().UTC())
	require.NoError(t, err)
	assert.NotNil(t, survivor, "deleting through the admin console's endpoint must not reach an auth server session")
}

// TestAPISessions_RealAuthServerSessionIsNotFound crosses both production construction
// sites: the browser obtains a real auth server session, then the narrowly scoped session
// endpoint must still be unable to load its identifier.
func TestAPISessions_RealAuthServerSessionIsNotFound(t *testing.T) {
	httpClient, _, _, _ := createSessionWithACRLevel1(t)
	id := decodeSessionIdentifier(t, requireSessionCookie(t, httpClient))

	accessToken, client := createClientWithGranularScope(t, builtin.BrowserSessionsPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	resp := postSession(t, accessToken, "load", api.SessionLoadRequest{ID: id})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// TestAPISessions_RefusesATokenNoLongerLive: the group follows the admin API's token lifecycle
// (#676 decisions 4 and 6). A token with the pre-upgrade header, one from another issuer, one
// whose client is disabled or deleted, and one revoked by its jti are refused with 401
// invalid_token instead of reaching the console's sessions until they expire.
func TestAPISessions_RefusesATokenNoLongerLive(t *testing.T) {
	newClient := func(t *testing.T) (string, *record.Client, string) {
		accessToken, client, clientSecret := createClientWithGranularScopeAndSecret(t, builtin.BrowserSessionsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
		assertSessionsAdmitToken(t, accessToken)
		return accessToken, client, clientSecret
	}

	t.Run("a token from before the upgrade", func(t *testing.T) {
		accessToken, _, _ := newClient(t)
		claims := jwt.MapClaims(decodeJWTPayload(t, accessToken))

		assertSessionsAdmitToken(t, resignWithCurrentKey(t, claims, "at+jwt"))
		assertSessionsRefuseToken(t, resignWithCurrentKey(t, claims, "JWT"))
	})

	t.Run("a token from another issuer", func(t *testing.T) {
		accessToken, _, _ := newClient(t)

		changeSettings(t, func(settings *record.Settings) {
			settings.Issuer = "https://issuer-" + strings.ToLower(fake.LetterN(6)) + ".example.org"
		})

		assertSessionsRefuseToken(t, accessToken)
	})

	t.Run("a disabled or deleted client's token", func(t *testing.T) {
		accessToken, client, _ := newClient(t)

		setClientEnabled(t, client.ID, false)
		assertSessionsRefuseToken(t, accessToken)

		setClientEnabled(t, client.ID, true)
		assertSessionsAdmitToken(t, accessToken)

		require.NoError(t, database.DeleteClient(context.Background(), nil, client.ID))
		assertSessionsRefuseToken(t, accessToken)
	})

	t.Run("a token revoked by its jti", func(t *testing.T) {
		accessToken, client, clientSecret := newClient(t)

		revokeAs(t, client.ClientIdentifier, clientSecret, accessToken)

		assertSessionsRefuseToken(t, accessToken)
	})
}

// assertSessionsAdmitToken asserts the token reaches the handler, which answers 404 for an
// identifier no session has.
func assertSessionsAdmitToken(t *testing.T, accessToken string) {
	t.Helper()
	resp := postSession(t, accessToken, "load", api.SessionLoadRequest{ID: newTestSessionID(t)})
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(body))
}

// assertSessionsRefuseToken asserts the token is answered 401 INVALID_TOKEN, "The access token is
// invalid.", in the challenge and the body, as the admin API answers it.
func assertSessionsRefuseToken(t *testing.T, accessToken string) {
	t.Helper()
	resp := postSession(t, accessToken, "load", api.SessionLoadRequest{ID: newTestSessionID(t)})
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(body))
	assert.Equal(t, `Bearer realm="goiabada", error="invalid_token", error_description="The access token is invalid."`+", "+dpopChallengeBare,
		resp.Header.Get("WWW-Authenticate"))
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(body, &errResp))
	assert.Equal(t, api.ErrorResponse{ErrorCode: "INVALID_TOKEN", ErrorDescription: "The access token is invalid."}, errResp)
}

// TestAPISessions_BadRequests: a body that is not JSON, and one with no identifier, are
// both refused before anything is looked up.
//
// The codes are asserted as well as the statuses because readSessionRequest now writes both
// refusals itself, where it used to hand a message and a code back to five callers that each wrote
// the same line. It also carries the flattening: a missing identifier answered
// SESSION_ID_REQUIRED and now answers VALIDATION_ERROR, one of the three generic codes the API
// answers a 4xx condition with (#279 decision 18).
func TestAPISessions_BadRequests(t *testing.T) {
	accessToken, client := createClientWithGranularScope(t, builtin.BrowserSessionsPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	req, err := http.NewRequest("POST", sessionEndpointURL("load"), bytes.NewReader([]byte("not json")))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	malformed, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	defer func() { _ = malformed.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, malformed.StatusCode)
	var malformedBody api.ErrorResponse
	_ = json.NewDecoder(malformed.Body).Decode(&malformedBody)
	assert.Equal(t, "INVALID_REQUEST_BODY", malformedBody.ErrorCode)

	for _, operation := range []string{"load", "create", "update", "touch", "delete"} {
		resp := postSession(t, accessToken, operation, api.SessionWriteRequest{ID: "  "})
		func() {
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "operation %s", operation)
			var errResp api.ErrorResponse
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode, "operation %s", operation)
		}()
	}
}

func postSession(t *testing.T, accessToken, operation string, body interface{}) *http.Response {
	return makeAPIRequest(t, "POST", sessionEndpointURL(operation), accessToken, body)
}

func decodeSessionBody(t *testing.T, resp *http.Response, expectedStatus int, target interface{}) {
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, expectedStatus, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.NoError(t, json.NewDecoder(resp.Body).Decode(target))
}
