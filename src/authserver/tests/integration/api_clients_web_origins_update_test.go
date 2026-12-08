package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/securerandom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// PUT /api/v1/admin/clients/{id}/web-origins

func TestAPIClientWebOriginsPut_Success_AddRemoveAndNormalize(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create a confidential client with auth code enabled
	clientSecret := securerandom.String(60)
	enc, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)
	client := &record.Client{
		ClientIdentifier:         "weborig-succ-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 false,
		ClientSecretEncrypted:    enc,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// Seed existing web origins
	originA := "https://a.example.com"
	originB := "https://b.example.com"
	err = database.CreateWebOrigin(context.Background(), nil, &record.WebOrigin{ClientID: client.ID, Origin: originA})
	require.NoError(t, err)
	err = database.CreateWebOrigin(context.Background(), nil, &record.WebOrigin{ClientID: client.ID, Origin: originB})
	require.NoError(t, err)

	// Desired: keep A (with spaces and uppercase to test trimming+lowercasing), remove B, add C
	originAMixed := "  HTTPS://A.EXAMPLE.COM  "
	originC := "https://c.example.com"
	reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{originAMixed, originC},
		ExpectedWebOrigins: getClientWebOrigins(t, accessToken, client.ID)}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/web-origins"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var updateResp api.UpdateClientResponse
	err = json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)

	// Response should include exactly a.example.com and c.example.com in lowercase
	got := map[string]bool{}
	for _, wo := range updateResp.Client.WebOrigins {
		got[wo.Origin] = true
	}
	assert.Len(t, updateResp.Client.WebOrigins, 2)
	assert.True(t, got["https://a.example.com"])
	assert.True(t, got[originC])

	// Verify DB reflects the change
	refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	err = database.ClientLoadWebOrigins(context.Background(), nil, refreshed)
	require.NoError(t, err)
	gotDB := map[string]bool{}
	for _, wo := range refreshed.WebOrigins {
		gotDB[wo.Origin] = true
	}
	assert.Len(t, refreshed.WebOrigins, 2)
	assert.True(t, gotDB["https://a.example.com"])
	assert.True(t, gotDB[originC])
	assert.False(t, gotDB[originB])
}

// The flow gate is gone, so any client may have web origins. This test was the reverse of itself
// until #250: the same fixture, with the authorization code flow off, asserting a 400 saying
// "Authorization code flow is disabled for this client."
//
// Needing a web origin means the client's app is JavaScript running in a browser, which no flow
// flag expresses. This fixture is the case the old gate got wrong in the least exotic way: an ROPC
// client whose single-page app calls /auth/token from the browser, which needs an origin and
// enables no redirect-based flow at all.
func TestAPIClientWebOriginsPut_AuthCodeDisabledAccepted(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := &record.Client{
		ClientIdentifier:         "weborig-noauthcode-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: false,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	origin := "https://spa-" + strings.ToLower(fake.LetterN(8)) + ".example.com"
	reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{origin}, ExpectedWebOrigins: getClientWebOrigins(t, accessToken, client.ID)}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/web-origins"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var updateResp api.UpdateClientResponse
	err = json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)
	assert.Len(t, updateResp.Client.WebOrigins, 1)
	assert.Equal(t, origin, updateResp.Client.WebOrigins[0].Origin)

	// And it really landed, rather than being echoed back from the request.
	refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	err = database.ClientLoadWebOrigins(context.Background(), nil, refreshed)
	require.NoError(t, err)
	assert.Len(t, refreshed.WebOrigins, 1)
	assert.Equal(t, origin, refreshed.WebOrigins[0].Origin)
}

// The endpoint stores the canonical origin, which is the string middleware.CORS compares to the
// browser's Origin header byte for byte. urlmatch.CanonicalOrigin owns the table of cases; these
// two exist to prove the handler calls it at all, and they are the two an administrator produces
// by accident: a URL copied out of a browser bar, which carries a trailing slash and whatever case
// was typed, and an explicit default port, which a browser never sends (#250).
func TestAPIClientWebOriginsPut_StoresTheCanonicalOrigin(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := &record.Client{
		ClientIdentifier:         "weborig-canon-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	host := "canon-" + strings.ToLower(fake.LetterN(8)) + ".example.com"
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/web-origins"

	testCases := []struct {
		name string
		sent string
		want string
	}{
		{
			name: "a URL copied from a browser bar keeps neither its case nor its trailing slash",
			sent: "https://" + strings.ToUpper(host) + "/",
			want: "https://" + host,
		},
		{
			name: "an explicit default port is dropped, because a browser never sends one",
			sent: "https://" + host + ":443",
			want: "https://" + host,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{tc.sent}, ExpectedWebOrigins: getClientWebOrigins(t, accessToken, client.ID)}
			resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusOK, resp.StatusCode)

			refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
			require.NoError(t, err)
			err = database.ClientLoadWebOrigins(context.Background(), nil, refreshed)
			require.NoError(t, err)
			assert.Len(t, refreshed.WebOrigins, 1)
			assert.Equal(t, tc.want, refreshed.WebOrigins[0].Origin)
		})
	}
}

func TestAPIClientWebOriginsPut_SystemLevelClientAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Get system-level client
	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/admin/clients", accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	var listResp api.GetClientsResponse
	err := json.NewDecoder(resp.Body).Decode(&listResp)
	require.NoError(t, err)

	var sysID int64
	for _, c := range listResp.Clients {
		if c.ClientIdentifier == builtin.AdminConsoleClientIdentifier {
			sysID = c.ID
			break
		}
	}
	if sysID == 0 {
		t.Skip("system-level client not found")
	}

	// Update web origins (should succeed)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(sysID, 10) + "/web-origins"
	seeded := getClientWebOrigins(t, accessToken, sysID)

	// Every test in this tier shares the console client, so its origins go back as they were.
	t.Cleanup(func() {
		restore := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientWebOriginsRequest{WebOrigins: seeded,
			ExpectedWebOrigins: getClientWebOrigins(t, accessToken, sysID)})
		defer func() { _ = restore.Body.Close() }()
		assert.Equal(t, http.StatusOK, restore.StatusCode)
	})

	reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{"https://example.com", "https://localhost:3000"},
		ExpectedWebOrigins: seeded}
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)
}

func TestAPIClientWebOriginsPut_ValidationErrors(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create a client with auth code enabled
	client := &record.Client{
		ClientIdentifier:         "weborig-valid-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	baseURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/web-origins"
	loaded := getClientWebOrigins(t, accessToken, client.ID)

	// Sub-test: Empty web origin value
	t.Run("EmptyOrigin", func(t *testing.T) {
		reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{"https://example.com", "  "}, ExpectedWebOrigins: loaded}
		resp := makeAPIRequest(t, "PUT", baseURL, accessToken, reqBody)
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

		var errResp api.ErrorResponse
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		assert.Equal(t, "Web origin cannot be empty", errResp.ErrorDescription)
	})

	// Everything that is not a canonical origin is refused with one message that names the value
	// (omitting it when the raw text contains "@", #1034) and says what an origin looks like,
	// rather than the three the old validator had. The scheme case is no longer separate:
	// urlmatch.CanonicalOrigin refuses "ftp://example.com" for the same reason it refuses
	// "not-a-url", and an administrator needs the same sentence for both (#250).
	for _, sent := range []string{"not-a-url", "ftp://example.com", "https://user@example.com", "https://[2001:db8::1]"} {
		t.Run("Refused_"+sent, func(t *testing.T) {
			reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{sent}, ExpectedWebOrigins: loaded}
			resp := makeAPIRequest(t, "PUT", baseURL, accessToken, reqBody)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

			var errResp api.ErrorResponse
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			if strings.Contains(sent, "@") {
				assert.Contains(t, errResp.ErrorDescription, "Invalid web origin. A web origin is")
				assert.NotContains(t, errResp.ErrorDescription, sent)
			} else {
				assert.Contains(t, errResp.ErrorDescription, "Invalid web origin: "+sent)
			}
			// The refusal has to say what to type instead, or the administrator is left
			// guessing at an endpoint that used to accept the value silently.
			assert.Contains(t, errResp.ErrorDescription, "https://www.example.com")
		})
	}

	// Sub-test: Duplicate web origins, now colliding on the canonical form rather than on case
	// alone. "https://example.com/" and "https://example.com" are one origin to a browser, and
	// storing both is storing one row that can never match.
	t.Run("DuplicateOrigins", func(t *testing.T) {
		reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{"https://example.com", "HTTPS://EXAMPLE.COM/"}, ExpectedWebOrigins: loaded}
		resp := makeAPIRequest(t, "PUT", baseURL, accessToken, reqBody)
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

		var errResp api.ErrorResponse
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		assert.Equal(t, "Duplicate web origins are not allowed", errResp.ErrorDescription)
	})
}

// webOriginOfLength is a canonical origin of exactly n bytes: "https://" plus a host of
// 63-character labels and one shorter label, plus ":65535".
func webOriginOfLength(t *testing.T, n int) string {
	t.Helper()
	const prefix, port = "https://", ":65535"
	hostLen := n - len(prefix) - len(port)
	var labels []string
	for hostLen > 63 {
		labels = append(labels, strings.Repeat("a", 63))
		hostLen -= 64 // the label and the dot after it
	}
	labels = append(labels, strings.Repeat("b", hostLen))
	origin := prefix + strings.Join(labels, ".") + port
	assert.Len(t, origin, n)
	return origin
}

// getClientWebOrigins reads a client's web origins back through the admin API.
func getClientWebOrigins(t *testing.T, accessToken string, clientID int64) []string {
	t.Helper()
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var body api.GetClientResponse
	assert.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	origins := []string{}
	for _, wo := range body.Client.WebOrigins {
		origins = append(origins, wo.Origin)
	}
	return origins
}

// The web-origin bound is the column's width on every engine: the longest standards-valid origin,
// 267 bytes, is saved and reads back, and one byte more is refused with nothing written. On SQLite,
// which this tier runs locally, the column has no width, so the 268-byte refusal is the handler's
// own; the four-engine run is what shows the 267-byte value fits the widened column (#428).
func TestAPIClientWebOriginsPut_TheBoundIsTheLongestStandardOrigin(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := &record.Client{
		ClientIdentifier:         "weborig-bound-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/web-origins"

	atTheBound := webOriginOfLength(t, 267)
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientWebOriginsRequest{WebOrigins: []string{atTheBound},
		ExpectedWebOrigins: getClientWebOrigins(t, accessToken, client.ID)})
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "a 267-byte origin is the longest standards-valid one and must be admitted")
	assert.Equal(t, []string{atTheBound}, getClientWebOrigins(t, accessToken, client.ID))

	overTheBound := webOriginOfLength(t, 268)
	resp = makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientWebOriginsRequest{WebOrigins: []string{overTheBound},
		ExpectedWebOrigins: getClientWebOrigins(t, accessToken, client.ID)})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	assert.Equal(t, "handler.client_web_origins.too_long", errResp.ErrorCode)
	assert.Contains(t, errResp.ErrorDescription, "too long")
	assert.Equal(t, []string{atTheBound}, getClientWebOrigins(t, accessToken, client.ID),
		"a refused save must leave the stored list as it was")
}

// newWebOriginsClient creates a client for a web-origins save and removes it when the test ends.
func newWebOriginsClient(t *testing.T, prefix string) *record.Client {
	t.Helper()
	client := &record.Client{
		ClientIdentifier:         prefix + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	return client
}

// The list as loaded is required: absent or null is refused before anything is written, naming the
// field, so no caller can save a whole list without saying what it replaces (#428).
func TestAPIClientWebOriginsPut_TheLoadedListIsRequired(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newWebOriginsClient(t, "weborig-expected-")
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/web-origins"

	bodies := map[string]interface{}{
		"absent": map[string]interface{}{"webOrigins": []string{"https://a.example.com"}},
		"null":   map[string]interface{}{"webOrigins": []string{"https://a.example.com"}, "expectedWebOrigins": nil},
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", url, accessToken, body)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var got map[string]interface{}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
			assert.Equal(t, "VALIDATION_ERROR", got["error_code"])
			assert.Contains(t, got["error_description"], "expectedWebOrigins is required")
			assert.Empty(t, getClientWebOrigins(t, accessToken, client.ID))
		})
	}
}

// A save from an outdated page: two saves both read the same list, the first commits, and the
// second, still carrying the list as it was before the first, is refused 409 CONCURRENT_UPDATE with
// nothing written, where it used to replace the first save's list with its own and undo a change its
// author never saw (#428). The loaded list is compared in canonical form, so the first save's
// copy, spelled as a browser bar would give it, still matches.
func TestAPIClientWebOriginsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newWebOriginsClient(t, "weborig-outdated-")
	require.NoError(t, database.CreateWebOrigin(context.Background(), nil,
		&record.WebOrigin{ClientID: client.ID, Origin: "https://a.example.com"}))
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/web-origins"

	loadedByBoth := getClientWebOrigins(t, accessToken, client.ID)

	first := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientWebOriginsRequest{
		WebOrigins:         []string{"https://a.example.com", "https://b.example.com"},
		ExpectedWebOrigins: []string{"HTTPS://A.Example.com/"}})
	defer func() { _ = first.Body.Close() }()
	require.Equal(t, http.StatusOK, first.StatusCode)

	second := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientWebOriginsRequest{
		WebOrigins:         []string{"https://c.example.com"},
		ExpectedWebOrigins: loadedByBoth})
	defer func() { _ = second.Body.Close() }()
	assert.Equal(t, http.StatusConflict, second.StatusCode)
	var body map[string]interface{}
	require.NoError(t, json.NewDecoder(second.Body).Decode(&body))
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.Contains(t, body["error_description"], "reload it")

	assert.ElementsMatch(t, []string{"https://a.example.com", "https://b.example.com"},
		getClientWebOrigins(t, accessToken, client.ID), "the refused save wrote nothing")
}

func TestAPIClientWebOriginsPut_NotFound_InvalidID_InvalidBody_Unauthorized(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Not found
	urlNF := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/999999/web-origins"
	resp := makeAPIRequest(t, "PUT", urlNF, accessToken, api.UpdateClientWebOriginsRequest{WebOrigins: []string{"https://example.com"}, ExpectedWebOrigins: []string{}})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	var nf map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&nf)
	if nf["error_description"] != nil {
		msg := nf["error_description"].(string)
		assert.Equal(t, "Client not found", msg)
	}

	// Invalid id (non-numeric)
	urlBad := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/abc/web-origins"
	resp2 := makeAPIRequest(t, "PUT", urlBad, accessToken, api.UpdateClientWebOriginsRequest{WebOrigins: []string{"https://example.com"}, ExpectedWebOrigins: []string{}})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	var bad map[string]interface{}
	_ = json.NewDecoder(resp2.Body).Decode(&bad)
	if bad["error_description"] != nil {
		msg := bad["error_description"].(string)
		assert.Equal(t, "Invalid client ID", msg)
	}

	// Invalid body
	client2 := &record.Client{
		ClientIdentifier:         "weborig-bad-body-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client2)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client2.ID) }()

	urlIB := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client2.ID, 10) + "/web-origins"
	req, err := http.NewRequest("PUT", urlIB, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp3, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp3.StatusCode)
	var ib map[string]interface{}
	_ = json.NewDecoder(resp3.Body).Decode(&ib)
	if ib["error_description"] != nil {
		msg := ib["error_description"].(string)
		assert.Equal(t, "Invalid request body", msg)
	}

	// Unauthorized
	req2, err := http.NewRequest("PUT", urlIB, nil)
	require.NoError(t, err)
	resp4, err := httpClient.Do(req2)
	require.NoError(t, err)
	defer func() { _ = resp4.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp4.StatusCode)
}

func TestAPIClientWebOriginsPut_InsufficientScope(t *testing.T) {
	// A valid token whose only scope is one no route grants, so the route answers 403
	accessToken := createClientCredentialsTokenWithoutRouteScope(t)

	// Create a target client with auth code enabled
	target := &record.Client{
		ClientIdentifier:         "weborig-target-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, target)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, target.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(target.ID, 10) + "/web-origins"
	reqBody := api.UpdateClientWebOriginsRequest{WebOrigins: []string{"https://example.com"}, ExpectedWebOrigins: []string{}}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}
