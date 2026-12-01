package integration

import (
	"context"
	"encoding/json"
	"fmt"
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

// PUT /api/v1/admin/clients/{id}/redirect-uris

// readRedirectURIs is the client's redirect URI list as the admin API reads it, which is what a
// save sends as expectedRedirectURIs: the list it loaded. Never nil, so an empty list goes on the
// wire as [] (#428).
func readRedirectURIs(t *testing.T, accessToken string, clientID int64) []string {
	t.Helper()
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var got api.GetClientResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	uris := make([]string, 0, len(got.Client.RedirectURIs))
	for _, ru := range got.Client.RedirectURIs {
		uris = append(uris, ru.URI)
	}
	return uris
}

// newRedirectURIsClient creates a client whose authorization code flow is on, so its redirect URIs
// can be saved, and removes it when the test ends.
func newRedirectURIsClient(t *testing.T, prefix string) *record.Client {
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

// redirectURIOfBytes is an absolute https redirect URI of exactly n bytes, distinct per tag.
func redirectURIOfBytes(t *testing.T, n int, tag string) string {
	t.Helper()
	prefix := "https://" + tag + ".example.com/"
	uri := prefix + strings.Repeat("p", n-len(prefix))
	require.Len(t, uri, n)
	return uri
}

// The bounds are one number at both doors (#428): 60 URIs, each at most 2048 bytes, which every
// engine's column holds. A save at both bounds at once succeeds and reads back whole through the
// API; one URI over either is refused and leaves the stored list as it was. Integration runs on all
// four engines in CI, which is what shows the widened column takes the longest URI everywhere.
func TestAPIClientRedirectURIsPut_TheBoundsAt60And2048(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "redir-bounds-")
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	sixty := make([]string, 60)
	for i := range sixty {
		sixty[i] = redirectURIOfBytes(t, 2048, fmt.Sprintf("app%02d", i))
	}
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs: sixty, ExpectedRedirectURIs: readRedirectURIs(t, accessToken, client.ID)})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.ElementsMatch(t, sixty, readRedirectURIs(t, accessToken, client.ID))

	refusals := []struct {
		name            string
		uris            []string
		wantDescription string
	}{
		{name: "61 redirect URIs", uris: append(append([]string{}, sixty...), "https://one-more.example.com/cb"),
			wantDescription: "A client can have at most 60 redirect URIs, and this list has 61."},
		{name: "a URI of 2049 bytes", uris: []string{redirectURIOfBytes(t, 2049, "long")},
			wantDescription: "Redirect URI is too long (2049 bytes, the maximum is 2048)"},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientRedirectURIsRequest{
				RedirectURIs: tc.uris, ExpectedRedirectURIs: readRedirectURIs(t, accessToken, client.ID)})
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var body map[string]interface{}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			assert.Regexp(t, `^handler\.client_redirect_uris\.[a-z_]+$`, body["error_code"], "the refusal answers its catalog key")
			assert.Contains(t, body["error_description"], tc.wantDescription)
			assert.ElementsMatch(t, sixty, readRedirectURIs(t, accessToken, client.ID), "a refused save changes nothing")
		})
	}
}

// The list as loaded is required: absent or null is refused before anything is written, naming the
// field, so no caller can save a whole list without saying what it replaces (#428).
func TestAPIClientRedirectURIsPut_TheLoadedListIsRequired(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "redir-expected-")
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	bodies := map[string]interface{}{
		"absent": map[string]interface{}{"redirectURIs": []string{"https://a.example.com/cb"}},
		"null":   map[string]interface{}{"redirectURIs": []string{"https://a.example.com/cb"}, "expectedRedirectURIs": nil},
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", url, accessToken, body)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var got map[string]interface{}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
			assert.Equal(t, "VALIDATION_ERROR", got["error_code"])
			assert.Contains(t, got["error_description"], "expectedRedirectURIs is required")
			assert.Empty(t, readRedirectURIs(t, accessToken, client.ID))
		})
	}
}

// A save from an outdated page: two saves both read the same list, the first commits, and the
// second, still carrying the list as it was before the first, is refused 409 CONCURRENT_UPDATE with
// nothing written, where it used to replace the first save's list with its own and undo a change its
// author never saw (#428).
func TestAPIClientRedirectURIsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "redir-outdated-")
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil,
		&record.RedirectURI{ClientID: client.ID, URI: "https://a.example.com/cb"}))
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	loadedByBoth := readRedirectURIs(t, accessToken, client.ID)

	first := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         []string{"https://a.example.com/cb", "https://b.example.com/cb"},
		ExpectedRedirectURIs: loadedByBoth})
	defer func() { _ = first.Body.Close() }()
	require.Equal(t, http.StatusOK, first.StatusCode)

	second := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         []string{"https://c.example.com/cb"},
		ExpectedRedirectURIs: loadedByBoth})
	defer func() { _ = second.Body.Close() }()
	assert.Equal(t, http.StatusConflict, second.StatusCode)
	var body map[string]interface{}
	require.NoError(t, json.NewDecoder(second.Body).Decode(&body))
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.Contains(t, body["error_description"], "reload it")

	assert.ElementsMatch(t, []string{"https://a.example.com/cb", "https://b.example.com/cb"},
		readRedirectURIs(t, accessToken, client.ID), "the refused save wrote nothing")
}

func TestAPIClientRedirectURIsPut_Success_AddRemoveAndTrim(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create a confidential client with auth code enabled
	clientSecret := securerandom.String(60)
	enc, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)
	client := &record.Client{
		ClientIdentifier:         "redir-succ-" + strings.ToLower(fake.LetterN(8)),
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

	// Seed existing redirect URIs
	uriA := "https://a.example.com/callback"
	uriB := "https://b.example.com/callback"
	err = database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: uriA})
	require.NoError(t, err)
	err = database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: uriB})
	require.NoError(t, err)

	// Desired: keep A (with spaces to test trimming), remove B, add C
	uriC := "https://c.example.com/newcb"
	reqBody := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"  " + uriA + "  ", uriC},
		ExpectedRedirectURIs: readRedirectURIs(t, accessToken, client.ID)}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var updateResp api.UpdateClientResponse
	err = json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)

	// Response should include exactly A and C after trimming
	got := map[string]bool{}
	for _, ru := range updateResp.Client.RedirectURIs {
		got[ru.URI] = true
	}
	assert.Len(t, updateResp.Client.RedirectURIs, 2)
	assert.True(t, got[uriA])
	assert.True(t, got[uriC])

	// Verify DB reflects the change
	refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	err = database.ClientLoadRedirectURIs(context.Background(), nil, refreshed)
	require.NoError(t, err)
	gotDB := map[string]bool{}
	for _, ru := range refreshed.RedirectURIs {
		gotDB[ru.URI] = true
	}
	assert.Len(t, refreshed.RedirectURIs, 2)
	assert.True(t, gotDB[uriA])
	assert.True(t, gotDB[uriC])
	assert.False(t, gotDB[uriB])
}

// The gate asks whether the client redirects at all, so what is refused here is a client with
// NEITHER redirect-based flow, not one that merely lacks the authorization code flow (#250).
//
// ImplicitGrantEnabled is set explicitly rather than left to inherit: nil would resolve against
// the global setting, which other tests in this package turn on and restore, so an inheriting
// fixture would make the refusal depend on what ran before it.
func TestAPIClientRedirectURIsPut_NoRedirectFlowRejected(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	implicitDisabled := false
	client := &record.Client{
		ClientIdentifier:         "redir-disabled-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: false,
		ImplicitGrantEnabled:     &implicitDisabled,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	reqBody := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"https://example.com/cb"},
		ExpectedRedirectURIs: readRedirectURIs(t, accessToken, client.ID)}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error_description"] != nil {
		msg := body["error_description"].(string)
		assert.Equal(t, "Redirect URIs are used by the authorization code with PKCE flow and by the implicit flow, and neither is enabled for this client.", msg)
	}
}

// An implicit-only client's callback is the one setting that makes it work, and RFC 6749 section
// 3.1.2.2 makes registering it a MUST. Until this change the endpoint answered 400, so an
// administrator could not add, rotate or urgently remove one without first enabling a flow the
// client does not use (#250).
func TestAPIClientRedirectURIsPut_ImplicitOnlyClientAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	implicitEnabled := true
	client := &record.Client{
		ClientIdentifier:         "redir-implicit-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: false,
		ImplicitGrantEnabled:     &implicitEnabled,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	uri := "https://implicit-app.example.com/cb"
	reqBody := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{uri},
		ExpectedRedirectURIs: readRedirectURIs(t, accessToken, client.ID)}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var updateResp api.UpdateClientResponse
	err = json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)

	got := make([]string, 0, len(updateResp.Client.RedirectURIs))
	for _, ru := range updateResp.Client.RedirectURIs {
		got = append(got, ru.URI)
	}
	assert.Equal(t, []string{uri}, got)
}

func TestAPIClientRedirectURIsPut_SystemLevelClientAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Find system-level admin console client id
	listURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "GET", listURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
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

	// Update redirect URIs (should succeed)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(sysID, 10) + "/redirect-uris"
	seeded := readRedirectURIs(t, accessToken, sysID)

	// Every test in this tier shares the console client, and the console signs in through the
	// callback the seed registered, so the list goes back as it was.
	t.Cleanup(func() {
		restore := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientRedirectURIsRequest{RedirectURIs: seeded,
			ExpectedRedirectURIs: readRedirectURIs(t, accessToken, sysID)})
		defer func() { _ = restore.Body.Close() }()
		assert.Equal(t, http.StatusOK, restore.StatusCode)
	})

	reqBody := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"https://example.com/callback", "https://localhost:3000/cb"},
		ExpectedRedirectURIs: seeded}
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)
}

func TestAPIClientRedirectURIsPut_DuplicateAndInvalidURLs(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Auth code enabled client
	client := &record.Client{
		ClientIdentifier:         "redir-vali-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	baseURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	// Duplicate
	loaded := readRedirectURIs(t, accessToken, client.ID)
	reqDup := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"https://dup.example/cb", "https://dup.example/cb"}, ExpectedRedirectURIs: loaded}
	resp := makeAPIRequest(t, "PUT", baseURL, accessToken, reqDup)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var bodyDup map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&bodyDup)
	if bodyDup["error_description"] != nil {
		msg := bodyDup["error_description"].(string)
		assert.Equal(t, "Duplicate redirect URIs are not allowed", msg)
	}

	// Invalid URL
	reqInv := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"not-a-url"}, ExpectedRedirectURIs: loaded}
	resp2 := makeAPIRequest(t, "PUT", baseURL, accessToken, reqInv)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	var bodyInv map[string]interface{}
	_ = json.NewDecoder(resp2.Body).Decode(&bodyInv)
	if bodyInv["error_description"] != nil {
		msg := bodyInv["error_description"].(string)
		assert.Equal(t, "Invalid redirect URI: not-a-url", msg)
	}

	// Empty (or whitespace only)
	reqEmpty := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"  "}, ExpectedRedirectURIs: loaded}
	resp3 := makeAPIRequest(t, "PUT", baseURL, accessToken, reqEmpty)
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp3.StatusCode)
	var bodyEmpty map[string]interface{}
	_ = json.NewDecoder(resp3.Body).Decode(&bodyEmpty)
	if bodyEmpty["error_description"] != nil {
		msg := bodyEmpty["error_description"].(string)
		assert.Equal(t, "Redirect URI cannot be empty", msg)
	}

	// Not an absolute URI (#122). url.ParseRequestURI accepts every value below, so this
	// gate is the only thing that refuses them, and before it they were stored and later
	// emitted verbatim into a Location header.
	//
	// This endpoint is the exhaustive tier for that gate by necessity rather than by
	// preference: handler_api_clients_test.go does not exist, and the validation loop is
	// inline in the handler rather than a pure function, so there is no unit seam to own it.
	//
	// The message is asserted unconditionally, unlike the cases above, which wrap the
	// assertion in a nil check that passes when the field is absent entirely.
	notAbsolute := []struct {
		uri    string
		reason string
	}{
		{"//evil.example/cb", "scheme-relative: the reported shape, resolved against the server's own scheme"},
		{"/relative/cb", "path-absolute with no scheme"},
		{"https:///evil.example/cb", "a valid absolute-URI with no host: only the host rule refuses it"},
		{"https://:443/return", "port-only authority has an empty hostname (RFC 9110 sections 4.2.1-4.2.2)"},
		{"https://:/return", "bare port colon has an empty hostname"},
		{"http://:80/return", "http port-only authority must fail the host check before loopback"},
		{"https://legit.example/cb#frag", "a fragment breaks the callback even on a legitimate host"},
	}
	for _, tc := range notAbsolute {
		t.Run(tc.uri, func(t *testing.T) {
			req := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{tc.uri}, ExpectedRedirectURIs: loaded}
			resp := makeAPIRequest(t, "PUT", baseURL, accessToken, req)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.reason)
			var body map[string]interface{}
			_ = json.NewDecoder(resp.Body).Decode(&body)
			msg, ok := body["error_description"].(string)
			assert.True(t, ok, "the response must carry an error_description")
			assert.Equal(t, "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): "+tc.uri, msg)
		})
	}

	// The gate must not have swallowed the legitimate shapes. A private-use scheme URI is
	// hostless by design (RFC 8252 section 7.1) and an administrator has legitimate reason
	// to register one, so this is the row that catches the host rule being widened past
	// http and https.
	reqOK := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{
		"https://legit.example/cb?a=1",
		"com.example.app:/oauth2redirect/example-provider",
	}, ExpectedRedirectURIs: loaded}
	respOK := makeAPIRequest(t, "PUT", baseURL, accessToken, reqOK)
	defer func() { _ = respOK.Body.Close() }()
	assert.Equal(t, http.StatusOK, respOK.StatusCode, "valid redirect URIs must still be accepted")
}

func TestAPIClientRedirectURIsPut_NotFound_InvalidID_InvalidBody_Unauthorized(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Not found
	urlNF := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/999999/redirect-uris"
	resp := makeAPIRequest(t, "PUT", urlNF, accessToken, api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"https://example.com/cb"}, ExpectedRedirectURIs: []string{}})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	var nf map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&nf)
	if nf["error_description"] != nil {
		msg := nf["error_description"].(string)
		assert.Equal(t, "Client not found", msg)
	}

	// Invalid id (non-numeric)
	urlBad := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/abc/redirect-uris"
	resp2 := makeAPIRequest(t, "PUT", urlBad, accessToken, api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"https://example.com/cb"}, ExpectedRedirectURIs: []string{}})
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
		ClientIdentifier:         "redir-bad-body-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, client2)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client2.ID) }()

	urlIB := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client2.ID, 10) + "/redirect-uris"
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

func TestAPIClientRedirectURIsPut_InsufficientScope(t *testing.T) {
	// A valid token whose only scope is one no route grants, so the route answers 403
	accessToken := createClientCredentialsTokenWithoutRouteScope(t)

	// Create a target client with auth code enabled
	target := &record.Client{
		ClientIdentifier:         "redir-target-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	err := database.CreateClient(context.Background(), nil, target)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, target.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(target.ID, 10) + "/redirect-uris"
	reqBody := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"https://example.com/cb"}, ExpectedRedirectURIs: []string{}}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

// TestAPIClientRedirectURIsPut_PlainHTTPOnNonLoopbackRefused owns the RFC 9700 section 2.6
// save gate. Dynamic registration has refused this shape since #105; the admin API did not,
// so an administrator could save http://app.example.com/callback and the authorization
// code then travelled to it in the clear.
//
// The loopback http that RFC 8252 section 7.3 keeps working for native and MCP clients,
// and a custom scheme an administrator has legitimate reason to register (#122), save
// beside https in the same PUT: the gate must refuse exactly the URIs the RFC forbids and
// nothing else.
func TestAPIClientRedirectURIsPut_PlainHTTPOnNonLoopbackRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "redir-http-")
	baseURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	loaded := readRedirectURIs(t, accessToken, client.ID)

	refused := []struct {
		uri    string
		reason string
	}{
		{"http://app.example.com/callback", "the reported shape: a plain host over cleartext http"},
		{"http://app.example.com:8443/callback", "a port does not make the connection private"},
		{"http://192.168.1.50/callback", "a private-use IP literal is not the loopback interface"},
		{"http://[2001:db8::1]/callback", "a global IPv6 literal is not the loopback interface"},
		{"HTTP://app.example.com/callback", "the parse folds the scheme, so an uppercase HTTP is the same cleartext http"},
	}
	for _, tc := range refused {
		t.Run(tc.uri, func(t *testing.T) {
			req := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{tc.uri}, ExpectedRedirectURIs: loaded}
			resp := makeAPIRequest(t, "PUT", baseURL, accessToken, req)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.reason)
			var body map[string]interface{}
			_ = json.NewDecoder(resp.Body).Decode(&body)
			msg, ok := body["error_description"].(string)
			assert.True(t, ok, "the response must carry an error_description")
			assert.Equal(t, "Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): "+tc.uri, msg)
		})
	}

	// The gate must not have swallowed the legitimate shapes: https, RFC 8252 loopback
	// http on any port, and a custom scheme, save together in one PUT.
	reqOK := api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{
		"https://legit.example/cb",
		"http://127.0.0.1:8765/cb",
		"http://[::1]/cb",
		"http://localhost:3000/cb",
		"com.example.app:/oauth2redirect/example-provider",
	}, ExpectedRedirectURIs: loaded}
	respOK := makeAPIRequest(t, "PUT", baseURL, accessToken, reqOK)
	defer func() { _ = respOK.Body.Close() }()
	assert.Equal(t, http.StatusOK, respOK.StatusCode, "https, loopback http and custom schemes must still be accepted")
}

// TestAPIClientRedirectURIsPut_AStoredPlainHTTPURIBlocksTheSaveUntilRemoved is the other side of
// the save gate above. A plain-http URI stored before that gate receives nothing at sign-in or
// sign-out (#590), so a save that carries it back is refused by name, as an addition is, and
// nothing is written. The save that removes it goes through, and nothing deletes it on its own.
// A stored loopback http URI is no such row: it is carried back without complaint.
func TestAPIClientRedirectURIsPut_AStoredPlainHTTPURIBlocksTheSaveUntilRemoved(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "redir-legacy-http-")
	baseURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	legacy := "http://intranet.example.com/callback"
	loopbackURI := "http://127.0.0.1:8765/callback"
	for _, uri := range []string{legacy, loopbackURI, "https://compromised.example.com/callback"} {
		require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: uri}))
	}
	loaded := readRedirectURIs(t, accessToken, client.ID)

	// The compromised callback is removed and its replacement added, with the http row kept: 400
	// naming the http row, and the stored list untouched.
	resp := makeAPIRequest(t, "PUT", baseURL, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         []string{legacy, loopbackURI, "https://replacement.example.com/callback"},
		ExpectedRedirectURIs: loaded,
	})
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "a stored http URI carried back must block the save")
	assert.Equal(t, "Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): "+legacy, body["error_description"])
	assert.ElementsMatch(t, loaded, readRedirectURIs(t, accessToken, client.ID), "a refused save writes nothing")

	// The same change with the http row removed saves, the loopback http row carried back with it.
	removed := []string{loopbackURI, "https://replacement.example.com/callback"}
	resp = makeAPIRequest(t, "PUT", baseURL, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         removed,
		ExpectedRedirectURIs: loaded,
	})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "the save that removes the http URI must go through")
	assert.ElementsMatch(t, removed, readRedirectURIs(t, accessToken, client.ID))
}

// Stored rows breaking each new rule (userinfo, invalid_syntax, reserved_query_parameter, and a
// trailing U+00A0 space) can be carried back unchanged while adding a valid URI, cannot be added
// fresh or smuggled through expectedRedirectURIs, and a trailing U+00A0 row sent corrected is
// replaced in one save. A stored plain-http row with userinfo still blocks the save as
// insecure_http without repeating the URI or password (#712 decisions 6, 8, 16, 19 and 20).
func TestAPIClientRedirectURIsPut_SaveBackAndExactText(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "redir-saveback-")
	baseURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/redirect-uris"

	const (
		storedUserinfo = "https://alice:s3cr3t@app.example.com/cb"
		storedSyntax   = "https://app.example.com/cb[bad]"
		storedReserved = "https://app.example.com/cb?state=fixed"
		storedNBSP     = "https://app.example.com/cb\u00a0"
		addedValid     = "https://added.example.com/cb?mystate=1"
	)
	initial := []string{storedUserinfo, storedSyntax, storedReserved, storedNBSP}
	for _, uri := range initial {
		require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: uri}))
	}
	loaded := readRedirectURIs(t, accessToken, client.ID)
	require.ElementsMatch(t, initial, loaded)

	// Carry every stored rule-breaking row back verbatim while adding a valid URI: 200 OK and each
	// stored row survives byte for byte (including the trailing U+00A0).
	withAdded := append(append([]string{}, loaded...), addedValid)
	resp := makeAPIRequest(t, "PUT", baseURL, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         withAdded,
		ExpectedRedirectURIs: loaded,
	})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	afterAdd := readRedirectURIs(t, accessToken, client.ID)
	assert.ElementsMatch(t, withAdded, afterAdd)

	// Trying to add a new rule-breaking URI not in expectedRedirectURIs is refused 400 and leaves
	// the stored list untouched.
	resp = makeAPIRequest(t, "PUT", baseURL, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         append(append([]string{}, afterAdd...), "https://new.example.com/cb?code=1"),
		ExpectedRedirectURIs: afterAdd,
	})
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "handler.client_redirect_uris.reserved_query_parameter", body["error_code"])
	assert.ElementsMatch(t, afterAdd, readRedirectURIs(t, accessToken, client.ID))

	// Naming a rule-breaking URI in expectedRedirectURIs that is not stored answers 409 and writes
	// nothing, and omitting a stored row while carrying others back answers 409 too.
	for _, tc := range []struct {
		name     string
		wanted   []string
		expected []string
	}{
		{
			name:     "extra rule-breaking URI named in expected",
			wanted:   append(append([]string{}, afterAdd...), "https://smuggled.example.com/cb[bad]"),
			expected: append(append([]string{}, afterAdd...), "https://smuggled.example.com/cb[bad]"),
		},
		{
			name:     "expected omits a stored row",
			wanted:   []string{storedSyntax, addedValid},
			expected: []string{storedSyntax, addedValid},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conflictResp := makeAPIRequest(t, "PUT", baseURL, accessToken, api.UpdateClientRedirectURIsRequest{
				RedirectURIs:         tc.wanted,
				ExpectedRedirectURIs: tc.expected,
			})
			var errBody map[string]any
			require.NoError(t, json.NewDecoder(conflictResp.Body).Decode(&errBody))
			_ = conflictResp.Body.Close()
			assert.Equal(t, http.StatusConflict, conflictResp.StatusCode)
			assert.Equal(t, "CONCURRENT_UPDATE", errBody["error_code"])
			assert.ElementsMatch(t, afterAdd, readRedirectURIs(t, accessToken, client.ID))
		})
	}

	// Sending the trailing-U+00A0 row corrected without its trailing space replaces it in one save.
	corrected := []string{storedUserinfo, storedSyntax, storedReserved, "https://app.example.com/cb", addedValid}
	resp = makeAPIRequest(t, "PUT", baseURL, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         corrected,
		ExpectedRedirectURIs: afterAdd,
	})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.ElementsMatch(t, corrected, readRedirectURIs(t, accessToken, client.ID))

	// A stored plain-http row off loopback that also carries userinfo skips userinfo when carried
	// back and hits insecure_http without repeating the URI or password.
	const storedHTTPUserinfo = "http://alice:s3cr3t@intranet.example.com/cb"
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: storedHTTPUserinfo}))
	withHTTP := readRedirectURIs(t, accessToken, client.ID)
	resp = makeAPIRequest(t, "PUT", baseURL, accessToken, api.UpdateClientRedirectURIsRequest{
		RedirectURIs:         withHTTP,
		ExpectedRedirectURIs: withHTTP,
	})
	var httpBody map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&httpBody))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "handler.client_redirect_uris.insecure_http", httpBody["error_code"])
	assert.Equal(t, "Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).", httpBody["error_description"])
	assert.NotContains(t, httpBody["error_description"], "s3cr3t")
	assert.NotContains(t, httpBody["error_description"], "intranet.example.com")
}
