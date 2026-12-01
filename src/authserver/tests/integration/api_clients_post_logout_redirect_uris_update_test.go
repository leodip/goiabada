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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris saves a client's sign-out redirect URIs
// under the rules of the redirect URI save, and every client the admin API answers carries the list
// as postLogoutRedirectURIs (#147 decisions 4 and 5).

// readPostLogoutRedirectURIs is the client's sign-out list as GET /clients/{id} reads it, which is
// what a save sends as expectedPostLogoutRedirectURIs. Never nil, so an empty list goes on the wire
// as [].
func readPostLogoutRedirectURIs(t *testing.T, accessToken string, clientID int64) []string {
	t.Helper()
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var got api.GetClientResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	require.NotNil(t, got.Client.PostLogoutRedirectURIs, "the detail loads the list, so it reads [] rather than null when empty")
	uris := make([]string, 0, len(got.Client.PostLogoutRedirectURIs))
	for _, row := range got.Client.PostLogoutRedirectURIs {
		uris = append(uris, row.URI)
	}
	return uris
}

// storedPostLogoutRedirectURIs is the client's sign-out list as the database holds it, one entry
// per row, so a duplicate shows twice.
func storedPostLogoutRedirectURIs(t *testing.T, clientID int64) []string {
	t.Helper()
	rows, err := database.GetPostLogoutRedirectURIsByClientID(context.Background(), nil, clientID)
	require.NoError(t, err)
	uris := make([]string, 0, len(rows))
	for _, row := range rows {
		uris = append(uris, row.URI)
	}
	return uris
}

// postLogoutRedirectURIsURL is the save's address for a client.
func postLogoutRedirectURIsURL(clientID int64) string {
	return appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + "/post-logout-redirect-uris"
}

// savePostLogoutRedirectURIs sends one save and decodes the error envelope when there is one.
func savePostLogoutRedirectURIs(t *testing.T, accessToken string, clientID int64, wanted, expected []string) (int, map[string]any) {
	t.Helper()
	resp := makeAPIRequest(t, "PUT", postLogoutRedirectURIsURL(clientID), accessToken, api.UpdateClientPostLogoutRedirectURIsRequest{
		PostLogoutRedirectURIs: wanted, ExpectedPostLogoutRedirectURIs: expected})
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

// The save adds, removes and trims, answers the whole client with its new list, and leaves the
// client's redirect URIs exactly as they were: the two lists are kept apart (#147 decision 2).
func TestAPIClientPostLogoutRedirectURIsPut_SavesTheListAndLeavesTheRedirectURIsAlone(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-save-")
	callback := "https://app.example.com/callback"
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{ClientID: client.ID, URI: callback}))
	for _, uri := range []string{"https://app.example.com/bye", "https://app.example.com/retired"} {
		require.NoError(t, database.CreatePostLogoutRedirectURI(context.Background(), nil,
			&record.PostLogoutRedirectURI{ClientID: client.ID, URI: uri}))
	}
	loaded := readPostLogoutRedirectURIs(t, accessToken, client.ID)
	assert.ElementsMatch(t, []string{"https://app.example.com/bye", "https://app.example.com/retired"}, loaded)

	resp := makeAPIRequest(t, "PUT", postLogoutRedirectURIsURL(client.ID), accessToken, api.UpdateClientPostLogoutRedirectURIsRequest{
		PostLogoutRedirectURIs:         []string{"  https://app.example.com/bye  ", "https://app.example.com/signed-out?state=fixed"},
		ExpectedPostLogoutRedirectURIs: loaded,
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var answer api.UpdateClientResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&answer))
	assert.Equal(t, client.ID, answer.Client.ID)
	answered := make([]string, 0, len(answer.Client.PostLogoutRedirectURIs))
	for _, row := range answer.Client.PostLogoutRedirectURIs {
		answered = append(answered, row.URI)
		assert.Equal(t, client.ID, row.ClientID)
		assert.NotZero(t, row.ID)
		assert.NotNil(t, row.CreatedAt)
	}
	assert.ElementsMatch(t, []string{"https://app.example.com/bye", "https://app.example.com/signed-out?state=fixed"}, answered)
	require.Len(t, answer.Client.RedirectURIs, 1)
	assert.Equal(t, callback, answer.Client.RedirectURIs[0].URI)

	assert.ElementsMatch(t, []string{"https://app.example.com/bye", "https://app.example.com/signed-out?state=fixed"},
		storedPostLogoutRedirectURIs(t, client.ID))
	assert.Equal(t, []string{callback}, readRedirectURIs(t, accessToken, client.ID), "the redirect URIs are untouched")
}

// The list reaches the client listing as well as the detail.
func TestAPIClientPostLogoutRedirectURIsPut_TheListingCarriesTheList(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-list-")
	status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, []string{"https://listed.example.com/bye"}, []string{})
	require.Equal(t, http.StatusOK, status, body)

	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/admin/clients", accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var listing api.GetClientsResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&listing))
	for _, listed := range listing.Clients {
		if listed.ID != client.ID {
			continue
		}
		require.Len(t, listed.PostLogoutRedirectURIs, 1)
		assert.Equal(t, "https://listed.example.com/bye", listed.PostLogoutRedirectURIs[0].URI)
		return
	}
	t.Fatalf("client %d is not in the listing", client.ID)
}

// The bounds are the redirect URI save's, counted apart from the redirect URIs: a client already
// holding 60 redirect URIs saves 60 sign-out redirect URIs of 2048 bytes each, and one more or one
// byte more is refused with the stored list left as it was (#147 decision 4).
func TestAPIClientPostLogoutRedirectURIsPut_TheBoundsAt60And2048CountedApart(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-bounds-")
	for i := 0; i < 60; i++ {
		require.NoError(t, database.CreateRedirectURI(context.Background(), nil,
			&record.RedirectURI{ClientID: client.ID, URI: fmt.Sprintf("https://cb%02d.example.com/callback", i)}))
	}

	sixty := make([]string, 60)
	for i := range sixty {
		sixty[i] = redirectURIOfBytes(t, 2048, fmt.Sprintf("bye%02d", i))
	}
	status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, sixty, []string{})
	require.Equal(t, http.StatusOK, status, body)
	assert.ElementsMatch(t, sixty, readPostLogoutRedirectURIs(t, accessToken, client.ID))

	refusals := []struct {
		name            string
		uris            []string
		wantDescription string
	}{
		{name: "61 sign-out redirect URIs", uris: append(append([]string{}, sixty...), "https://one-more.example.com/bye"),
			wantDescription: "A client can have at most 60 sign-out redirect URIs, and this list has 61."},
		{name: "a URI of 2049 bytes", uris: []string{redirectURIOfBytes(t, 2049, "long")},
			wantDescription: "Sign-out redirect URI is too long (2049 bytes, the maximum is 2048)"},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, tc.uris, sixty)
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Regexp(t, `^handler\.client_post_logout_redirect_uris\.[a-z_]+$`, body["error_code"])
			assert.Contains(t, body["error_description"], tc.wantDescription)
			assert.ElementsMatch(t, sixty, readPostLogoutRedirectURIs(t, accessToken, client.ID), "a refused save changes nothing")
		})
	}
}

// The list as loaded is required: absent or null is refused before anything is written, naming the
// field.
func TestAPIClientPostLogoutRedirectURIsPut_TheLoadedListIsRequired(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-expected-")

	bodies := map[string]any{
		"absent": map[string]any{"postLogoutRedirectURIs": []string{"https://a.example.com/bye"}},
		"null":   map[string]any{"postLogoutRedirectURIs": []string{"https://a.example.com/bye"}, "expectedPostLogoutRedirectURIs": nil},
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", postLogoutRedirectURIsURL(client.ID), accessToken, body)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var got map[string]any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
			assert.Equal(t, "VALIDATION_ERROR", got["error_code"])
			assert.Equal(t, "expectedPostLogoutRedirectURIs is required: send the sign-out redirect URIs as you last read them, or [] if there were none.",
				got["error_description"])
			assert.Empty(t, storedPostLogoutRedirectURIs(t, client.ID))
		})
	}
}

// Two saves both read the same list, the first commits, and the second, still carrying the list as
// it was before the first, is refused 409 CONCURRENT_UPDATE with nothing written.
func TestAPIClientPostLogoutRedirectURIsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-outdated-")
	require.NoError(t, database.CreatePostLogoutRedirectURI(context.Background(), nil,
		&record.PostLogoutRedirectURI{ClientID: client.ID, URI: "https://a.example.com/bye"}))

	loadedByBoth := readPostLogoutRedirectURIs(t, accessToken, client.ID)

	status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID,
		[]string{"https://a.example.com/bye", "https://b.example.com/bye"}, loadedByBoth)
	require.Equal(t, http.StatusOK, status, body)

	status, body = savePostLogoutRedirectURIs(t, accessToken, client.ID, []string{"https://c.example.com/bye"}, loadedByBoth)
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.Contains(t, body["error_description"], "reload it")

	assert.ElementsMatch(t, []string{"https://a.example.com/bye", "https://b.example.com/bye"},
		storedPostLogoutRedirectURIs(t, client.ID), "the refused save wrote nothing")
}

// The gate asks whether the client signs users in through a browser at all: a client with neither
// redirect-based flow is refused, an implicit-only one is not. ImplicitGrantEnabled is set
// explicitly, since nil would resolve against a global setting other tests change.
func TestAPIClientPostLogoutRedirectURIsPut_TheRedirectFlowGate(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	newClient := func(t *testing.T, prefix string, implicit bool) *record.Client {
		client := &record.Client{
			ClientIdentifier:         prefix + strings.ToLower(fake.LetterN(8)),
			Enabled:                  true,
			IsPublic:                 true,
			AuthorizationCodeEnabled: false,
			ImplicitGrantEnabled:     &implicit,
		}
		require.NoError(t, database.CreateClient(context.Background(), nil, client))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
		return client
	}

	t.Run("neither flow", func(t *testing.T) {
		client := newClient(t, "signout-noflow-", false)
		status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, []string{"https://app.example.com/bye"}, []string{})
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "handler.client_post_logout_redirect_uris.no_redirect_flow", body["error_code"])
		assert.Equal(t, "Sign-out redirect URIs are used by clients that sign users in through the authorization code with PKCE flow or the implicit flow, and neither is enabled for this client.",
			body["error_description"])
		assert.Empty(t, storedPostLogoutRedirectURIs(t, client.ID))
	})

	t.Run("the implicit flow alone", func(t *testing.T) {
		client := newClient(t, "signout-implicit-", true)
		status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, []string{"https://app.example.com/bye"}, []string{})
		require.Equal(t, http.StatusOK, status, body)
		assert.Equal(t, []string{"https://app.example.com/bye"}, storedPostLogoutRedirectURIs(t, client.ID))
	})
}

// Each entry rule refuses its shape with the sign-out list's own sentence, and the shapes the rules
// admit save together: https with a query carrying state, loopback http on each spelling and any
// port, and a custom scheme (#147 decision 4).
func TestAPIClientPostLogoutRedirectURIsPut_TheEntryRules(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-rules-")

	refused := []struct {
		uris            []string
		wantCode        string
		wantDescription string
	}{
		{[]string{"https://dup.example/bye", " https://dup.example/bye "}, "duplicate", "Duplicate sign-out redirect URIs are not allowed"},
		{[]string{"  "}, "empty", "Sign-out redirect URI cannot be empty"},
		{[]string{"not-a-url"}, "invalid", "Invalid sign-out redirect URI: not-a-url"},
		{[]string{"//evil.example/bye"}, "not_absolute", "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): //evil.example/bye"},
		{[]string{"https:///evil.example/bye"}, "not_absolute", "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https:///evil.example/bye"},
		{[]string{"https://:443/return"}, "not_absolute", "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://:443/return"},
		{[]string{"https://:/return"}, "not_absolute", "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://:/return"},
		{[]string{"http://:80/return"}, "not_absolute", "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): http://:80/return"},
		{[]string{"https://app.example/bye#done"}, "not_absolute", "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://app.example/bye#done"},
		{[]string{"com.example.app:%zz"}, "not_absolute", "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): com.example.app:%zz"},
		{[]string{"http://app.example.com/bye"}, "insecure_http", "Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): http://app.example.com/bye"},
		{[]string{"http://192.168.1.50/bye"}, "insecure_http", "Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): http://192.168.1.50/bye"},
		{[]string{"HTTP://app.example.com/bye"}, "insecure_http", "Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): HTTP://app.example.com/bye"},
	}
	for _, tc := range refused {
		t.Run(tc.uris[0], func(t *testing.T) {
			status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, tc.uris, []string{})
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "handler.client_post_logout_redirect_uris."+tc.wantCode, body["error_code"])
			assert.Equal(t, tc.wantDescription, body["error_description"])
			assert.Empty(t, storedPostLogoutRedirectURIs(t, client.ID))
		})
	}

	admitted := []string{
		"https://app.example.com/bye?state=fixed",
		"http://127.0.0.1:8765/bye",
		"http://[::1]/bye",
		"http://localhost:3000/bye",
		"com.example.app:/signed-out",
	}
	status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, admitted, []string{})
	require.Equal(t, http.StatusOK, status, body)
	assert.ElementsMatch(t, admitted, storedPostLogoutRedirectURIs(t, client.ID))
}

// A stored plain-http sign-out redirect URI receives nothing at sign-out (#590), so a save that
// carries it back is refused by name, as an addition is, and nothing is written. The save that
// removes it goes through, and nothing deletes it on its own. A stored loopback http URI is no such
// row: it is carried back without complaint.
func TestAPIClientPostLogoutRedirectURIsPut_AStoredPlainHTTPURIBlocksTheSaveUntilRemoved(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-legacy-http-")
	legacy := "http://intranet.example.com/bye"
	loopbackURI := "http://127.0.0.1:8765/bye"
	for _, uri := range []string{legacy, loopbackURI, "https://retired.example.com/bye"} {
		require.NoError(t, database.CreatePostLogoutRedirectURI(context.Background(), nil,
			&record.PostLogoutRedirectURI{ClientID: client.ID, URI: uri}))
	}
	loaded := readPostLogoutRedirectURIs(t, accessToken, client.ID)

	// The retired entry is swapped for its replacement with the http row kept: 400 naming the http
	// row, and the stored list untouched.
	kept := []string{legacy, loopbackURI, "https://replacement.example.com/bye"}
	status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, kept, loaded)
	assert.Equal(t, http.StatusBadRequest, status, "a stored http URI carried back must block the save")
	assert.Equal(t, "Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): "+legacy,
		body["error_description"])
	assert.ElementsMatch(t, loaded, storedPostLogoutRedirectURIs(t, client.ID), "a refused save writes nothing")

	// The same change with the http row removed saves, the loopback http row carried back with it.
	removed := []string{loopbackURI, "https://replacement.example.com/bye"}
	status, body = savePostLogoutRedirectURIs(t, accessToken, client.ID, removed, loaded)
	require.Equal(t, http.StatusOK, status, body)
	assert.ElementsMatch(t, removed, storedPostLogoutRedirectURIs(t, client.ID))
}

// Stored sign-out redirect URIs breaking userinfo, invalid_syntax or ending in U+00A0 can be
// carried back unchanged while adding a valid URI, cannot be smuggled through
// expectedPostLogoutRedirectURIs, and a trailing-U+00A0 row sent corrected is replaced in one
// save. A stored plain-http row with userinfo still blocks the save as insecure_http without
// repeating the URI or password (#712 decisions 2, 6, 8, 16, 19 and 20).
func TestAPIClientPostLogoutRedirectURIsPut_SaveBackAndExactText(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-saveback-")

	const (
		storedUserinfo = "https://alice:s3cr3t@app.example.com/bye"
		storedSyntax   = "https://app.example.com/bye[bad]"
		storedNBSP     = "https://app.example.com/bye\u00a0"
		addedValid     = "https://added.example.com/bye?state=fixed"
	)
	initial := []string{storedUserinfo, storedSyntax, storedNBSP}
	for _, uri := range initial {
		require.NoError(t, database.CreatePostLogoutRedirectURI(context.Background(), nil,
			&record.PostLogoutRedirectURI{ClientID: client.ID, URI: uri}))
	}
	loaded := readPostLogoutRedirectURIs(t, accessToken, client.ID)
	require.ElementsMatch(t, initial, loaded)

	// Carry every stored rule-breaking row back verbatim while adding a valid URI (with state=fixed).
	withAdded := append(append([]string{}, loaded...), addedValid)
	status, body := savePostLogoutRedirectURIs(t, accessToken, client.ID, withAdded, loaded)
	require.Equal(t, http.StatusOK, status, body)
	afterAdd := readPostLogoutRedirectURIs(t, accessToken, client.ID)
	assert.ElementsMatch(t, withAdded, afterAdd)

	// Adding a new rule-breaking sign-out URI not in expected is refused 400.
	status, body = savePostLogoutRedirectURIs(t, accessToken, client.ID,
		append(append([]string{}, afterAdd...), "https://new.example.com/bye[bad]"), afterAdd)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "handler.client_post_logout_redirect_uris.invalid_syntax", body["error_code"])
	assert.ElementsMatch(t, afterAdd, storedPostLogoutRedirectURIs(t, client.ID))

	// Naming an unstored rule-breaking URI in expected answers 409 and writes nothing.
	status, body = savePostLogoutRedirectURIs(t, accessToken, client.ID,
		append(append([]string{}, afterAdd...), "https://smuggled.example.com/bye[bad]"),
		append(append([]string{}, afterAdd...), "https://smuggled.example.com/bye[bad]"))
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.ElementsMatch(t, afterAdd, storedPostLogoutRedirectURIs(t, client.ID))

	// Sending the trailing-U+00A0 row corrected replaces it in one save.
	corrected := []string{storedUserinfo, storedSyntax, "https://app.example.com/bye", addedValid}
	status, body = savePostLogoutRedirectURIs(t, accessToken, client.ID, corrected, afterAdd)
	require.Equal(t, http.StatusOK, status, body)
	assert.ElementsMatch(t, corrected, storedPostLogoutRedirectURIs(t, client.ID))

	// A stored plain-http row with userinfo carried back is refused as insecure_http without URI.
	const storedHTTPUserinfo = "http://alice:s3cr3t@intranet.example.com/bye"
	require.NoError(t, database.CreatePostLogoutRedirectURI(context.Background(), nil,
		&record.PostLogoutRedirectURI{ClientID: client.ID, URI: storedHTTPUserinfo}))
	withHTTP := readPostLogoutRedirectURIs(t, accessToken, client.ID)
	status, body = savePostLogoutRedirectURIs(t, accessToken, client.ID, withHTTP, withHTTP)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "handler.client_post_logout_redirect_uris.insecure_http", body["error_code"])
	assert.Equal(t, "Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).", body["error_description"])
	assert.NotContains(t, body["error_description"], "s3cr3t")
	assert.NotContains(t, body["error_description"], "intranet.example.com")
}

// A committed save leaves one updated_post_logout_redirect_uris row naming the client and the caller;
// a refused one leaves none.
func TestAPIClientPostLogoutRedirectURIsPut_TheSaveIsAudited(t *testing.T) {
	requireDatabaseAuditLogs(t)
	accessToken, caller := createAdminClientWithToken(t)
	client := newRedirectURIsClient(t, "signout-audit-")

	resp, requestID := sendAdmin(t, accessToken, http.MethodPut, fmt.Sprintf("/api/v1/admin/clients/%d/post-logout-redirect-uris", client.ID),
		map[string]any{"postLogoutRedirectURIs": []string{"https://app.example.com/bye"}, "expectedPostLogoutRedirectURIs": []string{}})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []map[string]any{{"client_id": float64(client.ID), "logged_in_user": caller.ClientIdentifier}},
		auditRows(t, accessToken, "updated_post_logout_redirect_uris", requestID))

	resp, requestID = sendAdmin(t, accessToken, http.MethodPut, fmt.Sprintf("/api/v1/admin/clients/%d/post-logout-redirect-uris", client.ID),
		map[string]any{"postLogoutRedirectURIs": []string{"http://app.example.com/bye"}, "expectedPostLogoutRedirectURIs": []string{"https://app.example.com/bye"}})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Empty(t, auditRows(t, accessToken, "updated_post_logout_redirect_uris", requestID))
}

// The request's own refusals, and the route's scope.
func TestAPIClientPostLogoutRedirectURIsPut_NotFound_InvalidID_InvalidBody_Unauthorized_InsufficientScope(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	status, body := savePostLogoutRedirectURIs(t, accessToken, 999999, []string{"https://example.com/bye"}, []string{})
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "Client not found", body["error_description"])

	resp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/admin/clients/abc/post-logout-redirect-uris", accessToken,
		api.UpdateClientPostLogoutRedirectURIsRequest{PostLogoutRedirectURIs: []string{}, ExpectedPostLogoutRedirectURIs: []string{}})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var bad map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&bad))
	assert.Equal(t, "Invalid client ID", bad["error_description"])

	client := newRedirectURIsClient(t, "signout-request-")
	httpClient := createHTTPClient(t)

	req, err := http.NewRequest("PUT", postLogoutRedirectURIsURL(client.ID), nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	emptyBody, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = emptyBody.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, emptyBody.StatusCode)
	var invalid map[string]any
	require.NoError(t, json.NewDecoder(emptyBody.Body).Decode(&invalid))
	assert.Equal(t, "Invalid request body", invalid["error_description"])

	unauthenticated, err := http.NewRequest("PUT", postLogoutRedirectURIsURL(client.ID), nil)
	require.NoError(t, err)
	noToken, err := httpClient.Do(unauthenticated)
	require.NoError(t, err)
	defer func() { _ = noToken.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, noToken.StatusCode)

	wrongScope := createClientCredentialsTokenWithoutRouteScope(t)
	forbidden := makeAPIRequest(t, "PUT", postLogoutRedirectURIsURL(client.ID), wrongScope,
		api.UpdateClientPostLogoutRedirectURIsRequest{PostLogoutRedirectURIs: []string{"https://example.com/bye"}, ExpectedPostLogoutRedirectURIs: []string{}})
	defer func() { _ = forbidden.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, forbidden.StatusCode)
	assert.Empty(t, storedPostLogoutRedirectURIs(t, client.ID))
}
