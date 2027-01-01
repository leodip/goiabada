package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func expectedSettingsFromClient(c *record.Client) *api.ExpectedClientSettings {
	return &api.ExpectedClientSettings{
		DisabledSignInMethods:    []string{},
		ClientIdentifier:         c.ClientIdentifier,
		Description:              c.Description,
		WebsiteURL:               c.WebsiteURL,
		PrivacyPolicyURL:         c.PrivacyPolicyURL,
		TermsOfServiceURL:        c.TermsOfServiceURL,
		DisplayName:              c.DisplayName,
		Enabled:                  c.Enabled,
		ConsentRequired:          c.ConsentRequired,
		RememberConsent:          c.RememberConsent,
		ShowLogo:                 c.ShowLogo,
		ShowDisplayName:          c.ShowDisplayName,
		ShowDescription:          c.ShowDescription,
		ShowWebsiteURL:           c.ShowWebsiteURL,
		DefaultACRLevel:          string(c.DefaultACRLevel),
		AllowRememberedBrowser:   c.AllowRememberedBrowser,
		IsPublic:                 c.IsPublic,
		AuthorizationCodeEnabled: c.AuthorizationCodeEnabled,
	}
}

func expectedSettingsFromClientByID(t *testing.T, clientID int64) *api.ExpectedClientSettings {
	t.Helper()
	stored, err := database.GetClientByID(context.Background(), nil, clientID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	return expectedSettingsFromClient(stored)
}

func expectedSettingsFromClientResponse(c api.ClientResponse) *api.ExpectedClientSettings {
	return &api.ExpectedClientSettings{
		DisabledSignInMethods:    append([]string{}, c.DisabledSignInMethods...),
		ClientIdentifier:         c.ClientIdentifier,
		Description:              c.Description,
		WebsiteURL:               c.WebsiteURL,
		PrivacyPolicyURL:         c.PrivacyPolicyURL,
		TermsOfServiceURL:        c.TermsOfServiceURL,
		DisplayName:              c.DisplayName,
		Enabled:                  c.Enabled,
		ConsentRequired:          c.ConsentRequired,
		RememberConsent:          c.RememberConsent,
		ShowLogo:                 c.ShowLogo,
		ShowDisplayName:          c.ShowDisplayName,
		ShowDescription:          c.ShowDescription,
		ShowWebsiteURL:           c.ShowWebsiteURL,
		DefaultACRLevel:          c.DefaultACRLevel,
		AllowRememberedBrowser:   c.AllowRememberedBrowser,
		IsPublic:                 c.IsPublic,
		AuthorizationCodeEnabled: c.AuthorizationCodeEnabled,
	}
}

// TestAPIClientUpdatePut_Success verifies a successful update including ACR change when auth code is enabled
func TestAPIClientUpdatePut_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create a client with authorization code enabled so defaultAcrLevel applies
	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	updateReq := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier + "-upd",
		Description:      "  Updated description  ",
		WebsiteURL:       "https://example.com",
		Enabled:          !client.Enabled,
		ConsentRequired:  !client.ConsentRequired,
		DefaultACRLevel:  "urn:goiabada:level1",
		ExpectedSettings: expectedSettingsFromClient(client),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var updateResp api.UpdateClientResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)

	// Response reflects updates (description trimmed by sanitizer)
	assert.Equal(t, updateReq.ClientIdentifier, updateResp.Client.ClientIdentifier)
	assert.Equal(t, "Updated description", updateResp.Client.Description)
	assert.Equal(t, "https://example.com", updateResp.Client.WebsiteURL)
	assert.Equal(t, updateReq.Enabled, updateResp.Client.Enabled)
	assert.Equal(t, updateReq.ConsentRequired, updateResp.Client.ConsentRequired)
	assert.Equal(t, updateReq.DefaultACRLevel, updateResp.Client.DefaultACRLevel)

	// Verify DB persisted changes
	refreshed, err2 := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err2)
	assert.NotNil(t, refreshed)
	assert.Equal(t, updateReq.ClientIdentifier, refreshed.ClientIdentifier)
	assert.Equal(t, "Updated description", refreshed.Description)
	assert.Equal(t, "https://example.com", refreshed.WebsiteURL)
	assert.Equal(t, updateReq.Enabled, refreshed.Enabled)
	assert.Equal(t, updateReq.ConsentRequired, refreshed.ConsentRequired)
	assert.Equal(t, record.ACRLevel1, refreshed.DefaultACRLevel)
}

func TestAPIClientUpdatePut_LegacyExpectedSettings(t *testing.T) {
	token, _ := createAdminClientWithToken(t)
	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// v1.16 callers send the original 17 fields, without either list of methods.
	raw, err := json.Marshal(expectedSettingsFromClient(client))
	require.NoError(t, err)
	var expected map[string]any
	require.NoError(t, json.Unmarshal(raw, &expected))
	delete(expected, "disabledSignInMethods")
	require.Len(t, expected, 17)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, token, map[string]any{
		"clientIdentifier":  client.ClientIdentifier,
		"description":       "Legacy update",
		"displayName":       client.DisplayName,
		"websiteUrl":        client.WebsiteURL,
		"privacyPolicyUrl":  client.PrivacyPolicyURL,
		"termsOfServiceUrl": client.TermsOfServiceURL,
		"showLogo":          client.ShowLogo,
		"showDisplayName":   client.ShowDisplayName,
		"showDescription":   client.ShowDescription,
		"showWebsiteUrl":    client.ShowWebsiteURL,
		"enabled":           client.Enabled,
		"consentRequired":   client.ConsentRequired,
		"expectedSettings":  expected,
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var saved api.UpdateClientResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&saved))
	assert.Equal(t, "Legacy update", saved.Client.Description)
	assert.Equal(t, []string{}, saved.Client.DisabledSignInMethods)
}

func TestAPIClientUpdatePut_ValidationErrors(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	cases := []struct {
		name           string
		req            api.UpdateClientSettingsRequest
		expectedStatus int
		expectedMsg    string
	}{
		{"empty identifier", api.UpdateClientSettingsRequest{ClientIdentifier: "", Description: "desc", ExpectedSettings: expectedSettingsFromClient(client)}, http.StatusBadRequest, "Client identifier is required"},
		{"desc too long", api.UpdateClientSettingsRequest{ClientIdentifier: client.ClientIdentifier, Description: strings.Repeat("a", 101), ExpectedSettings: expectedSettingsFromClient(client)}, http.StatusBadRequest, "maximum length of 100 characters"},
		{"invalid identifier format", api.UpdateClientSettingsRequest{ClientIdentifier: "invalid id", Description: "x", ExpectedSettings: expectedSettingsFromClient(client)}, http.StatusBadRequest, "Invalid identifier format"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
			resp := makeAPIRequest(t, "PUT", url, accessToken, tc.req)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
			var body map[string]interface{}
			err := json.NewDecoder(resp.Body).Decode(&body)
			require.NoError(t, err)
			msg := body["error_description"].(string)
			assert.Contains(t, msg, tc.expectedMsg)
		})
	}
}

func TestAPIClientUpdatePut_DuplicateIdentifier(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	a := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, a.ID) }()
	b := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, b.ID) }()

	// Try to update B to use A's identifier
	updateReq := api.UpdateClientSettingsRequest{ClientIdentifier: a.ClientIdentifier, Description: "upd", ExpectedSettings: expectedSettingsFromClient(b)}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(b.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]interface{}
	err := json.NewDecoder(resp.Body).Decode(&body)
	require.NoError(t, err)
	msg := body["error_description"].(string)
	assert.Contains(t, msg, "already in use")
}

func TestAPIClientUpdatePut_SameIdentifierAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	updateReq := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier, // same identifier
		Description:      "Updated",
		Enabled:          client.Enabled,
		ConsentRequired:  client.ConsentRequired,
		ExpectedSettings: expectedSettingsFromClient(client),
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// A rename onto a resource's identifier is refused for the same reason the create is (#151); an
// unchanged identifier that already names a resource is a row from before the check existed, and
// the test below holds that it stays editable.
func TestAPIClientUpdatePut_OntoAResourceIdentifier(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()
	existing := createTestResource(t, "resource-held-"+strings.ToLower(fake.LetterN(8)), "Holds the identifier")
	defer func() { _ = database.DeleteResource(context.Background(), nil, existing.ID) }()

	updateReq := api.UpdateClientSettingsRequest{ClientIdentifier: existing.ResourceIdentifier, Description: "upd", ExpectedSettings: expectedSettingsFromClient(client)}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "The client identifier is already in use by a resource.", errResp.ErrorDescription)
}

// A row that already holds a collision, from before the check existed, keeps its other edits:
// the check fires only on an identifier the request actually changes (#151). The fixture is
// written straight to the database, because the handler now refuses to create the collision
// this row is.
func TestAPIClientUpdatePut_UnchangedIdentifierNamingAResource(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()
	existing := createTestResource(t, client.ClientIdentifier, "Names the client")
	defer func() { _ = database.DeleteResource(context.Background(), nil, existing.ID) }()

	updateReq := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier, // unchanged, though it names the resource above
		Description:      "Still editable",
		Enabled:          client.Enabled,
		ConsentRequired:  client.ConsentRequired,
		ExpectedSettings: expectedSettingsFromClient(client),
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestAPIClientUpdatePut_NotFoundAndInvalidID(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Not found
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/99999"
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier: "valid-ident",
		Description:      "x",
		ExpectedSettings: &api.ExpectedClientSettings{DisabledSignInMethods: []string{}, ClientIdentifier: "valid-ident"},
	})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	var nf map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&nf)
	if nf["error_description"] != nil {
		msg := nf["error_description"].(string)
		assert.Contains(t, msg, "Client not found")
	}

	// Invalid id cases
	cases := []struct {
		name   string
		id     string
		status int
	}{
		{"non-numeric", "abc", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + tc.id
			resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientSettingsRequest{ClientIdentifier: "valid-ident", Description: "x"})
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, tc.status, resp.StatusCode)
			var body map[string]interface{}
			_ = json.NewDecoder(resp.Body).Decode(&body)
			if body["error_description"] != nil {
				msg := body["error_description"].(string)
				assert.Contains(t, msg, "Invalid client ID")
			}
		})
	}
}

func TestAPIClientUpdatePut_InvalidRequestBodyAndUnauthorized(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// Invalid body
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error_description"] != nil {
		msg := body["error_description"].(string)
		assert.Contains(t, msg, "Invalid request body")
	}

	// Unauthorized
	req2, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	resp2, err := httpClient.Do(req2)
	require.NoError(t, err)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
}

func TestAPIClientUpdatePut_ACRRuleEnforcement(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Client with auth code disabled
	client := createTestClientUnique(t, false)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// Attempt to set DefaultACRLevel when not applicable should be rejected
	updateReq := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier,
		Description:      client.Description,
		Enabled:          client.Enabled,
		ConsentRequired:  client.ConsentRequired,
		DefaultACRLevel:  "urn:goiabada:level2_mandatory",
		ExpectedSettings: expectedSettingsFromClient(client),
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error_description"] != nil {
		msg := body["error_description"].(string)
		assert.Contains(t, msg, "Default ACR level is not applicable")
	}
}

func TestAPIClientUpdatePut_WhitespaceHandling(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// With whitespace around identifier should fail validation
	badReq := api.UpdateClientSettingsRequest{
		ClientIdentifier: "  " + client.ClientIdentifier + "  ",
		Description:      "  Spaced desc  ",
		ExpectedSettings: expectedSettingsFromClient(client),
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, badReq)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error_description"] != nil {
		msg := body["error_description"].(string)
		assert.Contains(t, msg, "Invalid identifier format")
	}

	// Trimmed identifier should succeed; description should be trimmed
	goodReq := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier,
		Description:      "  Spaced desc  ",
		ExpectedSettings: expectedSettingsFromClient(client),
	}
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, goodReq)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)
	var updateResp api.UpdateClientResponse
	err := json.NewDecoder(resp2.Body).Decode(&updateResp)
	require.NoError(t, err)
	assert.Equal(t, "Spaced desc", updateResp.Client.Description)
}

func TestAPIClientUpdatePut_SystemLevelClientAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Find admin-console-client id via list
	listURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "GET", listURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var listResp api.GetClientsResponse
	err := json.NewDecoder(resp.Body).Decode(&listResp)
	require.NoError(t, err)

	var sysID int64
	for _, c := range listResp.Clients {
		if c.ClientIdentifier == "admin-console-client" {
			sysID = c.ID
			break
		}
	}
	if sysID == 0 {
		t.Skip("system-level client not found")
	}

	// Update with same identifier (should succeed)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(sysID, 10)
	reqBody := api.UpdateClientSettingsRequest{
		ClientIdentifier: "admin-console-client",
		Description:      "Updated description",
		Enabled:          true,
		ExpectedSettings: expectedSettingsFromClientByID(t, sysID),
	}
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)

	var updatedClient api.GetClientResponse
	err = json.NewDecoder(resp2.Body).Decode(&updatedClient)
	require.NoError(t, err)
	assert.Equal(t, "admin-console-client", updatedClient.Client.ClientIdentifier)
	assert.Equal(t, "Updated description", updatedClient.Client.Description)
}

// The system-level client's identifier cannot change either, and a new identifier that is taken
// or malformed is refused for that reason rather than for its format or its uniqueness (#522).
func TestAPIClientUpdatePut_SystemLevelClientIdentifierChangeBlocked(t *testing.T) {
	accessToken, adminClient := createAdminClientWithToken(t)

	// Find admin-console-client id via list
	listURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "GET", listURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var listResp api.GetClientsResponse
	err := json.NewDecoder(resp.Body).Decode(&listResp)
	require.NoError(t, err)

	var sysID int64
	for _, c := range listResp.Clients {
		if c.ClientIdentifier == "admin-console-client" {
			sysID = c.ID
			break
		}
	}
	if sysID == 0 {
		t.Skip("system-level client not found")
	}

	testCases := []struct {
		name          string
		newIdentifier string
	}{
		{name: "a free identifier", newIdentifier: "different-identifier"},
		{name: "a taken identifier", newIdentifier: adminClient.ClientIdentifier},
		{name: "a malformed identifier", newIdentifier: "not a valid identifier"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(sysID, 10)
			reqBody := api.UpdateClientSettingsRequest{
				ClientIdentifier: tc.newIdentifier,
				Description:      "test",
				ExpectedSettings: expectedSettingsFromClientByID(t, sysID),
			}
			resp2 := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
			defer func() { _ = resp2.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)

			var errResp api.ErrorResponse
			err := json.NewDecoder(resp2.Body).Decode(&errResp)
			require.NoError(t, err)
			assert.Equal(t, "handler.client.system_level_identifier_fixed", errResp.ErrorCode)
			assert.Equal(t, "The identifier of a system-level client cannot be changed.", errResp.ErrorDescription)
		})
	}
}

// TestAPIClientUpdatePut_SelfRegisteredClientIdentifierChangeBlocked is decision 16's D half. Until
// created_via_dcr existed, the dcr_ prefix was the only record that a client had registered itself,
// and this endpoint would rename any client that was not the admin console's own. A self-registered
// client renamed that way is invisible to migration 000029's backfill, so it keeps consent off and
// goes on issuing codes with no consent screen, which is the defect this whole change exists to
// remove.
//
// The refusal names the real reason whatever the new identifier is: one that is taken or malformed
// is refused because the identifier cannot change at all, not for its format or its uniqueness,
// which would suggest another identifier might be accepted (#522).
func TestAPIClientUpdatePut_SelfRegisteredClientIdentifierChangeBlocked(t *testing.T) {
	enableDCR(t)

	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		name          string
		newIdentifier string
	}{
		{name: "a free identifier", newIdentifier: "looks-administrator-created"},
		{name: "a taken identifier", newIdentifier: "admin-console-client"},
		{name: "a malformed identifier", newIdentifier: "not a valid identifier"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := registerDCRClient(t, "Renameable Portal", "https://dcr-rename.example.com/callback")
			defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
			reqBody := api.UpdateClientSettingsRequest{
				ClientIdentifier: tc.newIdentifier,
				Description:      "renamed",
				ExpectedSettings: expectedSettingsFromClient(client),
			}
			resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

			var errResp api.ErrorResponse
			err := json.NewDecoder(resp.Body).Decode(&errResp)
			require.NoError(t, err)
			assert.Equal(t, "handler.client.self_registered_identifier_fixed", errResp.ErrorCode)
			assert.Equal(t, "The identifier of a self-registered client cannot be changed.", errResp.ErrorDescription)

			// The refusal has to leave the row alone as well as answer 400: a guard that rejects the
			// response after writing the rename would report a block it did not perform.
			refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
			require.NoError(t, err)
			assert.Equal(t, client.ClientIdentifier, refreshed.ClientIdentifier)
			assert.Equal(t, client.Description, refreshed.Description,
				"and nothing else in the refused request lands either")
		})
	}
}

// TestAPIClientUpdatePut_SelfRegisteredClientRemainsEditable owns two properties that both have to
// hold for the escape hatch to exist, and it is the case that fails if either is lost.
//
// The first is decision 16's guard being a rename block rather than an update block. Consent
// required is what decision 1 rejected a global setting in favour of, precisely because an
// administrator can untick it on one client they have reviewed, so a guard that refused the update
// outright would take the remedy away along with the risk.
//
// The second is decision 17. A self-registered client's identifier is "dcr_" plus a UUID, which is
// 40 characters, and IdentifierValidator.Validate caps an identifier at 38. While the update re-checked an
// unchanged identifier, that arithmetic rejected every update to every self-registered client, so
// this screen could not save anything at all: not consent, not Enabled, nothing. The length is
// asserted here rather than assumed, because it is the whole reason the check has to be
// conditional and a shorter generated identifier would quietly retire the regression.
func TestAPIClientUpdatePut_SelfRegisteredClientRemainsEditable(t *testing.T) {
	enableDCR(t)

	accessToken, _ := createAdminClientWithToken(t)
	client := registerDCRClient(t, "Reviewed Portal", "https://dcr-reviewed.example.com/callback")
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()
	assert.True(t, client.ConsentRequired, "registration turns consent on, which is what is being turned off here")
	assert.Greater(t, len(client.ClientIdentifier), 38,
		"a generated identifier is longer than IdentifierValidator.Validate accepts, which is what makes this the regression guard")

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	reqBody := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier, // unchanged, which is all the guard asks
		Description:      "an administrator reviewed this one",
		DisplayName:      "Reviewed Portal",
		ShowDisplayName:  true,
		Enabled:          true,
		ConsentRequired:  false,
		ExpectedSettings: expectedSettingsFromClient(client),
	}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.False(t, refreshed.ConsentRequired, "an administrator can still untick consent for a client they reviewed")
	assert.Equal(t, "Reviewed Portal", refreshed.DisplayName)
	assert.True(t, refreshed.CreatedViaDCR, "and how it was created is not something the update can rewrite")
}

func TestAPIClientUpdatePut_WebsiteURLValidation(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	apiURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)

	cases := []struct {
		name           string
		websiteURL     string
		expectedStatus int
		expectedMsg    string
	}{
		{"valid https URL", "https://example.com", http.StatusOK, ""},
		{"valid http URL", "http://example.com", http.StatusOK, ""},
		{"empty string (optional)", "", http.StatusOK, ""},
		{"too long", "https://example.com/" + strings.Repeat("a", 237), http.StatusBadRequest, "cannot exceed a maximum length of 256"},
		{"invalid scheme ftp", "ftp://example.com", http.StatusBadRequest, "must use http or https scheme"},
		{"malformed URL", "not-a-url", http.StatusBadRequest, "Invalid website URL"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := api.UpdateClientSettingsRequest{
				ClientIdentifier: client.ClientIdentifier,
				Description:      client.Description,
				WebsiteURL:       tc.websiteURL,
				Enabled:          client.Enabled,
				ConsentRequired:  client.ConsentRequired,
				ExpectedSettings: expectedSettingsFromClientByID(t, client.ID),
			}
			resp := makeAPIRequest(t, "PUT", apiURL, accessToken, req)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, tc.expectedStatus, resp.StatusCode)

			if tc.expectedStatus == http.StatusOK {
				var updateResp api.UpdateClientResponse
				err := json.NewDecoder(resp.Body).Decode(&updateResp)
				require.NoError(t, err)
				assert.Equal(t, tc.websiteURL, updateResp.Client.WebsiteURL)

				// Verify DB persistence
				refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
				require.NoError(t, err)
				assert.Equal(t, tc.websiteURL, refreshed.WebsiteURL)
			} else {
				var body map[string]interface{}
				err := json.NewDecoder(resp.Body).Decode(&body)
				require.NoError(t, err)
				msg := body["error_description"].(string)
				assert.Contains(t, msg, tc.expectedMsg)
			}
		})
	}
}

func TestAPIClientUpdatePut_InvalidDefaultACRLevelValue(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	reqBody := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier,
		Description:      client.Description,
		DefaultACRLevel:  "invalid-acr",
		ExpectedSettings: expectedSettingsFromClient(client),
	}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error_description"] != nil {
		msg := body["error_description"].(string)
		assert.Contains(t, msg, "Invalid default ACR level")
	}
}

func TestAPIClientUpdatePut_InsufficientScope(t *testing.T) {
	// A valid token whose only scope is one no route grants, so the route answers 403
	accessToken := createClientCredentialsTokenWithoutRouteScope(t)

	// Create a target client to attempt updating
	target := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, target.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(target.ID, 10)
	reqBody := api.UpdateClientSettingsRequest{ClientIdentifier: target.ClientIdentifier, Description: "x"}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

// helper to create a client directly in DB
func createTestClientUnique(t *testing.T, authCodeEnabled bool) *record.Client {
	t.Helper()
	ident := "test-client-" + strings.ToLower(fake.LetterN(10))
	client := &record.Client{
		ClientIdentifier:         ident,
		Description:              "Test client",
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: authCodeEnabled,
		ClientCredentialsEnabled: false,
		DefaultACRLevel:          record.ACRLevel2Optional,
	}
	err := database.CreateClient(context.Background(), nil, client)
	assert.NoError(t, err)
	return client
}

// TestAPIClientUpdatePut_AngleBracketsRejected covers the update handler's own checks: they are a
// separate wiring point from the create handler's, so a check deleted from one would be invisible
// to a case on the other (#275).
func TestAPIClientUpdatePut_AngleBracketsRejected(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)

	cases := []struct {
		name     string
		body     api.UpdateClientSettingsRequest
		wantCode string
	}{
		{"description", api.UpdateClientSettingsRequest{
			ClientIdentifier: client.ClientIdentifier,
			Description:      "<b>bold</b>",
			DefaultACRLevel:  "urn:goiabada:level1",
			ExpectedSettings: expectedSettingsFromClient(client),
		}, "validator.description.angle_brackets"},
		{"display name", api.UpdateClientSettingsRequest{
			ClientIdentifier: client.ClientIdentifier,
			DisplayName:      "Acme <the third>",
			DefaultACRLevel:  "urn:goiabada:level1",
			ExpectedSettings: expectedSettingsFromClient(client),
		}, "validator.display_name.angle_brackets"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", endpoint, accessToken, tc.body)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errResp api.ErrorResponse
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			assert.Equal(t, tc.wantCode, errResp.ErrorCode)

			// Refused before the write, so the row is untouched.
			stored, err := database.GetClientByID(context.Background(), nil, client.ID)
			require.NoError(t, err)
			assert.Equal(t, client.Description, stored.Description)
			assert.Equal(t, client.DisplayName, stored.DisplayName)
		})
	}
}

// TestAPIClientUpdatePut_AmpersandsAndQuotesStoredVerbatim is the accepted twin.
func TestAPIClientUpdatePut_AmpersandsAndQuotesStoredVerbatim(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	updateReq := api.UpdateClientSettingsRequest{
		ClientIdentifier: client.ClientIdentifier,
		Description:      `R&D "phase 2"`,
		DisplayName:      `Tom & Jerry`,
		DefaultACRLevel:  "urn:goiabada:level1",
		ExpectedSettings: expectedSettingsFromClient(client),
	}

	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	resp := makeAPIRequest(t, "PUT", endpoint, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var updateResp api.UpdateClientResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)
	assert.Equal(t, `R&D "phase 2"`, updateResp.Client.Description)
	assert.Equal(t, `Tom & Jerry`, updateResp.Client.DisplayName)

	stored, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, `R&D "phase 2"`, stored.Description)
	assert.Equal(t, `Tom & Jerry`, stored.DisplayName)
}

// TestAPIClientUpdatePut_SelfRegisteredClientCanEnableAllowRememberedBrowser verifies that a
// dynamically registered client starts with allowRememberedBrowser=false and an administrator can
// enable it, preserve it when omitting the field, and see the committed values in responses and
// updated_client_settings audit logs (#1168 decisions 4 and 5).
func TestAPIClientUpdatePut_SelfRegisteredClientCanEnableAllowRememberedBrowser(t *testing.T) {
	enableDCR(t)
	requireDatabaseAuditLogs(t)

	accessToken, adminClient := createAdminClientWithToken(t)
	client := registerDCRClient(t, "DCR Remember Browser App", "https://dcr-rb.example.com/callback")
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	require.False(t, client.AllowRememberedBrowser, "DCR clients must start with allowRememberedBrowser=false")

	path := "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)

	// Enable allowRememberedBrowser on the DCR client.
	putResp, requestID := sendAdmin(t, accessToken, http.MethodPut, path, map[string]any{
		"clientIdentifier":       client.ClientIdentifier,
		"description":            "Reviewed for remembered browser",
		"displayName":            client.DisplayName,
		"websiteUrl":             client.WebsiteURL,
		"privacyPolicyUrl":       client.PrivacyPolicyURL,
		"termsOfServiceUrl":      client.TermsOfServiceURL,
		"showLogo":               client.ShowLogo,
		"showDisplayName":        client.ShowDisplayName,
		"showDescription":        client.ShowDescription,
		"showWebsiteUrl":         client.ShowWebsiteURL,
		"enabled":                true,
		"consentRequired":        true,
		"allowRememberedBrowser": true,
		"expectedSettings":       expectedSettingsFromClient(client),
	})
	defer func() { _ = putResp.Body.Close() }()
	require.Equal(t, http.StatusOK, putResp.StatusCode)

	var updated struct {
		Client map[string]any `json:"client"`
	}
	require.NoError(t, json.NewDecoder(putResp.Body).Decode(&updated))
	assert.Equal(t, true, updated.Client["allowRememberedBrowser"])

	stored, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.True(t, stored.AllowRememberedBrowser)

	assert.Equal(t, []map[string]any{{
		"client_id":      float64(client.ID),
		"logged_in_user": adminClient.ClientIdentifier,
		"old":            map[string]any{"allow_remembered_browser": false},
		"new":            map[string]any{"allow_remembered_browser": true},
	}}, auditRows(t, accessToken, "updated_client_settings", requestID))

	// Omitting allowRememberedBrowser on a subsequent edit preserves true.
	omitResp, omitReqID := sendAdmin(t, accessToken, http.MethodPut, path, map[string]any{
		"clientIdentifier":  client.ClientIdentifier,
		"description":       "Edited without allowRememberedBrowser",
		"displayName":       client.DisplayName,
		"websiteUrl":        client.WebsiteURL,
		"privacyPolicyUrl":  client.PrivacyPolicyURL,
		"termsOfServiceUrl": client.TermsOfServiceURL,
		"showLogo":          client.ShowLogo,
		"showDisplayName":   client.ShowDisplayName,
		"showDescription":   client.ShowDescription,
		"showWebsiteUrl":    client.ShowWebsiteURL,
		"enabled":           true,
		"consentRequired":   true,
		"expectedSettings":  expectedSettingsFromClientByID(t, client.ID),
	})
	defer func() { _ = omitResp.Body.Close() }()
	require.Equal(t, http.StatusOK, omitResp.StatusCode)

	var preserved struct {
		Client map[string]any `json:"client"`
	}
	require.NoError(t, json.NewDecoder(omitResp.Body).Decode(&preserved))
	assert.Equal(t, true, preserved.Client["allowRememberedBrowser"])

	storedAfterOmit, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.True(t, storedAfterOmit.AllowRememberedBrowser)

	assert.Equal(t, []map[string]any{{
		"client_id":      float64(client.ID),
		"logged_in_user": adminClient.ClientIdentifier,
		"old":            map[string]any{"allow_remembered_browser": true},
		"new":            map[string]any{"allow_remembered_browser": true},
	}}, auditRows(t, accessToken, "updated_client_settings", omitReqID))
}

// TestAPIClientGet_SavedChoiceAndGlobalRememberBrowserSwitch verifies that client detail exposes
// client.allowRememberedBrowser separately from globalSettings.rememberBrowserEnabled and
// globalSettings.rememberBrowserBlockedByPolicy to client readers, that toggling the deployment
// switch off and back on preserves the client's saved choice, that verify-at-entry sets
// rememberBrowserBlockedByPolicy only for the built-in admin console client (leaving other clients
// unblocked), and that deployment sign-in methods excluding password or TOTP set
// rememberBrowserBlockedByPolicy for every client (#1168 decisions 2 and 4, #1110 decision 10).
func TestAPIClientGet_SavedChoiceAndGlobalRememberBrowserSwitch(t *testing.T) {
	restoreSettings(t)

	manageToken, _ := createAdminClientWithToken(t)
	readerToken, readerClient := createClientWithGranularScope(t, builtin.ReadClientsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, readerClient.ID) })

	// Create a non-console control client via Admin API (defaults to allowRememberedBrowser=true).
	ident := "client-rb-global-" + strings.ToLower(fake.LetterN(8))
	createResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/admin/clients", manageToken, map[string]any{
		"clientIdentifier":         ident,
		"authorizationCodeEnabled": true,
	})
	defer func() { _ = createResp.Body.Close() }()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	stored, err := database.GetClientByClientIdentifier(context.Background(), nil, ident)
	require.NoError(t, err)
	require.NotNil(t, stored)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, stored.ID) })

	adminConsole, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, adminConsole)

	readDetailFor := func(t *testing.T, clientID int64) (clientAllow bool, globalEnabled bool, blockedByPolicy bool) {
		t.Helper()
		url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10)
		resp := makeAPIRequest(t, http.MethodGet, url, readerToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var detail struct {
			Client         map[string]any `json:"client"`
			GlobalSettings map[string]any `json:"globalSettings"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&detail))
		cVal, ok := detail.Client["allowRememberedBrowser"].(bool)
		require.True(t, ok, "client.allowRememberedBrowser must be a boolean")
		gVal, ok := detail.GlobalSettings["rememberBrowserEnabled"].(bool)
		require.True(t, ok, "globalSettings.rememberBrowserEnabled must be a boolean")
		bVal, ok := detail.GlobalSettings["rememberBrowserBlockedByPolicy"].(bool)
		require.True(t, ok, "globalSettings.rememberBrowserBlockedByPolicy must be a boolean")
		return cVal, gVal, bVal
	}

	// Disable the deployment switch through the Admin API.
	disableResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/admin/settings/remember-browser", manageToken, api.UpdateSettingsRememberBrowserRequest{
		Enabled:      boolPtr(false),
		LifetimeDays: intPtr(30),
	})
	defer func() { _ = disableResp.Body.Close() }()
	require.Equal(t, http.StatusOK, disableResp.StatusCode)

	clientAllow, globalEnabled, blockedByPolicy := readDetailFor(t, stored.ID)
	assert.True(t, clientAllow, "disabling global switch must preserve the client's saved allowance")
	assert.False(t, globalEnabled, "globalSettings.rememberBrowserEnabled must reflect disabled global switch")
	assert.False(t, blockedByPolicy, "default sign-in methods do not trigger policy blocker")

	// Re-enable the deployment switch through the Admin API.
	enableResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/admin/settings/remember-browser", manageToken, api.UpdateSettingsRememberBrowserRequest{
		Enabled:      boolPtr(true),
		LifetimeDays: intPtr(30),
	})
	defer func() { _ = enableResp.Body.Close() }()
	require.Equal(t, http.StatusOK, enableResp.StatusCode)

	clientAllow, globalEnabled, blockedByPolicy = readDetailFor(t, stored.ID)
	assert.True(t, clientAllow, "re-enabling global switch must keep the client's saved allowance")
	assert.True(t, globalEnabled, "globalSettings.rememberBrowserEnabled must reflect re-enabled global switch")
	assert.False(t, blockedByPolicy, "default sign-in methods do not trigger policy blocker")

	// Administrator verification at entry blocks remembered browsers only for the built-in admin
	// console client, leaving other clients unblocked and keeping both switches separate.
	for _, tc := range []struct {
		mode               string
		wantConsoleBlocked bool
	}{
		{mode: record.AdminVerifyAtEntry, wantConsoleBlocked: true},
		{mode: record.AdminSelective, wantConsoleBlocked: false},
		{mode: record.AdminTrust, wantConsoleBlocked: false},
	} {
		t.Run("admin verification "+tc.mode, func(t *testing.T) {
			settingsRow, getErr := database.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, getErr)
			require.NotNil(t, settingsRow)
			settingsRow.AdminVerification = tc.mode
			require.NoError(t, database.UpdateSettings(context.Background(), nil, settingsRow))

			consoleAllow, consoleGlobalEnabled, consoleBlocked := readDetailFor(t, adminConsole.ID)
			assert.Equal(t, adminConsole.AllowRememberedBrowser, consoleAllow, "console saved allowance must stay separate")
			assert.True(t, consoleGlobalEnabled, "global switch must stay separate from console entry policy")
			assert.Equal(t, tc.wantConsoleBlocked, consoleBlocked, "built-in console policy blocker under %s", tc.mode)

			otherAllow, otherGlobalEnabled, otherBlocked := readDetailFor(t, stored.ID)
			assert.True(t, otherAllow, "control client saved allowance must stay preserved")
			assert.True(t, otherGlobalEnabled, "control client global switch must stay enabled")
			assert.False(t, otherBlocked, "non-console client must not be blocked by admin verification %s", tc.mode)
		})
	}

	// When stored deployment sign-in methods no longer accept password at level 1 and TOTP at level 2
	// together, client detail sets rememberBrowserBlockedByPolicy=true while preserving both switches.
	settingsRow, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settingsRow)
	settingsRow.SignInMethodsLevel2 = `[]`
	require.NoError(t, database.UpdateSettings(context.Background(), nil, settingsRow))

	clientAllow, globalEnabled, blockedByPolicy = readDetailFor(t, stored.ID)
	assert.True(t, clientAllow, "policy blocker must preserve client's saved allowance")
	assert.True(t, globalEnabled, "policy blocker must keep rememberBrowserEnabled separate")
	assert.True(t, blockedByPolicy, "globalSettings.rememberBrowserBlockedByPolicy must be true when TOTP is not accepted at level 2")

	_, _, consoleBlocked := readDetailFor(t, adminConsole.ID)
	assert.True(t, consoleBlocked, "built-in console must also be blocked when TOTP is not accepted at level 2")
}

func TestAPIClientUpdatePut_MissingExpectedSettingsAndConcurrentConflictFlow(t *testing.T) {
	requireDatabaseAuditLogs(t)
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	client.Description = "Sales\nSupport"
	client.DisplayName = "Initial App"
	client.WebsiteURL = "https://initial.example"
	client.Enabled = true
	client.ConsentRequired = false
	client.ShowLogo = true
	client.ShowDisplayName = true
	client.ShowDescription = false
	client.ShowWebsiteURL = true
	require.NoError(t, database.UpdateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	clientPath := "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	clientURL := appConfig.AuthServer.BaseURL + clientPath

	// 1. Legacy caller omitting expectedSettings is refused 400 VALIDATION_ERROR naming /expectedSettings.
	legacyResp, legacyReqID := sendAdmin(t, accessToken, http.MethodPut, clientPath, map[string]any{
		"clientIdentifier":  client.ClientIdentifier,
		"description":       "Legacy overwrite",
		"displayName":       client.DisplayName,
		"websiteUrl":        client.WebsiteURL,
		"privacyPolicyUrl":  client.PrivacyPolicyURL,
		"termsOfServiceUrl": client.TermsOfServiceURL,
		"showLogo":          client.ShowLogo,
		"showDisplayName":   client.ShowDisplayName,
		"showDescription":   client.ShowDescription,
		"showWebsiteUrl":    client.ShowWebsiteURL,
		"enabled":           true,
		"consentRequired":   true,
	})
	defer func() { _ = legacyResp.Body.Close() }()
	require.Equal(t, http.StatusBadRequest, legacyResp.StatusCode)
	var legacyErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(legacyResp.Body).Decode(&legacyErr))
	assert.Equal(t, "VALIDATION_ERROR", legacyErr.ErrorCode)
	assert.Equal(t, "/expectedSettings", legacyErr.ErrorField)
	assert.Empty(t, auditRows(t, accessToken, audit.EventUpdatedClientSettings, legacyReqID))

	// 2. Both editors read the same baseline via GET.
	readBaseline := func() *api.ExpectedClientSettings {
		getResp := makeAPIRequest(t, http.MethodGet, clientURL, accessToken, nil)
		defer func() { _ = getResp.Body.Close() }()
		require.Equal(t, http.StatusOK, getResp.StatusCode)
		var got api.GetClientResponse
		require.NoError(t, json.NewDecoder(getResp.Body).Decode(&got))
		return expectedSettingsFromClientResponse(got.Client)
	}
	baseline := readBaseline()

	// 3. Editor A updates only the description line ending (LF -> CRLF).
	aResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier:  baseline.ClientIdentifier,
		Description:       "Sales\r\nSupport",
		WebsiteURL:        baseline.WebsiteURL,
		PrivacyPolicyURL:  baseline.PrivacyPolicyURL,
		TermsOfServiceURL: baseline.TermsOfServiceURL,
		DisplayName:       baseline.DisplayName,
		Enabled:           baseline.Enabled,
		ConsentRequired:   baseline.ConsentRequired,
		ShowLogo:          baseline.ShowLogo,
		ShowDisplayName:   baseline.ShowDisplayName,
		ShowDescription:   baseline.ShowDescription,
		ShowWebsiteURL:    baseline.ShowWebsiteURL,
		DefaultACRLevel:   baseline.DefaultACRLevel,
		ExpectedSettings:  baseline,
	})
	defer func() { _ = aResp.Body.Close() }()
	require.Equal(t, http.StatusOK, aResp.StatusCode)

	afterA, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, "Sales\r\nSupport", afterA.Description)

	// 4. Editor B submits a stale rename + consent edit against the old LF baseline: 409 CONCURRENT_UPDATE.
	// Neither the settings write nor grant revocation may happen, and no current values may leak.
	bStaleResp, bStaleReqID := sendAdmin(t, accessToken, http.MethodPut, clientPath, api.UpdateClientSettingsRequest{
		ClientIdentifier:  baseline.ClientIdentifier + "-stale-rename",
		Description:       baseline.Description,
		WebsiteURL:        baseline.WebsiteURL,
		PrivacyPolicyURL:  baseline.PrivacyPolicyURL,
		TermsOfServiceURL: baseline.TermsOfServiceURL,
		DisplayName:       baseline.DisplayName,
		Enabled:           baseline.Enabled,
		ConsentRequired:   true,
		ShowLogo:          baseline.ShowLogo,
		ShowDisplayName:   baseline.ShowDisplayName,
		ShowDescription:   baseline.ShowDescription,
		ShowWebsiteURL:    baseline.ShowWebsiteURL,
		DefaultACRLevel:   baseline.DefaultACRLevel,
		ExpectedSettings:  baseline,
	})
	defer func() { _ = bStaleResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, bStaleResp.StatusCode)
	var staleErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(bStaleResp.Body).Decode(&staleErr))
	assert.Equal(t, "CONCURRENT_UPDATE", staleErr.ErrorCode)
	assert.Contains(t, staleErr.ErrorDescription, "This client's settings changed")
	assert.NotContains(t, staleErr.ErrorDescription, "Sales")
	assert.NotContains(t, staleErr.ErrorDescription, "Initial App")
	assert.Empty(t, auditRows(t, accessToken, audit.EventUpdatedClientSettings, bStaleReqID))
	assert.Empty(t, auditRows(t, accessToken, audit.EventRevokedClientGrants, bStaleReqID))

	afterBStale, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, afterA.ClientIdentifier, afterBStale.ClientIdentifier)
	assert.Equal(t, afterA.Description, afterBStale.Description)
	assert.Equal(t, afterA.ConsentRequired, afterBStale.ConsentRequired)
	assert.Equal(t, afterA.UpdatedAt, afterBStale.UpdatedAt)

	// 5. Editor B rereads, reviews, and applies the consent toggle keeping CRLF verbatim.
	freshBaseline := readBaseline()
	assert.Equal(t, "Sales\r\nSupport", freshBaseline.Description)
	bRetryResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier:  freshBaseline.ClientIdentifier,
		Description:       freshBaseline.Description,
		WebsiteURL:        freshBaseline.WebsiteURL,
		PrivacyPolicyURL:  freshBaseline.PrivacyPolicyURL,
		TermsOfServiceURL: freshBaseline.TermsOfServiceURL,
		DisplayName:       freshBaseline.DisplayName,
		Enabled:           freshBaseline.Enabled,
		ConsentRequired:   true,
		ShowLogo:          freshBaseline.ShowLogo,
		ShowDisplayName:   freshBaseline.ShowDisplayName,
		ShowDescription:   freshBaseline.ShowDescription,
		ShowWebsiteURL:    freshBaseline.ShowWebsiteURL,
		DefaultACRLevel:   freshBaseline.DefaultACRLevel,
		ExpectedSettings:  freshBaseline,
	})
	defer func() { _ = bRetryResp.Body.Close() }()
	require.Equal(t, http.StatusOK, bRetryResp.StatusCode)

	// 6. Stale non-description field (consentRequired=false) is refused 409 CONCURRENT_UPDATE.
	nonDescStaleResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier:  freshBaseline.ClientIdentifier,
		Description:       freshBaseline.Description,
		WebsiteURL:        "https://changed.example",
		PrivacyPolicyURL:  freshBaseline.PrivacyPolicyURL,
		TermsOfServiceURL: freshBaseline.TermsOfServiceURL,
		DisplayName:       freshBaseline.DisplayName,
		Enabled:           freshBaseline.Enabled,
		ConsentRequired:   freshBaseline.ConsentRequired,
		ShowLogo:          freshBaseline.ShowLogo,
		ShowDisplayName:   freshBaseline.ShowDisplayName,
		ShowDescription:   freshBaseline.ShowDescription,
		ShowWebsiteURL:    freshBaseline.ShowWebsiteURL,
		DefaultACRLevel:   freshBaseline.DefaultACRLevel,
		ExpectedSettings:  freshBaseline,
	})
	defer func() { _ = nonDescStaleResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, nonDescStaleResp.StatusCode)

	// 7. A concurrent oauth2-flows save disables authorizationCodeEnabled.
	beforeFlows := readBaseline()
	flowsResp := makeAPIRequest(t, http.MethodPut, clientURL+"/oauth2-flows", accessToken, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: false,
	})
	defer func() { _ = flowsResp.Body.Close() }()
	require.Equal(t, http.StatusOK, flowsResp.StatusCode)

	// 7a. Submitting defaultAcrLevel against authorizationCodeEnabled=false keeps its 400 precedence over 409.
	acrResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier:  beforeFlows.ClientIdentifier,
		Description:       beforeFlows.Description,
		WebsiteURL:        beforeFlows.WebsiteURL,
		PrivacyPolicyURL:  beforeFlows.PrivacyPolicyURL,
		TermsOfServiceURL: beforeFlows.TermsOfServiceURL,
		DisplayName:       beforeFlows.DisplayName,
		Enabled:           beforeFlows.Enabled,
		ConsentRequired:   beforeFlows.ConsentRequired,
		ShowLogo:          beforeFlows.ShowLogo,
		ShowDisplayName:   beforeFlows.ShowDisplayName,
		ShowDescription:   beforeFlows.ShowDescription,
		ShowWebsiteURL:    beforeFlows.ShowWebsiteURL,
		DefaultACRLevel:   "urn:goiabada:level1",
		ExpectedSettings:  beforeFlows,
	})
	defer func() { _ = acrResp.Body.Close() }()
	require.Equal(t, http.StatusBadRequest, acrResp.StatusCode)
	var acrErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(acrResp.Body).Decode(&acrErr))
	assert.Equal(t, "handler.client.default_acr_not_applicable", acrErr.ErrorCode)

	// 7b. Omitting defaultAcrLevel with stale authorizationCodeEnabled=true is refused 409 CONCURRENT_UPDATE.
	modeStaleResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier:  beforeFlows.ClientIdentifier,
		Description:       "Edited after flow flip",
		WebsiteURL:        beforeFlows.WebsiteURL,
		PrivacyPolicyURL:  beforeFlows.PrivacyPolicyURL,
		TermsOfServiceURL: beforeFlows.TermsOfServiceURL,
		DisplayName:       beforeFlows.DisplayName,
		Enabled:           beforeFlows.Enabled,
		ConsentRequired:   beforeFlows.ConsentRequired,
		ShowLogo:          beforeFlows.ShowLogo,
		ShowDisplayName:   beforeFlows.ShowDisplayName,
		ShowDescription:   beforeFlows.ShowDescription,
		ShowWebsiteURL:    beforeFlows.ShowWebsiteURL,
		ExpectedSettings:  beforeFlows,
	})
	defer func() { _ = modeStaleResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, modeStaleResp.StatusCode)

	// 8. Independent non-compared section update (/tokens) does not invalidate expectedSettings.
	afterFlows := readBaseline()
	assert.False(t, afterFlows.AuthorizationCodeEnabled)
	tokensResp := makeAPIRequest(t, http.MethodPut, clientURL+"/tokens", accessToken, api.UpdateClientTokensRequest{
		TokenExpirationInSeconds:                1800,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1000,
		RefreshTokenOfflineMaxLifetimeInSeconds: 2000,
		IncludeOpenIDConnectClaimsInAccessToken: "default",
		IncludeOpenIDConnectClaimsInIDToken:     "default",
	})
	defer func() { _ = tokensResp.Body.Close() }()
	require.Equal(t, http.StatusOK, tokensResp.StatusCode)

	finalResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier:  afterFlows.ClientIdentifier,
		Description:       afterFlows.Description,
		WebsiteURL:        "https://final.example",
		PrivacyPolicyURL:  afterFlows.PrivacyPolicyURL,
		TermsOfServiceURL: afterFlows.TermsOfServiceURL,
		DisplayName:       afterFlows.DisplayName,
		Enabled:           afterFlows.Enabled,
		ConsentRequired:   afterFlows.ConsentRequired,
		ShowLogo:          afterFlows.ShowLogo,
		ShowDisplayName:   afterFlows.ShowDisplayName,
		ShowDescription:   afterFlows.ShowDescription,
		ShowWebsiteURL:    afterFlows.ShowWebsiteURL,
		ExpectedSettings:  afterFlows,
	})
	defer func() { _ = finalResp.Body.Close() }()
	require.Equal(t, http.StatusOK, finalResp.StatusCode)

	finalStored, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, "https://final.example", finalStored.WebsiteURL)
	assert.Equal(t, 1800, finalStored.TokenExpirationInSeconds)
	assert.Equal(t, "Sales\r\nSupport", finalStored.Description)
	assert.True(t, finalStored.ConsentRequired)
}

func TestAPIClientUpdatePut_PreservesUnchangedMultilineDisplayNameAndAppliesEdits(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	client.DisplayName = "\n  Acme\r\nPortal\rApp  \n"
	client.Description = "Initial description"
	require.NoError(t, database.UpdateClient(context.Background(), nil, client))

	clientURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)
	readBaseline := func() *api.ExpectedClientSettings {
		resp := makeAPIRequest(t, http.MethodGet, clientURL, accessToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var env api.GetClientResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&env))
		return &api.ExpectedClientSettings{
			DisabledSignInMethods:    []string{},
			ClientIdentifier:         env.Client.ClientIdentifier,
			Description:              env.Client.Description,
			WebsiteURL:               env.Client.WebsiteURL,
			PrivacyPolicyURL:         env.Client.PrivacyPolicyURL,
			TermsOfServiceURL:        env.Client.TermsOfServiceURL,
			DisplayName:              env.Client.DisplayName,
			Enabled:                  env.Client.Enabled,
			ConsentRequired:          env.Client.ConsentRequired,
			RememberConsent:          env.Client.RememberConsent,
			ShowLogo:                 env.Client.ShowLogo,
			ShowDisplayName:          env.Client.ShowDisplayName,
			ShowDescription:          env.Client.ShowDescription,
			ShowWebsiteURL:           env.Client.ShowWebsiteURL,
			DefaultACRLevel:          env.Client.DefaultACRLevel,
			AllowRememberedBrowser:   env.Client.AllowRememberedBrowser,
			IsPublic:                 env.Client.IsPublic,
			AuthorizationCodeEnabled: env.Client.AuthorizationCodeEnabled,
		}
	}

	// 1. Unchanged multiline display name with mixed endings and outer blank lines survives a description-only save verbatim.
	baseline := readBaseline()
	require.Equal(t, "\n  Acme\r\nPortal\rApp  \n", baseline.DisplayName)
	resp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier:  baseline.ClientIdentifier,
		Description:       "Updated description",
		WebsiteURL:        baseline.WebsiteURL,
		PrivacyPolicyURL:  baseline.PrivacyPolicyURL,
		TermsOfServiceURL: baseline.TermsOfServiceURL,
		DisplayName:       baseline.DisplayName,
		Enabled:           baseline.Enabled,
		ConsentRequired:   baseline.ConsentRequired,
		ShowLogo:          baseline.ShowLogo,
		ShowDisplayName:   baseline.ShowDisplayName,
		ShowDescription:   baseline.ShowDescription,
		ShowWebsiteURL:    baseline.ShowWebsiteURL,
		DefaultACRLevel:   baseline.DefaultACRLevel,
		ExpectedSettings:  baseline,
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	stored, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, "\n  Acme\r\nPortal\rApp  \n", stored.DisplayName)
	assert.Equal(t, "Updated description", stored.Description)

	// 2. Explicit join and explicit clear trim/persist as deliberate edits.
	baseline = readBaseline()
	joinResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier: baseline.ClientIdentifier,
		Description:      baseline.Description,
		DisplayName:      "  Acme Portal App  ",
		Enabled:          baseline.Enabled,
		DefaultACRLevel:  baseline.DefaultACRLevel,
		ExpectedSettings: baseline,
	})
	defer func() { _ = joinResp.Body.Close() }()
	require.Equal(t, http.StatusOK, joinResp.StatusCode)
	stored, err = database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, "Acme Portal App", stored.DisplayName)

	baseline = readBaseline()
	clearResp := makeAPIRequest(t, http.MethodPut, clientURL, accessToken, api.UpdateClientSettingsRequest{
		ClientIdentifier: baseline.ClientIdentifier,
		Description:      baseline.Description,
		DisplayName:      "",
		Enabled:          baseline.Enabled,
		DefaultACRLevel:  baseline.DefaultACRLevel,
		ExpectedSettings: baseline,
	})
	defer func() { _ = clearResp.Body.Close() }()
	require.Equal(t, http.StatusOK, clearResp.StatusCode)
	stored, err = database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Empty(t, stored.DisplayName)
}
