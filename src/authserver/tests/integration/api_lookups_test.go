package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPILookups_ExactFields verifies over HTTP that each names-only lookup route answers only
// the fields declared in #1131 assumption 7, with no extra keys on any entry, and sorted by
// identifier or name.
func TestAPILookups_ExactFields(t *testing.T) {
	ctx := context.Background()
	baseURL := appConfig.AuthServer.BaseURL

	res := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
	permB := createPermissionWithID(t, res.ID, "lookup-b-"+fake.LetterN(6))
	permA := createPermissionWithID(t, res.ID, "lookup-a-"+fake.LetterN(6))

	targetClient := &record.Client{
		ClientIdentifier: "lookup-client-" + fake.LetterN(8),
		Description:      "Lookup target client",
		WebsiteURL:       "https://secret-not-in-lookup.example",
		Enabled:          true,
	}
	require.NoError(t, database.CreateClient(ctx, nil, targetClient))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, targetClient.ID) })
	require.NoError(t, database.CreateRedirectURI(ctx, nil, &record.RedirectURI{
		ClientID: targetClient.ID,
		URI:      "https://secret-not-in-lookup.example/callback",
	}))

	brandToken, brandClient := createClientWithGranularScope(t, builtin.ManageBrandingPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, brandClient.ID) })
	brandResp := makeAPIRequest(t, http.MethodPost, baseURL+"/api/v1/admin/brands", brandToken, brandBody(map[string]any{
		"name":       brandName("LookupBrand"),
		"appearance": "light",
		"theme":      "guava",
	}))
	var createdBrand api.CreateBrandResponse
	require.NoError(t, json.NewDecoder(brandResp.Body).Decode(&createdBrand))
	_ = brandResp.Body.Close()
	require.Equal(t, http.StatusCreated, brandResp.StatusCode)
	t.Cleanup(func() { _, _ = database.DeleteBrand(context.Background(), nil, createdBrand.Brand.ID) })

	decodeLookupList := func(t *testing.T, resp *http.Response, rootKey string, wantEntryKeys []string) []map[string]any {
		t.Helper()
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var body map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, []string{rootKey}, slices.Sorted(maps.Keys(body)), "response must carry only %q", rootKey)

		rawList, ok := body[rootKey].([]any)
		require.True(t, ok, "%q must be a JSON array", rootKey)

		wantSorted := slices.Clone(wantEntryKeys)
		slices.Sort(wantSorted)
		entries := make([]map[string]any, 0, len(rawList))
		for i, raw := range rawList {
			entry, isObj := raw.(map[string]any)
			require.True(t, isObj, "%s[%d] must be an object", rootKey, i)
			assert.Equal(t, wantSorted, slices.Sorted(maps.Keys(entry)),
				"%s[%d] must carry only the lookup's declared keys", rootKey, i)
			entries = append(entries, entry)
		}
		return entries
	}

	t.Run("GET /lookups/resources answers only id, resourceIdentifier, description", func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.GrantPermissionsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/lookups/resources", token, nil)
		entries := decodeLookupList(t, resp, "resources", []string{"id", "resourceIdentifier", "description"})
		require.NotEmpty(t, entries)

		var foundTestRes bool
		var identifiers []string
		for _, e := range entries {
			idStr, _ := e["resourceIdentifier"].(string)
			identifiers = append(identifiers, idStr)
			if int64(e["id"].(float64)) == res.ID {
				foundTestRes = true
				assert.Equal(t, res.ResourceIdentifier, idStr)
				assert.Equal(t, res.Description, e["description"])
			}
		}
		assert.True(t, foundTestRes, "created resource must appear in lookup")
		assert.True(t, slices.IsSorted(identifiers), "resources must be sorted by resourceIdentifier")
	})

	t.Run("GET /lookups/resources/{id}/permissions answers only id, permissionIdentifier, description", func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ManageRolesPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/lookups/resources/%d/permissions", baseURL, res.ID), token, nil)
		entries := decodeLookupList(t, resp, "permissions", []string{"id", "permissionIdentifier", "description"})
		require.Len(t, entries, 2)
		assert.Equal(t, permA.PermissionIdentifier, entries[0]["permissionIdentifier"])
		assert.Equal(t, permB.PermissionIdentifier, entries[1]["permissionIdentifier"])
	})

	t.Run("GET /lookups/clients answers only id, clientIdentifier, description, isSystemLevelClient", func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ReadClientsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/lookups/clients", token, nil)
		entries := decodeLookupList(t, resp, "clients", []string{"id", "clientIdentifier", "description", "isSystemLevelClient"})
		require.NotEmpty(t, entries)

		var foundTarget, foundConsole bool
		var identifiers []string
		for _, e := range entries {
			idStr, _ := e["clientIdentifier"].(string)
			identifiers = append(identifiers, idStr)
			if int64(e["id"].(float64)) == targetClient.ID {
				foundTarget = true
				assert.Equal(t, targetClient.ClientIdentifier, idStr)
				assert.Equal(t, targetClient.Description, e["description"])
				assert.Equal(t, false, e["isSystemLevelClient"])
			}
			if idStr == builtin.AdminConsoleClientIdentifier {
				foundConsole = true
				assert.Equal(t, true, e["isSystemLevelClient"])
			}
		}
		assert.True(t, foundTarget, "created client must appear in lookup")
		assert.True(t, foundConsole, "admin console client must appear with isSystemLevelClient=true")
		assert.True(t, slices.IsSorted(identifiers), "clients must be sorted by clientIdentifier")
	})

	t.Run("GET /lookups/brands answers only id, name, isDefault", func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ReadClientsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/lookups/brands", token, nil)
		entries := decodeLookupList(t, resp, "brands", []string{"id", "name", "isDefault"})
		require.NotEmpty(t, entries)

		var foundCreated, foundDefault bool
		var names []string
		for _, e := range entries {
			name, _ := e["name"].(string)
			names = append(names, name)
			if int64(e["id"].(float64)) == createdBrand.Brand.ID {
				foundCreated = true
				assert.Equal(t, createdBrand.Brand.Name, name)
				assert.Equal(t, false, e["isDefault"])
			}
			if isDef, _ := e["isDefault"].(bool); isDef {
				foundDefault = true
			}
		}
		assert.True(t, foundCreated, "created brand must appear in lookup")
		assert.True(t, foundDefault, "installation default brand must have isDefault=true")
		assert.True(t, slices.IsSorted(names), "brands must be sorted by name")
	})
}

// TestAPILookups_ManageLegalDocumentsRefusedClientsButAllowedLookupClients verifies that
// manage-legal-documents is refused the full client list (403 INSUFFICIENT_SCOPE) while it can
// read the names-only client lookup (#1131 decision 6).
func TestAPILookups_ManageLegalDocumentsRefusedClientsButAllowedLookupClients(t *testing.T) {
	baseURL := appConfig.AuthServer.BaseURL

	token, client := createClientWithGranularScope(t, builtin.ManageLegalDocumentsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	fullResp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/clients", token, nil)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(fullResp.Body).Decode(&errResp))
	_ = fullResp.Body.Close()
	assert.Equal(t, http.StatusForbidden, fullResp.StatusCode)
	assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
	assert.Contains(t, fullResp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`)

	lookupResp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/lookups/clients", token, nil)
	defer func() { _ = lookupResp.Body.Close() }()
	require.Equal(t, http.StatusOK, lookupResp.StatusCode)

	var body struct {
		Clients []map[string]any `json:"clients"`
	}
	require.NoError(t, json.NewDecoder(lookupResp.Body).Decode(&body))
	require.NotEmpty(t, body.Clients)
	for _, entry := range body.Clients {
		assert.Equal(t, []string{"clientIdentifier", "description", "id", "isSystemLevelClient"},
			slices.Sorted(maps.Keys(entry)))
	}
}
