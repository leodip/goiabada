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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func expectedSettingsFromResource(r *record.Resource) *api.ExpectedResourceSettings {
	return &api.ExpectedResourceSettings{
		ResourceIdentifier: r.ResourceIdentifier,
		Description:        r.Description,
	}
}

// GET /api/v1/admin/resources/{id}
func TestAPIResourceGet_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	res := createTestResource(t, "api-test-get-resource-"+fake.LetterN(6), "Get Resource")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var getResp api.GetResourceResponse
	err := json.NewDecoder(resp.Body).Decode(&getResp)
	require.NoError(t, err)

	assert.Equal(t, res.ID, getResp.Resource.ID)
	assert.Equal(t, res.ResourceIdentifier, getResp.Resource.ResourceIdentifier)
	assert.Equal(t, res.Description, getResp.Resource.Description)
}

func TestAPIResourceGet_NotFoundAndInvalidID(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Not found
	urlNF := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/9999999"
	respNF := makeAPIRequest(t, "GET", urlNF, accessToken, nil)
	defer func() { _ = respNF.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, respNF.StatusCode)
	var errRespNF api.ErrorResponse
	_ = json.NewDecoder(respNF.Body).Decode(&errRespNF)
	assert.Equal(t, "Resource not found", errRespNF.ErrorDescription)

	// Invalid id (non-numeric)
	urlBad := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/abc"
	respBad := makeAPIRequest(t, "GET", urlBad, accessToken, nil)
	defer func() { _ = respBad.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, respBad.StatusCode)
	var errRespBad api.ErrorResponse
	_ = json.NewDecoder(respBad.Body).Decode(&errRespBad)
	assert.Equal(t, "Invalid resource ID", errRespBad.ErrorDescription)

	// Negative id -> not found
	urlNeg := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/-1"
	respNeg := makeAPIRequest(t, "GET", urlNeg, accessToken, nil)
	defer func() { _ = respNeg.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, respNeg.StatusCode)
}

func TestAPIResourceGet_UnauthorizedAndScope(t *testing.T) {
	// No token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/1"
	req, err := http.NewRequest("GET", url, nil)
	require.NoError(t, err)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Invalid token
	resp2 := makeAPIRequest(t, "GET", url, "invalid-token", nil)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)

	// Insufficient scope (a scope no route grants)
	token := createClientCredentialsTokenWithoutRouteScope(t)
	resp3 := makeAPIRequest(t, "GET", url, token, nil)
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp3.StatusCode)
}

// PUT /api/v1/admin/resources/{id}
func TestAPIResourceUpdatePut_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	res := createTestResource(t, "api-test-update-resource-"+fake.LetterN(6), "Original")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	updateReq := api.UpdateResourceRequest{
		ResourceIdentifier: "updated-resource-" + fake.LetterN(6),
		Description:        "  Updated desc  ",
		ExpectedSettings:   expectedSettingsFromResource(res),
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var updResp api.UpdateResourceResponse
	err := json.NewDecoder(resp.Body).Decode(&updResp)
	require.NoError(t, err)

	assert.Equal(t, res.ID, updResp.Resource.ID)
	assert.Equal(t, updateReq.ResourceIdentifier, updResp.Resource.ResourceIdentifier)
	assert.Equal(t, "Updated desc", updResp.Resource.Description)

	// Verify DB persisted
	stored, err := database.GetResourceByID(context.Background(), nil, res.ID)
	require.NoError(t, err)
	assert.NotNil(t, stored)
	assert.Equal(t, updateReq.ResourceIdentifier, stored.ResourceIdentifier)
	assert.Equal(t, "Updated desc", stored.Description)
}

// A rename onto a client's identifier is refused for the same reason the create is: the string
// would live in both namespaces (#151). An unchanged identifier that already names a client is a
// row from before the check existed; the test below holds that it stays editable.
func TestAPIResourceUpdatePut_OntoAClientIdentifier(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()
	res := createTestResource(t, "api-test-clash-res-"+fake.LetterN(6), "desc")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: client.ClientIdentifier,
		Description:        "Rename onto the client's identifier",
		ExpectedSettings:   expectedSettingsFromResource(res),
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "The resource identifier is already in use by a client", errResp.ErrorDescription)
	assert.Equal(t, "handler.resource.identifier_names_client", errResp.ErrorCode)
}

// A row that already holds a collision, from before the check existed, keeps its other edits:
// renaming either side is a breaking change for the integrations using it, so the check fires
// only on an identifier the request actually changes (#151). The fixture is written straight to
// the database, because the handler now refuses to create the collision this row is.
func TestAPIResourceUpdatePut_UnchangedIdentifierNamingAClient(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()
	res := createTestResource(t, client.ClientIdentifier, "desc")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: client.ClientIdentifier, // unchanged, though it names the client above
		Description:        "Still editable",
		ExpectedSettings:   expectedSettingsFromResource(res),
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var updResp api.UpdateResourceResponse
	_ = json.NewDecoder(resp.Body).Decode(&updResp)
	assert.Equal(t, "Still editable", updResp.Resource.Description)
}

func TestAPIResourceUpdatePut_ValidationErrors(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	res := createTestResource(t, "api-test-update-val-"+fake.LetterN(6), "desc")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	// Empty identifier
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{ResourceIdentifier: "", Description: "x", ExpectedSettings: expectedSettingsFromResource(res)})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Resource identifier is required", errResp.ErrorDescription)
	assert.Equal(t, "handler.resource.identifier_required", errResp.ErrorCode)

	// Too long description
	longDesc := strings.Repeat("a", 101)
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{ResourceIdentifier: "valid-identifier", Description: longDesc, ExpectedSettings: expectedSettingsFromResource(res)})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	var errResp2 api.ErrorResponse
	_ = json.NewDecoder(resp2.Body).Decode(&errResp2)
	assert.Equal(t, "The description cannot exceed a maximum length of 100 characters", errResp2.ErrorDescription)

	// Invalid identifier format
	resp3 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{ResourceIdentifier: "invalid identifier", Description: "x", ExpectedSettings: expectedSettingsFromResource(res)})
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp3.StatusCode)
	var errResp3 api.ErrorResponse
	_ = json.NewDecoder(resp3.Body).Decode(&errResp3)
	assert.Equal(t, "Invalid identifier format. It must start with a letter, can include letters, numbers, dashes, and underscores, but cannot end with a dash or underscore, or have two consecutive dashes or underscores.", errResp3.ErrorDescription)
}

func TestAPIResourceUpdatePut_DuplicateIdentifier(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	res1 := createTestResource(t, "api-test-dup1-"+fake.LetterN(6), "desc")
	res2 := createTestResource(t, "api-test-dup2-"+fake.LetterN(6), "desc")
	defer func() {
		_ = database.DeleteResource(context.Background(), nil, res1.ID)
		_ = database.DeleteResource(context.Background(), nil, res2.ID)
	}()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res2.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{ResourceIdentifier: res1.ResourceIdentifier, Description: "x", ExpectedSettings: expectedSettingsFromResource(res2)})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "The resource identifier is already in use", errResp.ErrorDescription)
	assert.Equal(t, "handler.resource.identifier_in_use", errResp.ErrorCode)
}

func TestAPIResourceUpdatePut_SystemLevelResourceAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Find system-level resource (authserver)
	sysRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	assert.NotNil(t, sysRes)

	// Update with same identifier (should succeed)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(sysRes.ID, 10)
	newDesc := "Updated authserver description"
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: sysRes.ResourceIdentifier, // Keep same identifier
		Description:        newDesc,
		ExpectedSettings:   expectedSettingsFromResource(sysRes),
	})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var updatedRes api.GetResourceResponse
	err = json.NewDecoder(resp.Body).Decode(&updatedRes)
	require.NoError(t, err)
	assert.Equal(t, builtin.AuthServerResourceIdentifier, updatedRes.Resource.ResourceIdentifier)
	assert.Equal(t, newDesc, updatedRes.Resource.Description)
}

func TestAPIResourceUpdatePut_SystemLevelResourceIdentifierChangeBlocked(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Find system-level resource (authserver)
	sysRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	assert.NotNil(t, sysRes)

	// Attempt to change identifier (should fail)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(sysRes.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: "different-resource-identifier",
		Description:        sysRes.Description,
		ExpectedSettings:   expectedSettingsFromResource(sysRes),
	})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	var errResp api.ErrorResponse
	err = json.NewDecoder(resp.Body).Decode(&errResp)
	require.NoError(t, err)
	assert.Contains(t, errResp.ErrorDescription, "identifier of a system-level resource cannot be changed")
	assert.Equal(t, "handler.resource.system_level_identifier_fixed", errResp.ErrorCode)
}

func TestAPIResourceUpdatePut_InvalidIDAndBody(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Invalid ID
	urlBad := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/abc"
	respBad := makeAPIRequest(t, "PUT", urlBad, accessToken, api.UpdateResourceRequest{ResourceIdentifier: "x", Description: "y"})
	defer func() { _ = respBad.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, respBad.StatusCode)
	var errRespBad api.ErrorResponse
	_ = json.NewDecoder(respBad.Body).Decode(&errRespBad)
	assert.Equal(t, "Invalid resource ID", errRespBad.ErrorDescription)

	// Not found
	urlNF := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/9999999"
	respNF := makeAPIRequest(t, "PUT", urlNF, accessToken, api.UpdateResourceRequest{ResourceIdentifier: "valid-" + fake.LetterN(6), Description: "y"})
	defer func() { _ = respNF.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, respNF.StatusCode)

	// Empty body -> invalid request body
	// Build request manually with empty body
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/1"
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestAPIResourceUpdatePut_UnauthorizedAndScope(t *testing.T) {
	// Prepare a test resource to reference
	res := createTestResource(t, "api-test-update-unauth-"+fake.LetterN(6), "desc")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)

	// No token
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Invalid token
	resp2 := makeAPIRequest(t, "PUT", url, "invalid-token", api.UpdateResourceRequest{ResourceIdentifier: res.ResourceIdentifier, Description: res.Description})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)

	// Insufficient scope
	token := createClientCredentialsTokenWithoutRouteScope(t)
	resp3 := makeAPIRequest(t, "PUT", url, token, api.UpdateResourceRequest{ResourceIdentifier: res.ResourceIdentifier, Description: res.Description})
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp3.StatusCode)
}

// TestAPIResourceUpdatePut_AngleBracketsRejected covers the update handler's own description check,
// a separate wiring point from the create handler's (#275).
func TestAPIResourceUpdatePut_AngleBracketsRejected(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	res := createTestResource(t, "api-test-update-angle-"+fake.LetterN(6), "Original")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	updateReq := api.UpdateResourceRequest{
		ResourceIdentifier: res.ResourceIdentifier,
		Description:        "x > y",
		ExpectedSettings:   expectedSettingsFromResource(res),
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "validator.description.angle_brackets", errResp.ErrorCode)

	// The old sanitizer rewrote a bare ">" to the literal "&gt;" and stored it; nothing is stored
	// now.
	stored, err := database.GetResourceByID(context.Background(), nil, res.ID)
	require.NoError(t, err)
	assert.Equal(t, "Original", stored.Description)
}

// TestAPIResourceUpdatePut_AmpersandsAndQuotesStoredVerbatim is the accepted twin.
func TestAPIResourceUpdatePut_AmpersandsAndQuotesStoredVerbatim(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	res := createTestResource(t, "api-test-update-verbatim-"+fake.LetterN(6), "Original")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	updateReq := api.UpdateResourceRequest{
		ResourceIdentifier: res.ResourceIdentifier,
		Description:        `Tom & Jerry said "hi"`,
		ExpectedSettings:   expectedSettingsFromResource(res),
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	stored, err := database.GetResourceByID(context.Background(), nil, res.ID)
	require.NoError(t, err)
	assert.Equal(t, `Tom & Jerry said "hi"`, stored.Description)
}

func TestAPIResourceUpdatePut_ExpectedSettingsAndConcurrentConflict(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	res := createTestResource(t, "api-test-conflict-res-"+fake.LetterN(6), "Orders\nBilling")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	resourceURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10)

	// 1. Legacy request without expectedSettings is refused with 400 VALIDATION_ERROR on /expectedSettings.
	legacyResp := makeAPIRequest(t, http.MethodPut, resourceURL, accessToken, map[string]any{
		"resourceIdentifier": res.ResourceIdentifier,
		"description":        "Legacy write",
	})
	defer func() { _ = legacyResp.Body.Close() }()
	require.Equal(t, http.StatusBadRequest, legacyResp.StatusCode)
	var legacyErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(legacyResp.Body).Decode(&legacyErr))
	assert.Equal(t, "VALIDATION_ERROR", legacyErr.ErrorCode)
	assert.Equal(t, "/expectedSettings", legacyErr.ErrorField)

	// 2. Both editors read the same baseline via GET.
	readBaseline := func() api.ExpectedResourceSettings {
		getResp := makeAPIRequest(t, http.MethodGet, resourceURL, accessToken, nil)
		defer func() { _ = getResp.Body.Close() }()
		require.Equal(t, http.StatusOK, getResp.StatusCode)
		var got api.GetResourceResponse
		require.NoError(t, json.NewDecoder(getResp.Body).Decode(&got))
		return api.ExpectedResourceSettings{
			ResourceIdentifier: got.Resource.ResourceIdentifier,
			Description:        got.Resource.Description,
		}
	}
	baseline := readBaseline()

	// 3. Editor A updates only the description line ending (LF -> CRLF).
	aResp := makeAPIRequest(t, http.MethodPut, resourceURL, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: baseline.ResourceIdentifier,
		Description:        "Orders\r\nBilling",
		ExpectedSettings:   &baseline,
	})
	defer func() { _ = aResp.Body.Close() }()
	require.Equal(t, http.StatusOK, aResp.StatusCode)

	afterA, err := database.GetResourceByID(context.Background(), nil, res.ID)
	require.NoError(t, err)
	assert.Equal(t, "Orders\r\nBilling", afterA.Description)

	// 4. Editor B submits against the old LF baseline (even renaming the identifier): 409 CONCURRENT_UPDATE.
	bStaleResp := makeAPIRequest(t, http.MethodPut, resourceURL, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: baseline.ResourceIdentifier + "-renamed",
		Description:        baseline.Description,
		ExpectedSettings:   &baseline,
	})
	defer func() { _ = bStaleResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, bStaleResp.StatusCode)
	var staleErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(bStaleResp.Body).Decode(&staleErr))
	assert.Equal(t, "CONCURRENT_UPDATE", staleErr.ErrorCode)
	assert.Contains(t, staleErr.ErrorDescription, "This resource's settings changed")
	assert.NotContains(t, staleErr.ErrorDescription, "Orders")

	afterBStale, err := database.GetResourceByID(context.Background(), nil, res.ID)
	require.NoError(t, err)
	assert.Equal(t, afterA.ResourceIdentifier, afterBStale.ResourceIdentifier)
	assert.Equal(t, afterA.Description, afterBStale.Description)
	assert.Equal(t, afterA.UpdatedAt, afterBStale.UpdatedAt)

	// 5. Editor B rereads, reviews, and reapplies the rename keeping CRLF verbatim.
	freshBaseline := readBaseline()
	assert.Equal(t, "Orders\r\nBilling", freshBaseline.Description)
	bRetryResp := makeAPIRequest(t, http.MethodPut, resourceURL, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: freshBaseline.ResourceIdentifier + "-renamed",
		Description:        freshBaseline.Description,
		ExpectedSettings:   &freshBaseline,
	})
	defer func() { _ = bRetryResp.Body.Close() }()
	require.Equal(t, http.StatusOK, bRetryResp.StatusCode)

	// 6. Editor A now holds a stale non-description baseline (old resourceIdentifier): 409 CONCURRENT_UPDATE.
	aStaleResp := makeAPIRequest(t, http.MethodPut, resourceURL, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: freshBaseline.ResourceIdentifier,
		Description:        "Editor A follow-up",
		ExpectedSettings:   &freshBaseline,
	})
	defer func() { _ = aStaleResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, aStaleResp.StatusCode)

	// 7. Editor A rereads and applies the description edit with the current baseline: 200 OK.
	finalBaseline := readBaseline()
	assert.Equal(t, baseline.ResourceIdentifier+"-renamed", finalBaseline.ResourceIdentifier)
	aRetryResp := makeAPIRequest(t, http.MethodPut, resourceURL, accessToken, api.UpdateResourceRequest{
		ResourceIdentifier: finalBaseline.ResourceIdentifier,
		Description:        "Editor A follow-up",
		ExpectedSettings:   &finalBaseline,
	})
	defer func() { _ = aRetryResp.Body.Close() }()
	require.Equal(t, http.StatusOK, aRetryResp.StatusCode)

	finalStored, err := database.GetResourceByID(context.Background(), nil, res.ID)
	require.NoError(t, err)
	assert.Equal(t, baseline.ResourceIdentifier+"-renamed", finalStored.ResourceIdentifier)
	assert.Equal(t, "Editor A follow-up", finalStored.Description)
}
