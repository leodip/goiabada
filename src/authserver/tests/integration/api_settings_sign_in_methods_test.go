package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GET and PUT /api/v1/admin/settings/sign-in-methods: authenticated read, valid no-op PUT (zero
// audit events), pointed validation refusal, scope boundaries, and machine repair of an unusable
// stored level restoring interactive sign-in (#1110 decisions 2, 4, 6, 7, 12 and 14).
func TestAPISettingsSignInMethods_GetPutRefusalPermissionsAndMachineRepair(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.AuditLogsInDatabaseEnabled = true
		settings.SignInMethodsLevel1 = `["pwd"]`
		settings.SignInMethodsLevel2 = `["otp"]`
	})

	accessToken, adminClient := createAdminClientWithToken(t)
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/sign-in-methods"

	// 1. Authenticated GET returns full configuration with password-only hint and empty warnings/diagnostics.
	getResp := makeAPIRequest(t, http.MethodGet, endpoint, accessToken, nil)
	defer func() { _ = getResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getResp.StatusCode)
	assert.Equal(t, "application/json", getResp.Header.Get("Content-Type"))

	var initial api.SettingsSignInMethodsResponse
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&initial))
	assert.Equal(t, []string{"pwd"}, initial.Level1)
	assert.Equal(t, []string{"otp"}, initial.Level2)
	require.Len(t, initial.Methods, 3)
	assert.Equal(t, "pwd", initial.Methods[0].ID)
	assert.Nil(t, initial.Methods[0].FallbackOf)
	assert.Equal(t, "otp", initial.Methods[1].ID)
	assert.Nil(t, initial.Methods[1].FallbackOf)
	assert.Equal(t, "recovery_code", initial.Methods[2].ID)
	assert.Nil(t, initial.Methods[2].FallbackOf)
	assert.True(t, initial.Methods[2].Fallback)
	assert.Equal(t, []int{2}, initial.Methods[2].AllowedLevels)
	assert.Equal(t, []api.SignInMethodAdviceResponse{{Code: "restricted_level1", Level: 1, Kinds: []string{}}}, initial.Hints)
	assert.Empty(t, initial.Warnings)
	assert.Empty(t, initial.Diagnostics)

	// 2. Valid unchanged PUT returns the identical representation and emits zero audit events.
	noopResp, noopReqID := sendAdmin(t, accessToken, http.MethodPut, "/api/v1/admin/settings/sign-in-methods", api.UpdateSettingsSignInMethodsRequest{
		Level1: []string{"pwd"},
		Level2: []string{"otp"},
	})
	noopBody, err := io.ReadAll(noopResp.Body)
	_ = noopResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, noopResp.StatusCode, string(noopBody))
	var afterNoop api.SettingsSignInMethodsResponse
	require.NoError(t, json.Unmarshal(noopBody, &afterNoop))
	assert.Equal(t, initial, afterNoop)
	assert.Empty(t, auditRows(t, accessToken, "updated_sign_in_methods_settings", noopReqID),
		"true no-op must emit no updated_sign_in_methods_settings audit event")

	// 3. Pointed validation refusal includes error_code, localized error_description and error_field.
	refuseResp, _ := sendAdmin(t, accessToken, http.MethodPut, "/api/v1/admin/settings/sign-in-methods", api.UpdateSettingsSignInMethodsRequest{
		Level1: []string{"pwd"},
		Level2: []string{"recovery_code"},
	})
	refuseBody, err := io.ReadAll(refuseResp.Body)
	_ = refuseResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, refuseResp.StatusCode, string(refuseBody))
	var refusal api.ErrorResponse
	require.NoError(t, json.Unmarshal(refuseBody, &refusal))
	assert.Equal(t, i18n.ErrCodeSettingsSignInMethodsFallbackMethod, refusal.ErrorCode)
	assert.Equal(t, "/level2/0", refusal.ErrorField)
	assert.NotEmpty(t, refusal.ErrorDescription)

	// 4. Scope boundaries: read-settings can GET (200) and cannot PUT (403 INSUFFICIENT_SCOPE);
	// manage-settings can both GET and PUT (200, no ceiling).
	readTok, readCaller := createClientWithGranularScope(t, builtin.ReadSettingsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, readCaller.ID) })
	readGet := makeAPIRequest(t, http.MethodGet, endpoint, readTok, nil)
	_ = readGet.Body.Close()
	assert.Equal(t, http.StatusOK, readGet.StatusCode)

	readPut := makeAPIRequest(t, http.MethodPut, endpoint, readTok, api.UpdateSettingsSignInMethodsRequest{
		Level1: []string{"pwd"},
		Level2: []string{"otp"},
	})
	defer func() { _ = readPut.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, readPut.StatusCode)
	var scopeRefusal api.ErrorResponse
	require.NoError(t, json.NewDecoder(readPut.Body).Decode(&scopeRefusal))
	assert.Equal(t, "INSUFFICIENT_SCOPE", scopeRefusal.ErrorCode)

	writeTok, writeCaller := createClientWithGranularScope(t, builtin.ManageSettingsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, writeCaller.ID) })
	writePut := makeAPIRequest(t, http.MethodPut, endpoint, writeTok, api.UpdateSettingsSignInMethodsRequest{
		Level1: []string{"pwd"},
		Level2: []string{"otp"},
	})
	_ = writePut.Body.Close()
	assert.Equal(t, http.StatusOK, writePut.StatusCode)

	// 5. Unusable stored level breaks interactive sign-in safely, GET still diagnoses it,
	// machine PUT repairs it with old.invalid_levels in audit, and interactive sign-in works again.
	corrupt := settingsRow(t)
	corrupt.SignInMethodsLevel1 = `["unknown_only"]`
	require.NoError(t, database.UpdateSettings(context.Background(), nil, corrupt))

	user := consoleSignInUser(t, "en")
	client := consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier)

	// Interactive sign-in fails safely while level 1 has no usable method.
	brokenBrowser := createHTTPClient(t)
	brokenBrowser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	authURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?" + url.Values{
		"client_id":             {client.identifier},
		"redirect_uri":          {client.redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"code_challenge":        {testCodeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"repair-state"},
	}.Encode()
	stepResp, err := brokenBrowser.Get(authURL)
	require.NoError(t, err)
	stepLoc := stepResp.Header.Get("Location")
	_ = stepResp.Body.Close()
	require.Equal(t, http.StatusFound, stepResp.StatusCode)
	nextURL, err := stepResp.Request.URL.Parse(stepLoc)
	require.NoError(t, err)
	lvl1Resp, err := brokenBrowser.Get(nextURL.String())
	require.NoError(t, err)
	lvl1Body, err := io.ReadAll(lvl1Resp.Body)
	_ = lvl1Resp.Body.Close()
	require.NoError(t, err)
	assert.NotEqual(t, http.StatusFound, lvl1Resp.StatusCode, "unusable level 1 must refuse sign-in instead of redirecting to password")
	assert.Equal(t, http.StatusInternalServerError, lvl1Resp.StatusCode, string(lvl1Body))

	// GET still succeeds and reports level-1 diagnostics.
	diagResp := makeAPIRequest(t, http.MethodGet, endpoint, accessToken, nil)
	defer func() { _ = diagResp.Body.Close() }()
	require.Equal(t, http.StatusOK, diagResp.StatusCode)
	var diagnosed api.SettingsSignInMethodsResponse
	require.NoError(t, json.NewDecoder(diagResp.Body).Decode(&diagnosed))
	assert.Empty(t, diagnosed.Level1)
	assert.Equal(t, []string{"otp"}, diagnosed.Level2)
	assert.Equal(t, []api.SignInMethodDiagnosticResponse{
		{Code: "invalid_stored_methods", Level: 1},
		{Code: "no_usable_method", Level: 1},
	}, diagnosed.Diagnostics)

	// Machine client-credentials PUT repairs storage and emits one audit event with old.invalid_levels.
	repairResp, repairReqID := sendAdmin(t, accessToken, http.MethodPut, "/api/v1/admin/settings/sign-in-methods", api.UpdateSettingsSignInMethodsRequest{
		Level1: []string{"pwd"},
		Level2: []string{"otp"},
	})
	repairBody, err := io.ReadAll(repairResp.Body)
	_ = repairResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, repairResp.StatusCode, string(repairBody))
	var repaired api.SettingsSignInMethodsResponse
	require.NoError(t, json.Unmarshal(repairBody, &repaired))
	assert.Equal(t, []string{"pwd"}, repaired.Level1)
	assert.Equal(t, []string{"otp"}, repaired.Level2)
	assert.Empty(t, repaired.Diagnostics)

	assert.Equal(t, []map[string]any{{
		"actor_source":   "client",
		"logged_in_user": adminClient.ClientIdentifier,
		"old": map[string]any{
			"level1":         []any{},
			"level2":         []any{"otp"},
			"invalid_levels": []any{float64(1)},
		},
		"new": map[string]any{
			"level1": []any{"pwd"},
			"level2": []any{"otp"},
		},
	}}, auditRows(t, accessToken, "updated_sign_in_methods_settings", repairReqID))

	// Ordinary interactive sign-in works again after repair.
	grantAuthServerPermissions(t, user.ID, builtin.ManagePermissionIdentifier)
	signedIn := signInOn(t, createHTTPClient(t), client, user, nil, nil)
	assert.NotEmpty(t, signedIn.accessToken(t))
}
