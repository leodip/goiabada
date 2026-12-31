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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Regression tests for #1318: PUT endpoints refuse omitted or null required fields with 400 and
// error_field rather than resetting stored values to Go zero values.

func TestAPISettingsGeneralPut_OmittingPKCERequiredIsRefused(t *testing.T) {
	before := changeSettings(t, func(settings *record.Settings) { settings.PKCERequired = true })
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/general"

	for name, body := range map[string]string{
		"absent": `{"appName":"Renamed","issuer":"` + before.Issuer + `","selfRegistrationEnabled":false,"selfRegistrationRequiresEmailVerification":false,"dynamicClientRegistrationEnabled":false,"passwordPolicy":"low","implicitFlowEnabled":false,"resourceOwnerPasswordCredentialsEnabled":false,"accountDeletionEnabled":false,"accountHubEnabled":false}`,
		"null":   `{"appName":"Renamed","issuer":"` + before.Issuer + `","selfRegistrationEnabled":false,"selfRegistrationRequiresEmailVerification":false,"dynamicClientRegistrationEnabled":false,"passwordPolicy":"low","pkceRequired":null,"implicitFlowEnabled":false,"resourceOwnerPasswordCredentialsEnabled":false,"accountDeletionEnabled":false,"accountHubEnabled":false}`,
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPut, url, strings.NewReader(body))
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Content-Type", "application/json")

			resp, err := createHTTPClient(t).Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
			assert.Equal(t, "/pkceRequired", errResp.ErrorField)

			after, err := database.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, err)
			assert.True(t, after.PKCERequired, "pkceRequired stays true")
			assert.Equal(t, before.AppName, after.AppName, "nothing saved")
		})
	}
}

func TestAPIClientUpdatePut_OmittingEnabledIsRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	ctx := context.Background()

	client := &record.Client{
		ClientIdentifier:         "put-req-" + fake.LetterN(8),
		Description:              "Original description",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel1,
		AllowRememberedBrowser:   true,
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, client.ID) })

	expected := expectedSettingsFromClientByID(t, client.ID)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10)

	baseBody := func() map[string]any {
		return map[string]any{
			"clientIdentifier":  client.ClientIdentifier,
			"description":       "Changed description",
			"displayName":       "",
			"websiteUrl":        "",
			"privacyPolicyUrl":  "",
			"termsOfServiceUrl": "",
			"showLogo":          false,
			"showDisplayName":   false,
			"showDescription":   false,
			"showWebsiteUrl":    false,
			"consentRequired":   false,
			"defaultAcrLevel":   string(record.ACRLevel1),
			"expectedSettings":  expected,
		}
	}

	for name, body := range map[string]map[string]any{
		"absent": baseBody(),
		"null": func() map[string]any {
			b := baseBody()
			b["enabled"] = nil
			return b
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			resp := makeAPIRequest(t, http.MethodPut, url, accessToken, body)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
			assert.Equal(t, "/enabled", errResp.ErrorField)

			after, err := database.GetClientByID(ctx, nil, client.ID)
			require.NoError(t, err)
			assert.True(t, after.Enabled, "client stays enabled")
			assert.Equal(t, "Original description", after.Description, "nothing saved")
		})
	}
}

func TestAPIAccountOTPPut_MissingRequiredFieldsAreRefused(t *testing.T) {
	accessToken, user := consoleAccountUser(t, "OtpPutReq#123456")
	ctx := context.Background()

	// Seed an enabled OTP state so an omitted enabled field would otherwise have disabled it.
	secret := "JBSWY3DPEHPK3PXP"
	enc, err := dataCipher.Encrypt(secret)
	require.NoError(t, err)
	user.OTPEnabled = true
	user.OTPSecretEncrypted = enc
	require.NoError(t, database.UpdateUser(ctx, nil, user))

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"

	for _, tc := range []struct {
		name      string
		body      string
		wantCode  string
		wantField string
	}{
		{
			name:      "omitted enabled",
			body:      `{}`,
			wantCode:  "VALIDATION_ERROR",
			wantField: "/enabled",
		},
		{
			name:      "null enabled",
			body:      `{"enabled":null}`,
			wantCode:  "VALIDATION_ERROR",
			wantField: "/enabled",
		},
		{
			name:      "enabled true omitting otpCode",
			body:      `{"enabled":true}`,
			wantCode:  "OTP_CODE_REQUIRED",
			wantField: "/otpCode",
		},
		{
			name:      "enabled true with null otpCode",
			body:      `{"enabled":true,"otpCode":null}`,
			wantCode:  "OTP_CODE_REQUIRED",
			wantField: "/otpCode",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPut, url, strings.NewReader(tc.body))
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Content-Type", "application/json")

			resp, err := createHTTPClient(t).Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, tc.wantCode, errResp.ErrorCode)
			assert.Equal(t, tc.wantField, errResp.ErrorField)

			after, err := database.GetUserByID(ctx, nil, user.ID)
			require.NoError(t, err)
			assert.True(t, after.OTPEnabled, "OTP state untouched on refused PUT")
		})
	}
}
