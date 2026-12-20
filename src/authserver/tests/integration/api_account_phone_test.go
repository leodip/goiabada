package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getUserAccessTokenWithAccountScopePhone(t *testing.T) (string, *record.User) {
	scope := "openid profile email " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	return createUserAccessTokenWithScope(t, scope)
}

func TestAPIAccountPhonePut_Success(t *testing.T) {
	accessToken, u := getUserAccessTokenWithAccountScopePhone(t)

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/phone"
	reqBody := api.UpdateAccountPhoneRequest{
		PhoneCountryUniqueID: "USA_0",
		PhoneNumber:          "555-123-4567",
	}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var updateResp api.UpdateUserResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)
	assert.Equal(t, u.ID, updateResp.User.ID)
	assert.Equal(t, reqBody.PhoneCountryUniqueID, updateResp.User.PhoneNumberCountryUniqueID)
	assert.Equal(t, reqBody.PhoneNumber, updateResp.User.PhoneNumber)
	assert.False(t, updateResp.User.PhoneNumberVerified)
	// USA_0 must resolve to the "+"-prefixed calling code in the API response.
	assert.Equal(t, "+1", updateResp.User.PhoneNumberCountryCallingCode)

	// Verify persisted changes
	updatedUser, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.NotNil(t, updatedUser)
	assert.Equal(t, reqBody.PhoneCountryUniqueID, updatedUser.PhoneNumberCountryUniqueID)
	assert.Equal(t, reqBody.PhoneNumber, updatedUser.PhoneNumber)
	assert.False(t, updatedUser.PhoneNumberVerified)
	// The "+"-prefixed calling code must be persisted, not just returned.
	assert.Equal(t, "+1", updatedUser.PhoneNumberCountryCallingCode)
}

func TestAPIAccountPhonePut_ClearPhone(t *testing.T) {
	accessToken, u := getUserAccessTokenWithAccountScopePhone(t)

	// First set a phone
	setURL := appConfig.AuthServer.BaseURL + "/api/v1/account/phone"
	_ = makeAPIRequest(t, "PUT", setURL, accessToken, api.UpdateAccountPhoneRequest{
		PhoneCountryUniqueID: "USA_0",
		PhoneNumber:          "555-000-1111",
	})

	// Now clear it
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/phone"
	reqBody := api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "", PhoneNumber: ""}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var updateResp api.UpdateUserResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)
	assert.Equal(t, u.ID, updateResp.User.ID)
	assert.Empty(t, updateResp.User.PhoneNumberCountryUniqueID)
	assert.Empty(t, updateResp.User.PhoneNumberCountryCallingCode)
	assert.Empty(t, updateResp.User.PhoneNumber)
	assert.False(t, updateResp.User.PhoneNumberVerified)
}

func TestAPIAccountPhonePut_ValidationErrors(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScopePhone(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/phone"

	// Phone number without country
	resp1 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "", PhoneNumber: "555-123-4567"})
	defer func() { _ = resp1.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp1.StatusCode)
	var err1 api.ErrorResponse
	_ = json.NewDecoder(resp1.Body).Decode(&err1)
	assert.Equal(t, "You must select a country for your phone number.", err1.ErrorDescription)

	// Country without phone number
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "USA_0", PhoneNumber: ""})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	var err2 api.ErrorResponse
	_ = json.NewDecoder(resp2.Body).Decode(&err2)
	assert.Equal(t, "Enter the phone number. To remove it, set the country to Not set.", err2.ErrorDescription)

	// Too many digits (>15 with calling code, >30 local digits)
	resp3 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "USA_0", PhoneNumber: "1234567890123456789012345678901"})
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp3.StatusCode)
	var err3 api.ErrorResponse
	_ = json.NewDecoder(resp3.Body).Decode(&err3)
	assert.Equal(t, "validator.phone.too_many_digits", err3.ErrorCode)
	assert.Equal(t, "With +1, this number has 32 digits; an international number has at most 15. Check it's entered as dialled from another country.", err3.ErrorDescription)

	// Too many digits for E.164 (Portugal +351 + 13 digits = 16)
	resp4 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "PRT_0", PhoneNumber: "9123 4567 89123"})
	defer func() { _ = resp4.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp4.StatusCode)
	var err4 api.ErrorResponse
	_ = json.NewDecoder(resp4.Body).Decode(&err4)
	assert.Equal(t, "validator.phone.too_many_digits", err4.ErrorCode)
	assert.Equal(t, "With +351, this number has 16 digits; an international number has at most 15. Check it's entered as dialled from another country.", err4.ErrorDescription)

	// Invalid characters
	resp5 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "USA_0", PhoneNumber: "555-ABC-DEFG"})
	defer func() { _ = resp5.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp5.StatusCode)
	var err5 api.ErrorResponse
	_ = json.NewDecoder(resp5.Body).Decode(&err5)
	assert.Equal(t, "Please enter a valid number. Phone numbers can contain only digits, and may include single spaces or hyphens as separators.", err5.ErrorDescription)

	// Invalid country id
	resp6 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "INVALID_COUNTRY", PhoneNumber: "555-123-4567"})
	defer func() { _ = resp6.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp6.StatusCode)
	var err6 api.ErrorResponse
	_ = json.NewDecoder(resp6.Body).Decode(&err6)
	assert.Equal(t, "Phone country is invalid.", err6.ErrorDescription)
}

func TestAPIAccountPhonePut_UnauthorizedAndScope(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/phone"

	// No token
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	body1, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Contains(t, string(body1), "Access token required.")

	// Invalid token
	respInvalid := makeAPIRequest(t, "PUT", url, "invalid-token", api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "USA_0", PhoneNumber: "555-123-4567"})
	defer func() { _ = respInvalid.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, respInvalid.StatusCode)
	bodyInvalid, _ := io.ReadAll(respInvalid.Body)
	assert.Contains(t, string(bodyInvalid), "The access token is invalid.")

	// Insufficient scope
	tok := createClientCredentialsTokenWithoutRouteScope(t)
	resp2 := makeAPIRequest(t, "PUT", url, tok, api.UpdateAccountPhoneRequest{PhoneCountryUniqueID: "USA_0", PhoneNumber: "555-123-4567"})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp2.StatusCode)
	body2, _ := io.ReadAll(resp2.Body)
	assert.Contains(t, string(body2), "Insufficient scope.")
}

func TestAPIAccountPhonePut_InvalidRequestBody(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScopePhone(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/phone"

	// Invalid JSON (no body)
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Invalid request body", errResp.ErrorDescription)
}
