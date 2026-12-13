package integration

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIUserGet tests the GET /api/v1/admin/users/{id} endpoint
func TestAPIUserGet_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@get.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Get user by ID
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var getUserResponse api.GetUserResponse
	err = json.NewDecoder(resp.Body).Decode(&getUserResponse)
	require.NoError(t, err)

	// Assert: User data should match
	assert.Equal(t, testUser.Email, getUserResponse.User.Email)
	assert.Equal(t, testUser.GivenName, getUserResponse.User.GivenName)
	assert.Equal(t, testUser.FamilyName, getUserResponse.User.FamilyName)
	assert.Equal(t, testUser.Enabled, getUserResponse.User.Enabled)
	assert.Equal(t, testUser.EmailVerified, getUserResponse.User.EmailVerified)
}

func TestAPIUserGet_NotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Get non-existent user
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/99999"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIUserGet_InvalidID(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		name           string
		userID         string
		expectedStatus int
	}{
		{"non-numeric ID", "abc", http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + tc.userID
			resp := makeAPIRequest(t, "GET", url, accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			// Assert: Should return expected status
			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

func TestAPIUserGet_Unauthorized(t *testing.T) {
	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@unauth.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Request without access token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10)
	req, err := http.NewRequest("GET", url, nil)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// TestAPIUserCreatePost tests the POST /api/v1/admin/users/create endpoint
func TestAPIUserCreatePost_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Create user with password (using simple password that meets PasswordPolicyLow - at least 6 chars)
	createReq := api.CreateUserAdminRequest{
		Email:           uniqueEmail("newuser@create.test"),
		GivenName:       "New",
		FamilyName:      "User",
		EmailVerified:   true,
		SetPasswordType: "now",
		Password:        fake.Password(20),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"
	resp := makeAPIRequest(t, "POST", url, accessToken, createReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var createResponse api.CreateUserResponse
	err := json.NewDecoder(resp.Body).Decode(&createResponse)
	require.NoError(t, err)

	// Check for successful creation first
	if resp.StatusCode != http.StatusCreated {
		// Read and print response body for debugging
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Logf("Status: %d, Response body: %s", resp.StatusCode, string(body))
		t.FailNow()
	}

	// Assert: User data should match
	assert.Equal(t, createReq.Email, createResponse.User.Email)
	assert.Equal(t, createReq.GivenName, createResponse.User.GivenName)
	assert.Equal(t, createReq.FamilyName, createResponse.User.FamilyName)
	assert.Equal(t, createReq.EmailVerified, createResponse.User.EmailVerified)
	assert.True(t, createResponse.User.Enabled)

	// Cleanup: Delete created user
	defer func() {
		if createResponse.User.ID > 0 {
			_ = database.DeleteUser(context.Background(), nil, createResponse.User.ID)
		}
	}()

	// Verify user was actually created in database
	createdUser, err := database.GetUserByID(context.Background(), nil, createResponse.User.ID)
	require.NoError(t, err)
	assert.NotNil(t, createdUser)
	assert.Equal(t, createReq.Email, createdUser.Email)
}

func TestAPIUserCreatePost_DuplicateEmail(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create existing user. The duplicate is the point of this test, so
	// the address is drawn once and used twice rather than spelled twice.
	duplicateEmail := uniqueEmail("duplicate@create.test")
	existingUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         duplicateEmail,
		GivenName:     "Existing",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, existingUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, existingUser.ID)
	}()

	// Test: Try to create user with same email
	createReq := api.CreateUserAdminRequest{
		Email:           duplicateEmail,
		GivenName:       "New",
		FamilyName:      "User",
		EmailVerified:   true,
		SetPasswordType: "now",
		Password:        fake.Password(20),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"
	resp := makeAPIRequest(t, "POST", url, accessToken, createReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return conflict
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
}

func TestAPIUserCreatePost_ValidationErrors(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		name           string
		request        api.CreateUserAdminRequest
		expectedStatus int
	}{
		{
			"missing email",
			api.CreateUserAdminRequest{
				GivenName:       "Test",
				FamilyName:      "User",
				SetPasswordType: "now",
				Password:        fake.Password(20),
			},
			http.StatusBadRequest,
		},
		{
			"invalid email format",
			api.CreateUserAdminRequest{
				Email:           "invalid-email",
				GivenName:       "Test",
				FamilyName:      "User",
				SetPasswordType: "now",
				Password:        fake.Password(20),
			},
			http.StatusBadRequest,
		},
		{
			"missing password when required",
			api.CreateUserAdminRequest{
				Email:           "test@validation.test",
				GivenName:       "Test",
				FamilyName:      "User",
				SetPasswordType: "now",
			},
			http.StatusBadRequest,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"
			resp := makeAPIRequest(t, "POST", url, accessToken, tc.request)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

// TestAPIUserCreatePost_AddressLengths holds the new user's address to the limits every path that
// sets one applies (#632): 254 characters in all, the longest SMTP carries (RFC 5321 section
// 4.5.3.1.3), and 64 before the @ (section 4.5.3.1.1). An address within both is created and stored
// as sent; one past either is refused and creates nothing.
func TestAPIUserCreatePost_AddressLengths(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"

	create := func(t *testing.T, email string) (*http.Response, api.ErrorResponse, api.CreateUserResponse) {
		t.Helper()
		resp := makeAPIRequest(t, "POST", url, accessToken, api.CreateUserAdminRequest{
			Email:           email,
			GivenName:       "Long",
			FamilyName:      "Address",
			SetPasswordType: "now",
			Password:        fake.Password(20),
		})
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		var refusal api.ErrorResponse
		var created api.CreateUserResponse
		if resp.StatusCode == http.StatusCreated {
			require.NoError(t, json.Unmarshal(body, &created))
			t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, created.User.ID) })
		} else {
			require.NoError(t, json.Unmarshal(body, &refusal), string(body))
		}
		return resp, refusal, created
	}

	for _, tc := range []struct {
		name  string
		email string
	}{
		{"254 characters", uniqueAddressOfLength(254)},
		{"a local part of 64 characters", uniqueLocalPartOfLength(64) + "@example.com"},
	} {
		t.Run(tc.name+" is created", func(t *testing.T) {
			resp, refusal, created := create(t, tc.email)

			require.Equal(t, http.StatusCreated, resp.StatusCode, refusal.ErrorDescription)
			assert.Equal(t, tc.email, created.User.Email)
			stored, err := database.GetUserByID(context.Background(), nil, created.User.ID)
			require.NoError(t, err)
			require.NotNil(t, stored)
			assert.Equal(t, tc.email, stored.Email)
		})
	}

	for _, tc := range []struct {
		name        string
		email       string
		code        string
		description string
	}{
		{"255 characters", uniqueAddressOfLength(255),
			"EMAIL_TOO_LONG", "The email address cannot exceed a maximum length of 254 characters"},
		{"a local part of 65 characters", uniqueLocalPartOfLength(65) + "@example.com",
			"validator.email.invalid_format", "Please enter a valid email address."},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			resp, refusal, _ := create(t, tc.email)

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Equal(t, tc.code, refusal.ErrorCode)
			assert.Equal(t, tc.description, refusal.ErrorDescription)
			stored, err := database.GetUserByEmail(context.Background(), nil, tc.email)
			require.NoError(t, err)
			assert.Nil(t, stored, "a refused address creates no user")
		})
	}
}

func TestAPIUserCreatePost_InvalidRequestBody(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Invalid JSON
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"
	req, err := http.NewRequest("POST", url, bytes.NewReader([]byte("invalid json")))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 400 Bad Request
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestAPIUserCreatePost_Unauthorized(t *testing.T) {
	// Test: Request without access token
	createReq := api.CreateUserAdminRequest{
		Email:           "unauthorized@create.test",
		GivenName:       "Test",
		FamilyName:      "User",
		SetPasswordType: "now",
		Password:        fake.Password(20),
	}

	reqBody, err := json.Marshal(createReq)
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"
	req, err := http.NewRequest("POST", url, bytes.NewReader(reqBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// TestAPIUserEnabledPut tests the PUT /api/v1/admin/users/{id}/enabled endpoint
func TestAPIUserEnabledPut_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user (enabled by default)
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@enabled.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Disable user
	updateReq := api.UpdateUserEnabledRequest{
		Enabled: false,
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/enabled"
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var updateResponse api.UpdateUserResponse
	err = json.NewDecoder(resp.Body).Decode(&updateResponse)
	require.NoError(t, err)

	// Assert: User should now be disabled
	assert.False(t, updateResponse.User.Enabled)
	assert.Equal(t, testUser.Email, updateResponse.User.Email)

	// Verify in database
	updatedUser, err := database.GetUserByID(context.Background(), nil, testUser.ID)
	require.NoError(t, err)
	assert.False(t, updatedUser.Enabled)
}

func TestAPIUserEnabledPut_EnableUser(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create disabled test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       false,
		Email:         uniqueEmail("disabled@enabled.test"),
		GivenName:     "Disabled",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Enable user
	updateReq := api.UpdateUserEnabledRequest{
		Enabled: true,
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/enabled"
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var updateResponse api.UpdateUserResponse
	err = json.NewDecoder(resp.Body).Decode(&updateResponse)
	require.NoError(t, err)

	// Assert: User should now be enabled
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, updateResponse.User.Enabled)
}

func TestAPIUserEnabledPut_NotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Update non-existent user
	updateReq := api.UpdateUserEnabledRequest{
		Enabled: false,
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/99999/enabled"
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIUserEnabledPut_InvalidID(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Invalid user ID
	updateReq := api.UpdateUserEnabledRequest{
		Enabled: false,
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/invalid/enabled"
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 400 Bad Request
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestAPIUserEnabledPut_InvalidRequestBody(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@invalid.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Invalid JSON
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10) + "/enabled"
	req, err := http.NewRequest("PUT", url, bytes.NewReader([]byte("invalid json")))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 400 Bad Request
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestAPIUserDelete tests the DELETE /api/v1/admin/users/{id} endpoint
func TestAPIUserDelete_Success(t *testing.T) {
	requireDatabaseAuditLogs(t)
	// Setup: Create admin client and get access token
	accessToken, adminClient := createAdminClientWithToken(t)

	// Setup: Create test user and bystander with remembered browsers
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@delete.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	bystander := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("bystander@delete.test"),
		GivenName:     "Bystander",
		FamilyName:    "User",
		EmailVerified: true,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, bystander))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, bystander.ID) })

	now := time.Now().UTC()
	seedRememberedBrowserEntry(t, testUser, "Chrome 131", "Linux",
		now.Add(-2*time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
		testUser.AuthStateGeneration, testUser.OTPConfigGeneration)
	seedRememberedBrowserEntry(t, testUser, "Firefox 132", "macOS",
		now.Add(-48*time.Hour), now.Add(-time.Hour), sql.NullTime{},
		testUser.AuthStateGeneration, testUser.OTPConfigGeneration)
	seedRememberedBrowserEntry(t, testUser, "Safari 18", "iOS",
		now.Add(-3*time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
		testUser.AuthStateGeneration-1, testUser.OTPConfigGeneration)
	bystanderBrowser := seedRememberedBrowserEntry(t, bystander, "Edge 130", "Windows",
		now.Add(-time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
		bystander.AuthStateGeneration, bystander.OTPConfigGeneration)

	// Test: Delete user with machine client token (actor_source: "client")
	resp, requestID := sendAdmin(t, accessToken, http.MethodDelete, "/api/v1/admin/users/"+strconv.FormatInt(testUser.ID, 10), nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var deleteResponse api.SuccessResponse
	err = json.NewDecoder(resp.Body).Decode(&deleteResponse)
	require.NoError(t, err)

	// Assert: Success response
	assert.True(t, deleteResponse.Success)

	// Verify user and remembered browsers were deleted, bystander survived, and audit attributed pre-cascade count
	deletedUser, err := database.GetUserByID(context.Background(), nil, testUser.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedUser)
	deletedBrowsers, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, testUser.ID)
	require.NoError(t, err)
	assert.Empty(t, deletedBrowsers)
	bystanderBrowsers, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, bystander.ID)
	require.NoError(t, err)
	require.Len(t, bystanderBrowsers, 1)
	assert.Equal(t, bystanderBrowser.ManagementID, bystanderBrowsers[0].ManagementID)

	assert.Equal(t, []map[string]any{{
		"user_id":        float64(testUser.ID),
		"reason":         audit.RememberedBrowserReasonAccountDeleted,
		"affected_count": float64(3),
		"actor_source":   audit.RememberedBrowserActorSourceClient,
		"logged_in_user": adminClient.ClientIdentifier,
	}}, auditRows(t, accessToken, audit.EventRememberedBrowserForgotten, requestID))

	// Also verify user-bound administrator deletion attributes actor_source: "administrator",
	// and deleting a user with zero remembered browsers emits no browser audit row.
	adminUser, adminPassword := createTestUserWithPassword(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, adminUser.ID) })
	assignPermissionToUser(t, adminUser.ID, authServerPermissionID(t, builtin.ManagePermissionIdentifier))
	adminUserTok := consoleAccessTokenWithScope(t, adminUser, adminPassword,
		"openid "+builtin.AuthServerResourceIdentifier+":"+builtin.ManagePermissionIdentifier)

	userWithBrowser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("admin-del-browser@delete.test"),
		GivenName:     "With",
		FamilyName:    "Browser",
		EmailVerified: true,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, userWithBrowser))
	seedRememberedBrowserEntry(t, userWithBrowser, "Chrome 131", "Linux",
		now.Add(-time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
		userWithBrowser.AuthStateGeneration, userWithBrowser.OTPConfigGeneration)

	respAdmin, reqIDAdmin := sendAdmin(t, adminUserTok, http.MethodDelete,
		"/api/v1/admin/users/"+strconv.FormatInt(userWithBrowser.ID, 10), nil)
	defer func() { _ = respAdmin.Body.Close() }()
	require.Equal(t, http.StatusOK, respAdmin.StatusCode)
	assert.Equal(t, []map[string]any{{
		"user_id":        float64(userWithBrowser.ID),
		"reason":         audit.RememberedBrowserReasonAccountDeleted,
		"affected_count": float64(1),
		"actor_source":   audit.RememberedBrowserActorSourceAdministrator,
		"logged_in_user": adminUser.Subject,
	}}, auditRows(t, accessToken, audit.EventRememberedBrowserForgotten, reqIDAdmin))

	userWithoutBrowser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("admin-del-none@delete.test"),
		GivenName:     "No",
		FamilyName:    "Browser",
		EmailVerified: true,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, userWithoutBrowser))
	respNone, reqIDNone := sendAdmin(t, adminUserTok, http.MethodDelete,
		"/api/v1/admin/users/"+strconv.FormatInt(userWithoutBrowser.ID, 10), nil)
	defer func() { _ = respNone.Body.Close() }()
	require.Equal(t, http.StatusOK, respNone.StatusCode)
	assert.Empty(t, auditRows(t, accessToken, audit.EventRememberedBrowserForgotten, reqIDNone))
}

func TestAPIUserDelete_NotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Delete non-existent user
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/99999"
	resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIUserDelete_InvalidID(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		id             string
		expectedStatus int
	}{
		{"invalid", http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run("invalid ID: "+tc.id, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + tc.id
			resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			// Assert: Should return expected status
			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

func TestAPIUserDelete_Unauthorized(t *testing.T) {
	// Setup: Create test user
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@delete-unauth.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Request without access token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(testUser.ID, 10)
	req, err := http.NewRequest("DELETE", url, nil)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Verify user was not deleted
	stillExists, err := database.GetUserByID(context.Background(), nil, testUser.ID)
	require.NoError(t, err)
	assert.NotNil(t, stillExists)
}

// TestAPIUserCreatePost_SetPasswordTypeIsEnforced drives the published enum through the real
// endpoint, which is where it matters: openapi.yaml declares setPasswordType as enum [now, email]
// and a generated client acts on that by refusing to send anything else, so the server has to
// refuse it too or the document is narrower on paper than the endpoint is in fact.
//
// Before #350 it did not. The handler compared against the two values and refused nothing else, so
// on a deployment with SMTP configured a third value took neither arm: the account was created
// enabled and holding authserver:manage-account, with no password hash, no forgot-password code and
// no setup email, and nobody was told it existed. The first row below is that request, and it
// answered 201 then.
//
// The unit matrix in handler_api_users_crud_test.go owns the arms and what each writes. This owns
// the status through the real router, on every engine CI runs, and that no row leaves a user behind.
func TestAPIUserCreatePost_SetPasswordTypeIsEnforced(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	password := fake.Password(20)
	for _, tc := range []struct {
		name            string
		setPasswordType string
		password        string
		expectedStatus  int
	}{
		{"a third value", "later", password, http.StatusBadRequest},
		{"a near miss on email", "e-mail", password, http.StatusBadRequest},
		{"the right word in the wrong case", "Email", password, http.StatusBadRequest},
		// Absent is permitted by the schema and means "now", so it is accepted with a password
		// and refused without one. It is refused here for the missing password, not for the
		// missing field, which is the distinction the default exists to make.
		{"absent with a password", "", password, http.StatusCreated},
		{"absent without a password", "", "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			email := uniqueEmail("setpasswordtype@create.test")
			req := api.CreateUserAdminRequest{
				Email:           email,
				GivenName:       "Set",
				FamilyName:      "Password",
				SetPasswordType: tc.setPasswordType,
				Password:        tc.password,
			}

			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"
			resp := makeAPIRequest(t, "POST", url, accessToken, req)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, tc.expectedStatus, resp.StatusCode)

			if tc.expectedStatus != http.StatusCreated {
				// A refusal must leave nothing behind. The defect's whole harm was a row created
				// where the caller was told nothing, so a 400 that still wrote one would be the
				// same failure wearing a different status.
				user, err := database.GetUserByEmail(context.Background(), nil, email)
				require.NoError(t, err)
				assert.Nil(t, user, "a refused create must not have written a user row")
			}
		})
	}
}
