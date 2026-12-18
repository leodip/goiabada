package protocolvalidation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation/mocks"
)

func TestValidateTokenRequest_ClientCredentials(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{}
	ctx := context.Background()

	t.Run("Client credentials flow not enabled", func(t *testing.T) {
		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "client1",
			ClientSecret: "secret",
		}

		// The client authenticates, so the refusal is the flow's: a wrong secret is answered
		// before it (#905). Refused before reading the client's permissions.
		secretEncrypted, err := testDataCipher.Encrypt("secret")
		require.NoError(t, err)
		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "client1",
			Enabled:                  true,
			ClientCredentialsEnabled: false,
			ClientSecretEncrypted:    secretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "client1").Return(client, nil).Once()

		result, err := validator.ValidateTokenRequest(ctx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "unauthorized_client", customErr.Code())
		assert.Equal(t, "The client associated with the provided client_id does not support client credentials flow.", customErr.Description())
		assert.Equal(t, 400, customErr.HTTPStatus())
		mockDB.AssertNotCalled(t, "GetClientPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Public client not eligible for client credentials", func(t *testing.T) {
		// No secret: a public client that sends one is told to remove it first (#905 decision 3).
		// Refused before reading the client's permissions.
		input := &ValidateTokenRequestInput{
			GrantType: "client_credentials",
			ClientID:  "client1",
		}

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "client1",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 true,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "client1").Return(client, nil).Once()

		result, err := validator.ValidateTokenRequest(ctx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "unauthorized_client", customErr.Code())
		assert.Equal(t, "A public client is not eligible for the client credentials flow. Please review the client configuration.", customErr.Description())
		assert.Equal(t, 400, customErr.HTTPStatus())
		mockDB.AssertNotCalled(t, "GetClientPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Missing client secret", func(t *testing.T) {
		input := &ValidateTokenRequestInput{
			GrantType: "client_credentials",
			ClientID:  "client1",
			// ClientSecret is intentionally left empty
		}

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "client1",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "client1").Return(client, nil).Once()

		result, err := validator.ValidateTokenRequest(ctx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		// RFC 6749 Section 5.2: invalid_client for missing client credentials
		assert.Equal(t, "invalid_client", customErr.Code())
		assert.Equal(t, "This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed.", customErr.Description())
		assert.Equal(t, http.StatusUnauthorized, customErr.HTTPStatus())
	})

	t.Run("Valid client credentials request", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "resource:permission",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return([]string{"resource:permission"}, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, client, grantAs[*ClientCredentialsGrant](t, result).Client)
		assert.Equal(t, "resource:permission", grantAs[*ClientCredentialsGrant](t, result).Scope)
		mockDB.AssertExpectations(t)
	})

	t.Run("Invalid client secret", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "invalid_secret",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "invalid_client", customErr.Code())
		assert.Equal(t, "Client authentication failed. Please review your client_secret.", customErr.Description())
	})

	t.Run("Valid scope", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "resource1:read resource2:write",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return([]string{"resource1:read", "resource2:write"}, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, "resource1:read resource2:write", grantAs[*ClientCredentialsGrant](t, result).Scope)
		mockDB.AssertExpectations(t)
	})

	t.Run("Invalid scope format", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "invalid_scope",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "invalid_scope", customErr.Code())
		assert.Contains(t, customErr.Description(), "Invalid scope format")
	})

	t.Run("Scope not granted to client", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "resource:read",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil).Once()
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "resource").Return(&record.Resource{ID: 1, ResourceIdentifier: "resource"}, nil).Once()
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return([]record.Permission{{ID: 10, PermissionIdentifier: "read", ResourceID: 1}}, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "invalid_scope", customErr.Code())
		assert.Contains(t, customErr.Description(), "Permission to access scope 'resource:read' is not granted to the client")
	})

	t.Run("ID token scope in client credentials", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "openid profile",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "invalid_scope", customErr.Code())
		assert.Contains(t, customErr.Description(), "Id token scopes (such as 'openid') are not supported in the client credentials flow")
	})

	t.Run("Roles scope alone or mixed is refused in client credentials flow", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			scope string
		}{
			{name: "roles alone", scope: "roles"},
			{name: "mixed with held permission", scope: "resource:permission roles"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
				mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

				validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

				clientSecret := "valid_secret"
				clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

				client := &record.Client{
					ID:                       1,
					ClientIdentifier:         "valid_client",
					Enabled:                  true,
					ClientCredentialsEnabled: true,
					IsPublic:                 false,
					ClientSecretEncrypted:    clientSecretEncrypted,
				}

				mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
				mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
					Return([]string{"resource:permission"}, nil).Once()

				result, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
					GrantType:    "client_credentials",
					ClientID:     "valid_client",
					ClientSecret: clientSecret,
					Scope:        tc.scope,
				})

				assert.Nil(t, result)
				require.Error(t, err)
				var customErr *oauth.ErrorDetail
				require.ErrorAs(t, err, &customErr)
				assert.Equal(t, http.StatusBadRequest, customErr.HTTPStatus())
				assert.Equal(t, "invalid_scope", customErr.Code())
				assert.Contains(t, customErr.Description(), "Id token scopes (such as 'roles') are not supported in the client credentials flow")
				mockDB.AssertExpectations(t)
			})
		}
	})

	t.Run("Non-existent resource in scope", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "non_existent_resource:read",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil).Once()
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "non_existent_resource").Return(nil, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "invalid_scope", customErr.Code())
		assert.Contains(t, customErr.Description(), "Could not find a resource with identifier 'non_existent_resource'")
	})

	t.Run("Non-existent permission in scope", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "resource:non_existent_permission",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil).Once()
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "resource").Return(&record.Resource{ID: 1, ResourceIdentifier: "resource"}, nil).Once()
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return([]record.Permission{}, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		assert.Nil(t, result)
		require.Error(t, err)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		assert.True(t, ok)
		assert.Equal(t, "invalid_scope", customErr.Code())
		assert.Contains(t, customErr.Description(), "The resource identified by 'resource' doesn't grant the 'non_existent_permission' permission")
	})

	t.Run("Multiple valid scopes", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

		validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

		subtestCtx := context.Background()

		input := &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "valid_client",
			ClientSecret: "valid_secret",
			Scope:        "resource1:read resource2:write resource3:delete",
		}

		clientSecret := "valid_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "valid_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return([]string{"resource1:read", "resource2:write", "resource3:delete"}, nil).Once()

		result, err := validator.ValidateTokenRequest(subtestCtx, settings, input)

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, "resource1:read resource2:write resource3:delete", grantAs[*ClientCredentialsGrant](t, result).Scope)
		mockDB.AssertExpectations(t)
	})

	// --- Resource-scoped permission ownership (#104, #1116) --------------------------
	//
	// permission_identifier is unique per resource, never globally, and the
	// docs steer users toward generic names ("read", "write", "manage"). Held scopes
	// from GetClientPermissionScopes are resource:permission strings across direct
	// grants, direct roles and groups, so holding "billing-api:read" does not grant
	// "reports-api:read", and holding "billing-api:manage" does not reach
	// "authserver:manage".
	var (
		billingRead      = record.Permission{ID: 10, PermissionIdentifier: "read", ResourceID: 1}
		billingManage    = record.Permission{ID: 12, PermissionIdentifier: "manage", ResourceID: 1}
		reportsRead      = record.Permission{ID: 20, PermissionIdentifier: "read", ResourceID: 2}
		archiveRead      = record.Permission{ID: 30, PermissionIdentifier: "read", ResourceID: 3}
		authserverManage = record.Permission{ID: 40, PermissionIdentifier: "manage", ResourceID: 4}
	)

	ccSecretEncrypted, _ := testDataCipher.Encrypt("valid_secret")

	// Registered with .Maybe() because only scopes outside the client's held set are
	// resolved to word their refusal.
	registerCatalog := func(mockDB *datamocks.Database) {
		for _, r := range []struct {
			identifier string
			id         int64
			perms      []record.Permission
		}{
			{"billing-api", 1, []record.Permission{billingRead, billingManage}},
			{"reports-api", 2, []record.Permission{reportsRead}},
			{"archive-api", 3, []record.Permission{archiveRead}},
			{"authserver", 4, []record.Permission{authserverManage}},
		} {
			mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, r.identifier).
				Return(&record.Resource{ID: r.id, ResourceIdentifier: r.identifier}, nil).Maybe()
			mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, r.id).Return(r.perms, nil).Maybe()
		}
		for _, unknown := range []string{"nope-api", ""} {
			mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, unknown).Return(nil, nil).Maybe()
		}
	}

	// runCC drives one client credentials request against the catalog above.
	// wantCode == "" means the request must be accepted with scope wantScope.
	runCC := func(t *testing.T, heldScopes []string, scope, wantCode, wantDesc, wantScope string) {
		t.Helper()

		mockDB := datamocks.NewDatabase(t)
		validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t), protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "cc_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    ccSecretEncrypted,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "cc_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(heldScopes, nil).Once()
		registerCatalog(mockDB)

		result, err := validator.ValidateTokenRequest(ctx, settings, &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "cc_client",
			ClientSecret: "valid_secret",
			Scope:        scope,
		})

		if wantCode == "" {
			require.NoError(t, err)
			if assert.NotNil(t, result) {
				assert.Equal(t, wantScope, grantAs[*ClientCredentialsGrant](t, result).Scope)
			}
			return
		}

		assert.Nil(t, result)
		var customErr *oauth.ErrorDetail
		ok := errors.As(err, &customErr)
		if !assert.True(t, ok, "expected *oauth.ErrorDetail, got %T: %v", err, err) {
			return
		}
		var refusal *TokenRefusalError
		require.ErrorAs(t, err, &refusal)
		assert.Equal(t, int64(1), refusal.ClientID)
		assert.Equal(t, int64(0), refusal.UserID)
		assert.Equal(t, wantCode, customErr.Code())
		assert.Contains(t, customErr.Description(), wantDesc)
	}

	ownershipCases := []struct {
		name       string
		heldScopes []string
		scope      string
		wantCode   string
		wantDesc   string
		wantScope  string
	}{
		{
			name:       "cross-resource read is denied",
			heldScopes: []string{"billing-api:read"},
			scope:      "reports-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'reports-api:read' is not granted to the client.",
		},
		{
			name:       "same-resource read is allowed",
			heldScopes: []string{"billing-api:read"},
			scope:      "billing-api:read",
			wantScope:  "billing-api:read",
		},
		{
			name:       "cross-resource read is denied in the other direction",
			heldScopes: []string{"reports-api:read"},
			scope:      "billing-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'billing-api:read' is not granted to the client.",
		},
		{
			name:       "holding the identifier on two other resources does not help",
			heldScopes: []string{"billing-api:read", "archive-api:read"},
			scope:      "reports-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'reports-api:read' is not granted to the client.",
		},
		{
			name:       "a denied scope after a granted one is still denied",
			heldScopes: []string{"billing-api:read"},
			scope:      "billing-api:read reports-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'reports-api:read' is not granted to the client.",
		},
		{
			name:       "a denied scope before a granted one is still denied",
			heldScopes: []string{"billing-api:read"},
			scope:      "reports-api:read billing-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'reports-api:read' is not granted to the client.",
		},
		{
			name:       "custom manage does not reach authserver manage",
			heldScopes: []string{"billing-api:manage"},
			scope:      "authserver:manage",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'authserver:manage' is not granted to the client.",
		},
		{
			name:       "a genuine authserver manage grant still works",
			heldScopes: []string{"authserver:manage"},
			scope:      "authserver:manage",
			wantScope:  "authserver:manage",
		},
		{
			name:       "a repeated cross-resource scope is denied",
			heldScopes: []string{"billing-api:read"},
			scope:      "reports-api:read reports-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'reports-api:read' is not granted to the client.",
		},
		{
			name:       "unknown resource",
			heldScopes: []string{"billing-api:read"},
			scope:      "nope-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Could not find a resource with identifier 'nope-api'",
		},
		{
			name:       "permission does not exist on the requested resource",
			heldScopes: []string{"billing-api:read"},
			scope:      "billing-api:delete",
			wantCode:   "invalid_scope",
			wantDesc:   "doesn't grant the 'delete' permission",
		},
		{
			name:       "authserver:userinfo, a permission the authserver resource no longer has",
			heldScopes: []string{"authserver:manage"},
			scope:      "authserver:userinfo",
			wantCode:   "invalid_scope",
			wantDesc:   "Scope 'authserver:userinfo' is not recognized. The resource identified by 'authserver' doesn't grant the 'userinfo' permission.",
		},
		{
			name:       "client holds no permissions at all",
			heldScopes: nil,
			scope:      "billing-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "Permission to access scope 'billing-api:read' is not granted to the client.",
		},
		{
			name:       "too many colon-separated parts",
			heldScopes: []string{"billing-api:read"},
			scope:      "billing-api:read:extra",
			wantCode:   "invalid_scope",
			wantDesc:   "Invalid scope format",
		},
		{
			name:       "empty permission part",
			heldScopes: []string{"billing-api:read"},
			scope:      "billing-api:",
			wantCode:   "invalid_scope",
			wantDesc:   "doesn't grant the '' permission",
		},
		{
			name:       "empty resource part",
			heldScopes: []string{"billing-api:read"},
			scope:      ":read",
			wantCode:   "invalid_scope",
			wantDesc:   "Could not find a resource with identifier ''",
		},
		{
			name:       "only colons",
			heldScopes: []string{"billing-api:read"},
			scope:      "::",
			wantCode:   "invalid_scope",
			wantDesc:   "Invalid scope format",
		},
		{
			name:       "no colon at all",
			heldScopes: []string{"billing-api:read"},
			scope:      "billing-api",
			wantCode:   "invalid_scope",
			wantDesc:   "Invalid scope format",
		},
		{
			name:       "openid is rejected for this grant",
			heldScopes: []string{"billing-api:read"},
			scope:      "openid",
			wantCode:   "invalid_scope",
			wantDesc:   "are not supported in the client credentials flow",
		},
		{
			name:       "offline_access is rejected for this grant",
			heldScopes: []string{"billing-api:read"},
			scope:      "offline_access",
			wantCode:   "invalid_scope",
			wantDesc:   "are not supported in the client credentials flow",
		},
		{
			name:       "an OIDC scope alongside a granted one is still rejected",
			heldScopes: []string{"billing-api:read"},
			scope:      "openid billing-api:read",
			wantCode:   "invalid_scope",
			wantDesc:   "are not supported in the client credentials flow",
		},
		{
			name:       "uppercase OPENID falls through to the format check",
			heldScopes: []string{"billing-api:read"},
			scope:      "OPENID",
			wantCode:   "invalid_scope",
			wantDesc:   "Invalid scope format",
		},
		{
			name:       "uppercase OFFLINE_ACCESS falls through to the format check",
			heldScopes: []string{"billing-api:read"},
			scope:      "OFFLINE_ACCESS",
			wantCode:   "invalid_scope",
			wantDesc:   "Invalid scope format",
		},
	}

	for _, tc := range ownershipCases {
		t.Run(tc.name, func(t *testing.T) {
			runCC(t, tc.heldScopes, tc.scope, tc.wantCode, tc.wantDesc, tc.wantScope)
		})
	}

	// A database failure must propagate as an error (a 500), not be swallowed into an
	// invalid_scope denial.
	for _, tc := range []struct {
		name  string
		scope string
		setup func(*datamocks.Database)
	}{
		{
			name:  "GetClientPermissionScopes error propagates",
			scope: "billing-api:read",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
					Return(nil, errors.New("database is down")).Once()
			},
		},
		{
			name:  "GetResourceByResourceIdentifier error propagates for an unheld scope",
			scope: "reports-api:read",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
					Return([]string{"billing-api:read"}, nil).Once()
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "reports-api").
					Return(nil, errors.New("database is down")).Once()
			},
		},
		{
			name:  "GetPermissionsByResourceID error propagates for an unheld scope",
			scope: "reports-api:read",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
					Return([]string{"billing-api:read"}, nil).Once()
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "reports-api").
					Return(&record.Resource{ID: 2, ResourceIdentifier: "reports-api"}, nil).Once()
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(2)).
					Return(nil, errors.New("database is down")).Once()
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t), protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

			client := &record.Client{
				ID:                       1,
				ClientIdentifier:         "cc_client",
				Enabled:                  true,
				ClientCredentialsEnabled: true,
				IsPublic:                 false,
				ClientSecretEncrypted:    ccSecretEncrypted,
			}

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "cc_client").Return(client, nil).Once()
			tc.setup(mockDB)

			result, err := validator.ValidateTokenRequest(ctx, settings, &ValidateTokenRequestInput{
				GrantType:    "client_credentials",
				ClientID:     "cc_client",
				ClientSecret: "valid_secret",
				Scope:        tc.scope,
			})

			assert.Nil(t, result)
			require.EqualError(t, err, "database is down")
			var refusal *TokenRefusalError
			assert.NotErrorAs(t, err, &refusal)
			var errorDetail *oauth.ErrorDetail
			isErrorDetail := errors.As(err, &errorDetail)
			assert.False(t, isErrorDetail, "a database failure must not be reported as an OAuth error")
		})
	}
}

// TestValidateTokenRequest_ClientCredentials_NoScopeGiven covers omitting scope so the client gets
// every scope it holds by any route (direct grants, direct roles and groups) from one
// GetClientPermissionScopes read, with no scope lookups, and refuses an empty default as
// invalid_scope (RFC 6749 §3.3).
func TestValidateTokenRequest_ClientCredentials_NoScopeGiven(t *testing.T) {
	testCases := []struct {
		name       string
		heldScopes []string
		wantScope  string
		wantErr    string
	}{
		{
			name:       "the same permission identifier on two resources yields both scopes",
			heldScopes: []string{"billing-api:read", "reports-api:read"},
			wantScope:  "billing-api:read reports-api:read",
		},
		{
			name:       "a single grant yields a single scope",
			heldScopes: []string{"billing-api:read"},
			wantScope:  "billing-api:read",
		},
		{
			name:       "no held permissions refuses an omitted scope",
			heldScopes: nil,
			wantErr:    "The client holds no permissions, so a request without a scope has nothing to grant.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t), protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)
			settings := &record.Settings{}
			ctx := context.Background()

			clientSecretEncrypted, err := testDataCipher.Encrypt("valid_secret")
			require.NoError(t, err)
			client := &record.Client{
				ID:                       1,
				ClientIdentifier:         "cc_client",
				Enabled:                  true,
				ClientCredentialsEnabled: true,
				IsPublic:                 false,
				ClientSecretEncrypted:    clientSecretEncrypted,
			}

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "cc_client").Return(client, nil).Once()
			mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
				Return(tc.heldScopes, nil).Once()

			result, err := validator.ValidateTokenRequest(ctx, settings, &ValidateTokenRequestInput{
				GrantType:    "client_credentials",
				ClientID:     "cc_client",
				ClientSecret: "valid_secret",
			})

			if tc.wantErr != "" {
				assert.Nil(t, result)
				var detail *oauth.ErrorDetail
				require.ErrorAs(t, err, &detail)
				var refusal *TokenRefusalError
				require.ErrorAs(t, err, &refusal)
				assert.Equal(t, int64(1), refusal.ClientID)
				assert.Equal(t, int64(0), refusal.UserID)
				assert.Equal(t, "invalid_scope", detail.Code())
				assert.Equal(t, tc.wantErr, detail.Description())
				assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
				mockDB.AssertExpectations(t)
				return
			}

			require.NoError(t, err)
			if assert.NotNil(t, result) {
				assert.Equal(t, tc.wantScope, grantAs[*ClientCredentialsGrant](t, result).Scope)
			}
			mockDB.AssertNotCalled(t, "GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything)
			mockDB.AssertNotCalled(t, "GetPermissionsByResourceID", mock.Anything, mock.Anything, mock.Anything)
			mockDB.AssertExpectations(t)
		})
	}
}

// TestValidateTokenRequest_ClientCredentials_CountsDatabaseReads guards #906: a request naming ten
// held scopes on one API reads GetClientPermissionScopes once and resolves zero scopes; a request
// mixing held scopes with one unheld scope resolves only the unheld scope to word its refusal.
func TestValidateTokenRequest_ClientCredentials_CountsDatabaseReads(t *testing.T) {
	settings := &record.Settings{}
	ctx := context.Background()
	clientSecretEncrypted, err := testDataCipher.Encrypt("valid_secret")
	require.NoError(t, err)

	tenHeld := make([]string, 10)
	for i := range tenHeld {
		tenHeld[i] = fmt.Sprintf("orders-api:perm-%d", i+1)
	}

	t.Run("ten held scopes on one API cost one read and zero scope lookups", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t), protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "cc_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		scopeReads := 0
		resourceLookups := 0
		permissionLookups := 0

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "cc_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Run(func(mock.Arguments) { scopeReads++ }).
			Return(tenHeld, nil).Once()
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { resourceLookups++ }).
			Return(nil, nil).Maybe()
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { permissionLookups++ }).
			Return(nil, nil).Maybe()

		requested := strings.Join(tenHeld, " ")
		result, err := validator.ValidateTokenRequest(ctx, settings, &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "cc_client",
			ClientSecret: "valid_secret",
			Scope:        requested,
		})

		require.NoError(t, err)
		assert.Equal(t, requested, grantAs[*ClientCredentialsGrant](t, result).Scope)
		assert.Equal(t, 1, scopeReads, "one read of the client's held scopes")
		assert.Equal(t, 0, resourceLookups, "no resource lookup for held scopes")
		assert.Equal(t, 0, permissionLookups, "no permission lookup for held scopes")
	})

	t.Run("only a scope outside the held set is resolved to word its refusal", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t), protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "cc_client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}

		scopeReads := 0
		resourceLookups := 0
		permissionLookups := 0

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "cc_client").Return(client, nil).Once()
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Run(func(mock.Arguments) { scopeReads++ }).
			Return(tenHeld[:9], nil).Once()
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "orders-api").
			Run(func(mock.Arguments) { resourceLookups++ }).
			Return(&record.Resource{ID: 1, ResourceIdentifier: "orders-api"}, nil).Once()
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).
			Run(func(mock.Arguments) { permissionLookups++ }).
			Return([]record.Permission{{ID: 100, PermissionIdentifier: "perm-10", ResourceID: 1}}, nil).Once()

		requested := strings.Join(tenHeld, " ")
		result, err := validator.ValidateTokenRequest(ctx, settings, &ValidateTokenRequestInput{
			GrantType:    "client_credentials",
			ClientID:     "cc_client",
			ClientSecret: "valid_secret",
			Scope:        requested,
		})

		assert.Nil(t, result)
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, err, &detail)
		assert.Equal(t, "invalid_scope", detail.Code())
		assert.Equal(t, "Permission to access scope 'orders-api:perm-10' is not granted to the client.", detail.Description())
		assert.Equal(t, 1, scopeReads, "one read of the client's held scopes")
		assert.Equal(t, 1, resourceLookups, "only the unheld scope resolves its resource")
		assert.Equal(t, 1, permissionLookups, "only the unheld scope resolves its resource's permissions")
	})
}
