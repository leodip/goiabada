package liveness

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Administrative authority checks for user and client credentials access tokens (#944 decisions 1
// to 3 and 10):
//
//   - A user's token carrying any of the six administrative scopes is refused if its client is no
//     longer allowed to request administrative scopes (AdministrativeScopeNotAllowed, 0 extra
//     reads) or if the user no longer holds each administrative permission the token carries
//     (AdministrativePermissionNotHeld, 1 extra read).
//   - A client's own token (no auth_time) carrying any of the six administrative scopes is never
//     judged by the allowance switch and is refused if the client no longer holds each
//     administrative permission the token carries (AdministrativePermissionNotHeld, 1 extra read).
//   - The admin console's own client is always allowed regardless of its stored flag.
//   - A token carrying no administrative scope costs no extra read, even when the client is not
//     allowed administrative scopes or the holder lost manage-account or a non-admin permission.
//   - Every existing check runs ahead of this one, so a token refused by an earlier check never
//     pays the extra read and is not revocable, whereas a token refused only here is revocable.

var allowedAdminClient = &record.Client{
	ID:                          7,
	ClientIdentifier:            clientIdentifier,
	Enabled:                     true,
	AuthorizationCodeEnabled:    true,
	AdministrativeScopesAllowed: true,
}

func expectAllowedAdminClient(database *datamocks.Database) {
	database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).
		Return(allowedAdminClient, nil).Once()
}

func TestAccessToken_AdministrativePermissions_AllSixCoveredScopes(t *testing.T) {
	allSix := []struct {
		scope      string
		identifier string
	}{
		{scope: "authserver:manage", identifier: "manage"},
		{scope: "authserver:admin-read", identifier: "admin-read"},
		{scope: "authserver:manage-users", identifier: "manage-users"},
		{scope: "authserver:manage-clients", identifier: "manage-clients"},
		{scope: "authserver:manage-settings", identifier: "manage-settings"},
		{scope: "authserver:browser-sessions", identifier: "browser-sessions"},
	}

	user := &record.User{ID: 11, Subject: "admin-1", Enabled: true}

	for _, tc := range allSix {
		t.Run(tc.scope+" held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectAllowedAdminClient(database)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			database.On("GetUserPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), user.ID, builtin.AuthServerResourceIdentifier).
				Return([]string{tc.identifier}, nil).Once()

			token := accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  "grant-1",
				"scope":     "openid " + tc.scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, Live, verdict.Refusal)
			assert.True(t, verdict.Live())
			assert.True(t, verdict.Revocable())
			assert.Empty(t, verdict.Scope)
			assert.Same(t, user, verdict.User)
			assert.Same(t, allowedAdminClient, verdict.Client)
		})

		t.Run(tc.scope+" no longer held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectAllowedAdminClient(database)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			database.On("GetUserPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), user.ID, builtin.AuthServerResourceIdentifier).
				Return([]string{"manage-account"}, nil).Once()

			token := accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  "grant-1",
				"scope":     "openid " + tc.scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, AdministrativePermissionNotHeld, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.True(t, verdict.Revocable(), "refused only for lost permission remains revocable")
			assert.Equal(t, tc.scope, verdict.Scope)
			assert.Same(t, user, verdict.User)
			assert.Same(t, allowedAdminClient, verdict.Client)
		})
	}
}

func TestAccessToken_AdministrativePermissions_MultipleScopesAndNonAdminScopes(t *testing.T) {
	user := &record.User{ID: 12, Subject: "admin-2", Enabled: true}

	t.Run("two administrative scopes, both held, costs one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), user.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage-users", "manage-clients"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage-users authserver:manage-clients",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("two administrative scopes, second lost, refuses naming the missing scope in one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), user.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage-users"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage-users authserver:manage-clients",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AdministrativePermissionNotHeld, verdict.Refusal)
		assert.Equal(t, "authserver:manage-clients", verdict.Scope)
		assert.True(t, verdict.Revocable())
	})

	t.Run("administrative scope beside lost manage-account stays live", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), user.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage-account authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("non-administrative scopes cost no extra read and are not refused by the allowance switch", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		// enabledClient has AdministrativeScopesAllowed: false.
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid profile authserver:manage-account authserver:custom other-api:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestAccessToken_AdministrativeAllowance(t *testing.T) {
	user := &record.User{ID: 13, Subject: "admin-3", Enabled: true}

	t.Run("allowance switched off refuses user's administrative token with no extra read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		// enabledClient has AdministrativeScopesAllowed: false.
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AdministrativeScopeNotAllowed, verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable(), "refused only for withdrawn allowance remains revocable")
		assert.Equal(t, "authserver:manage", verdict.Scope)
		assert.Same(t, enabledClient, verdict.Client)
		assert.Same(t, user, verdict.User)
		database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("admin console client is always allowed regardless of stored flag, and still checks the user's permission", func(t *testing.T) {
		consoleClient := &record.Client{
			ID:                          1,
			ClientIdentifier:            builtin.AdminConsoleClientIdentifier,
			Enabled:                     true,
			AuthorizationCodeEnabled:    true,
			AdministrativeScopesAllowed: false,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), user.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"client_id": builtin.AdminConsoleClientIdentifier,
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("a client credentials token is not judged by the allowance switch", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		// enabledClient has AdministrativeScopesAllowed: false.
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), enabledClient.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		assert.Nil(t, verdict.User)
		assert.Same(t, enabledClient, verdict.Client)
		database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestAccessToken_ClientCredentialsAdministrativePermissions_AllSixCoveredScopes(t *testing.T) {
	allSix := []struct {
		scope      string
		identifier string
	}{
		{scope: "authserver:manage", identifier: "manage"},
		{scope: "authserver:admin-read", identifier: "admin-read"},
		{scope: "authserver:manage-users", identifier: "manage-users"},
		{scope: "authserver:manage-clients", identifier: "manage-clients"},
		{scope: "authserver:manage-settings", identifier: "manage-settings"},
		{scope: "authserver:browser-sessions", identifier: "browser-sessions"},
	}

	for _, tc := range allSix {
		t.Run(tc.scope+" held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			// enabledClient has AdministrativeScopesAllowed: false; client credentials tokens are
			// never judged by that switch (#944 decision 3).
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), enabledClient.ID, builtin.AuthServerResourceIdentifier).
				Return([]string{tc.identifier}, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": tc.scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, Live, verdict.Refusal)
			assert.True(t, verdict.Live())
			assert.True(t, verdict.Revocable())
			assert.Empty(t, verdict.Scope)
			assert.Nil(t, verdict.User)
			assert.Same(t, enabledClient, verdict.Client)
			database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run(tc.scope+" no longer held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), enabledClient.ID, builtin.AuthServerResourceIdentifier).
				Return([]string{"manage-account"}, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": tc.scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, AdministrativePermissionNotHeld, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.True(t, verdict.Revocable(), "refused only for lost client permission remains revocable")
			assert.Equal(t, tc.scope, verdict.Scope)
			assert.Nil(t, verdict.User)
			assert.Same(t, enabledClient, verdict.Client)
			database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestAccessToken_ClientCredentialsAdministrativePermissions_MultipleScopesAndNonAdmin(t *testing.T) {
	t.Run("two administrative scopes, both held, costs one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), enabledClient.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage-users", "manage-clients"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage-users authserver:manage-clients",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("two administrative scopes, second lost, refuses naming the missing scope in one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), enabledClient.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage-users"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage-users authserver:manage-clients",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AdministrativePermissionNotHeld, verdict.Refusal)
		assert.Equal(t, "authserver:manage-clients", verdict.Scope)
		assert.True(t, verdict.Revocable())
	})

	t.Run("administrative scope beside lost unrelated permission stays live", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), enabledClient.ID, builtin.AuthServerResourceIdentifier).
			Return([]string{"manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "other-api:read authserver:custom authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("non-administrative client credentials token costs no extra read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "other-api:manage authserver:custom authserver:manage-account",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		database.AssertNotCalled(t, "GetClientPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("revoked jti wins over missing client permission and makes no permission read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(true, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AccessTokenRevoked, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		database.AssertNotCalled(t, "GetClientPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("client permission lookup error is a fault, never a refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), enabledClient.ID, builtin.AuthServerResourceIdentifier).
			Return(nil, errors.New("db down")).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.Error(t, err)
		assert.Equal(t, Refusal(0), verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.False(t, verdict.Revocable())
	})
}

func TestAccessToken_AdministrativeCheckRunsAfterEveryExistingCheck(t *testing.T) {
	user := &record.User{ID: 14, Subject: "admin-4", Enabled: true}

	t.Run("revoked grant wins over missing permission and makes no permission read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, GrantRevoked, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("revoked jti wins over withdrawn allowance and is not revocable", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(true, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"scope":     "openid authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AccessTokenRevoked, verdict.Refusal)
		assert.False(t, verdict.Revocable())
	})

	t.Run("disabled user wins over withdrawn allowance and is not revocable", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).
			Return(&record.User{ID: user.ID, Subject: user.Subject, Enabled: false}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, UserDisabled, verdict.Refusal)
		assert.False(t, verdict.Revocable())
	})

	t.Run("permission lookup error is a fault, never a refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionIdentifiersForResource", mock.Anything, (*sql.Tx)(nil), user.ID, builtin.AuthServerResourceIdentifier).
			Return(nil, errors.New("db down")).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.Error(t, err)
		assert.Equal(t, Refusal(0), verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.False(t, verdict.Revocable())
	})
}
