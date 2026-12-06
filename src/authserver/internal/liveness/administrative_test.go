package liveness

import (
	"context"
	"database/sql"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Administrative authority checks for user and client credentials access tokens (#944 decisions 1
// to 3 and 10, #969 decisions 1 to 6):
//
//   - A user's token carrying any of the six administrative scopes is refused if its client is no
//     longer allowed to request administrative scopes (AdministrativeScopeNotAllowed, 0 extra
//     reads) or if the user no longer holds every permission scope the token carries
//     (PermissionNotHeld, 1 extra read).
//   - A client's own token (no auth_time) is never judged by the allowance switch and is refused if
//     the client no longer holds every permission scope the token carries (PermissionNotHeld, 1
//     extra read).
//   - The admin console's own client is always allowed regardless of its stored flag.
//   - A user's token carrying only OpenID Connect scopes costs no extra read, even when the client
//     is not allowed administrative scopes.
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
	allSix := []string{
		"authserver:manage",
		"authserver:admin-read",
		"authserver:manage-users",
		"authserver:manage-clients",
		"authserver:manage-settings",
		"authserver:browser-sessions",
	}

	user := &record.User{ID: 11, Subject: "admin-1", Enabled: true}

	for _, scope := range allSix {
		t.Run(scope+" held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectAllowedAdminClient(database)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
				Return([]string{scope}, nil).Once()

			token := accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  "grant-1",
				"scope":     "openid " + scope,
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

		t.Run(scope+" no longer held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectAllowedAdminClient(database)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
				Return([]string{"authserver:manage-account"}, nil).Once()

			token := accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  "grant-1",
				"scope":     "openid " + scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, PermissionNotHeld, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.True(t, verdict.Revocable(), "refused only for lost permission remains revocable")
			assert.Equal(t, scope, verdict.Scope)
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
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{"authserver:manage-users", "authserver:manage-clients"}, nil).Once()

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
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{"authserver:manage-users"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage-users authserver:manage-clients",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.Equal(t, "authserver:manage-clients", verdict.Scope)
		assert.True(t, verdict.Revocable())
	})

	t.Run("same permission identifier on another resource does not satisfy authserver administrative scope", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{"other-api:manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.Equal(t, "authserver:manage", verdict.Scope)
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
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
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
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{"authserver:manage"}, nil).Once()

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
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"authserver:manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		assert.Nil(t, verdict.User)
		assert.Same(t, enabledClient, verdict.Client)
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestAccessToken_ClientCredentialsAdministrativePermissions_AllSixCoveredScopes(t *testing.T) {
	allSix := []string{
		"authserver:manage",
		"authserver:admin-read",
		"authserver:manage-users",
		"authserver:manage-clients",
		"authserver:manage-settings",
		"authserver:browser-sessions",
	}

	for _, scope := range allSix {
		t.Run(scope+" held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			// enabledClient has AdministrativeScopesAllowed: false; client credentials tokens are
			// never judged by that switch (#944 decision 3).
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
				Return([]string{scope}, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, Live, verdict.Refusal)
			assert.True(t, verdict.Live())
			assert.True(t, verdict.Revocable())
			assert.Empty(t, verdict.Scope)
			assert.Nil(t, verdict.User)
			assert.Same(t, enabledClient, verdict.Client)
			database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run(scope+" no longer held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
				Return([]string{"authserver:manage-account"}, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, PermissionNotHeld, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.True(t, verdict.Revocable(), "refused only for lost client permission remains revocable")
			assert.Equal(t, scope, verdict.Scope)
			assert.Nil(t, verdict.User)
			assert.Same(t, enabledClient, verdict.Client)
			database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestAccessToken_ClientCredentialsAdministrativePermissions_MultipleScopesAndNonAdmin(t *testing.T) {
	t.Run("two administrative scopes, both held, costs one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"authserver:manage-users", "authserver:manage-clients"}, nil).Once()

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
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"authserver:manage-users"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage-users authserver:manage-clients",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.Equal(t, "authserver:manage-clients", verdict.Scope)
		assert.True(t, verdict.Revocable())
	})

	t.Run("same permission identifier on another resource does not satisfy authserver administrative scope", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"other-api:manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.Equal(t, "authserver:manage", verdict.Scope)
	})

	t.Run("administrative scope beside lost custom permission is refused", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"authserver:manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "other-api:read authserver:custom authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.Equal(t, "other-api:read", verdict.Scope)
		assert.True(t, verdict.Revocable())
	})
}

func TestAccessToken_AdministrativeCheckRunsAfterEveryExistingCheck(t *testing.T) {
	user := &record.User{ID: 14, Subject: "admin-4", Enabled: true}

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
}
