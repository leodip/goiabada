package liveness

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Permission liveness checks for a user's access token (#969 decisions 1 to 6):
//
//   - Every resource:permission scope a user's token carries is checked in one read of
//     GetUserPermissionScopes: custom resources, authserver:manage-account, operator-added
//     authserver permissions, and the seventeen administrative scopes.
//   - OpenID Connect claim scopes and offline_access are not permissions and cost no extra read.
//   - The allowance switch applies only to the seventeen administrative scopes and runs before any
//     permission read; non-administrative scopes are never refused by it.
//   - A token carrying permissions across several resources costs one read and is refused whole
//     when the user lacks any one of them, naming the missing scope.
//   - Every earlier check runs first and pays no permission read; refusals before the allowance
//     check leave the token non-revocable, whereas a token refused only for the allowance or a
//     missing permission stays revocable.

func TestAccessToken_UserPermissionScopes_CoveredPermissions(t *testing.T) {
	user := &record.User{ID: 21, Subject: "user-perm-21", Enabled: true}

	scopes := []struct {
		name  string
		scope string
	}{
		{"custom resource permission", "product-api:read"},
		{"manage-account", "authserver:manage-account"},
		{"operator-added authserver permission", "authserver:custom-op"},
	}

	for _, sc := range scopes {
		t.Run(sc.name+" held on client without administrative allowance", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			// enabledClient has AdministrativeScopesAllowed: false.
			expectEnabledClient(database)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
				Return([]string{sc.scope}, nil).Once()

			token := accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  "grant-1",
				"scope":     "openid " + sc.scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, Live, verdict.Refusal)
			assert.True(t, verdict.Live())
			assert.True(t, verdict.Revocable())
			assert.Empty(t, verdict.Scope)
			assert.Same(t, user, verdict.User)
			assert.Same(t, enabledClient, verdict.Client)
		})

		t.Run(sc.name+" no longer held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
				Return([]string{"other-api:other"}, nil).Once()

			token := accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  "grant-1",
				"scope":     "openid " + sc.scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, PermissionNotHeld, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.True(t, verdict.Revocable(), "refused only for lost permission remains revocable")
			assert.Equal(t, sc.scope, verdict.Scope)
			assert.Same(t, user, verdict.User)
			assert.Same(t, enabledClient, verdict.Client)
		})
	}
}

func TestAccessToken_UserPermissionScopes_MultipleResourcesAndBoundaries(t *testing.T) {
	user := &record.User{ID: 22, Subject: "user-perm-22", Enabled: true}

	t.Run("permissions across several resources all held costs one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{
				"product-api:read",
				"billing-api:write",
				"authserver:manage-account",
				"authserver:manage",
				"unrelated-api:extra",
			}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid profile product-api:read billing-api:write authserver:manage-account authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("two resources, second permission lost, refuses naming the missing scope in one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{"product-api:read"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid product-api:read billing-api:write",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		assert.Equal(t, "billing-api:write", verdict.Scope)
	})

	t.Run("administrative scope beside lost manage-account is refused naming manage-account", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{"authserver:manage"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:manage-account authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		assert.Equal(t, "authserver:manage-account", verdict.Scope)
	})

	t.Run("allowance switch still wins over missing custom permission with zero permission reads", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		// enabledClient has AdministrativeScopesAllowed: false.
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid product-api:read authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AdministrativeScopeNotAllowed, verdict.Refusal)
		assert.Equal(t, "authserver:manage", verdict.Scope)
		assert.True(t, verdict.Revocable())
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("OIDC-only scopes and offline_access cost no extra read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid profile email address phone groups attributes roles offline_access",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("exact case-sensitive resource:permission match is required", func(t *testing.T) {
		for _, held := range [][]string{
			{"other-api:read"},
			{"Product-API:read"},
			{"product-api:READ"},
		} {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
				Return(held, nil).Once()

			token := accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  "grant-1",
				"scope":     "openid product-api:read",
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, PermissionNotHeld, verdict.Refusal, "held=%v must not satisfy product-api:read", held)
			assert.False(t, verdict.Live(), "held=%v must not satisfy product-api:read", held)
			assert.Equal(t, "product-api:read", verdict.Scope)
		}
	})

	t.Run("earlier refusal wins over missing custom permission with zero permission reads", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid product-api:read",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, GrantRevoked, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("permission lookup error for non-administrative user token is a fault, never a refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return(nil, errors.New("db down")).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid product-api:read",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.Error(t, err)
		assert.Equal(t, Refusal(0), verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.False(t, verdict.Revocable())
	})
}
