package liveness

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Permission liveness checks for a client's own access token (client credentials, no auth_time)
// (#969 decisions 1 to 6):
//
//   - Every resource:permission scope a client credentials token carries is checked in one read of
//     GetClientPermissionScopes: custom resources, authserver:manage-account, operator-added
//     authserver permissions, and the seventeen administrative scopes.
//   - The administrative-scopes allowance switch never applies to a client's own token.
//   - A token carrying permissions across several resources, or a scope string longer than 2,048
//     bytes, costs one read and every permission in it is judged; losing any one refuses the whole
//     token, naming the missing scope.
//   - A client's token carrying no resource:permission scope costs no extra read.
//   - Every earlier check runs first, paying no permission read and leaving the token non-revocable,
//     whereas a token refused only for a missing permission stays revocable.

func TestAccessToken_ClientPermissionScopes_CoveredPermissions(t *testing.T) {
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
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
				Return([]string{sc.scope}, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": sc.scope,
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

		t.Run(sc.name+" no longer held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
				Return([]string{"other-api:other"}, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": sc.scope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, PermissionNotHeld, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.True(t, verdict.Revocable(), "refused only for lost client permission remains revocable")
			assert.Equal(t, sc.scope, verdict.Scope)
			assert.Nil(t, verdict.User)
			assert.Same(t, enabledClient, verdict.Client)
			database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestAccessToken_ClientPermissionScopes_MultipleResourcesAndBoundaries(t *testing.T) {
	t.Run("permissions across several resources all held costs one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{
				"product-api:read",
				"billing-api:write",
				"authserver:manage-account",
				"authserver:manage",
				"unrelated-api:extra",
			}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "product-api:read billing-api:write authserver:manage-account authserver:manage",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("two resources, second permission lost, refuses naming the missing scope in one read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"product-api:read"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "product-api:read billing-api:write",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionNotHeld, verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		assert.Equal(t, "billing-api:write", verdict.Scope)
	})

	t.Run("scope longer than 2048 bytes costs one read and judges every permission", func(t *testing.T) {
		allScopes := make([]string, 0, 120)
		for i := range 120 {
			allScopes = append(allScopes, fmt.Sprintf("service-%03d:permission-%03d", i, i))
		}
		longScope := strings.Join(allScopes, " ")
		require.Greater(t, len(longScope), 2048, "scope must exceed 2048 bytes to test client token length")
		lastScope := allScopes[len(allScopes)-1]

		t.Run("all held", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
				Return(allScopes, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": longScope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, Live, verdict.Refusal)
		})

		t.Run("last permission past 2048 bytes lost", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
				Return(allScopes[:len(allScopes)-1], nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": longScope,
			})
			verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, PermissionNotHeld, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.True(t, verdict.Revocable())
			assert.Equal(t, lastScope, verdict.Scope)
		})
	})

	t.Run("no permission scopes costs no extra read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		database.AssertNotCalled(t, "GetClientPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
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
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
				Return(held, nil).Once()

			token := accessToken(map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": "product-api:read",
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
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(true, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "product-api:read",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AccessTokenRevoked, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		database.AssertNotCalled(t, "GetClientPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("permission lookup error for non-administrative client token is a fault, never a refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return(nil, errors.New("db down")).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "product-api:read",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.Error(t, err)
		assert.Equal(t, Refusal(0), verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.False(t, verdict.Revocable())
	})
}
