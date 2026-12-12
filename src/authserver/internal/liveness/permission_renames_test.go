package liveness

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Access-token refusal for renamed authserver permissions (#1126 decision 15):
//
//   - A marked token carrying a renamed authserver scope is refused when its whole-second iat is
//     before or in the second of the rename, and live when after.
//   - An unmarked token, or one with a malformed or below-1 marker, carrying a renamed name is
//     refused even when its iat is after the rename.
//   - The check runs after the token, client, user, session and grant checks, and before the
//     issuing-flow, administrative-allowance and permission checks; its refusal is PermissionRenamed
//     and is not revocable.
//   - A token carrying the new name, the same name on another resource, or none of the eleven
//     added names does not read permission_renames.
//   - A failed read is a fault, not a refusal.

func TestAccessToken_PermissionRenamed_MarkedTokenCutoff(t *testing.T) {
	renamedAt := time.Date(2026, 12, 11, 10, 0, 0, 500_000_000, time.UTC)
	renameRow := record.PermissionRename{
		ID:                      1,
		PermissionID:            99,
		OldPermissionIdentifier: "read-users",
		NewPermissionIdentifier: "read-users-custom",
		RenamedAt:               renamedAt,
	}
	user := &record.User{ID: 21, Subject: "user-renamed-21", Enabled: true}

	t.Run("user token refused when iat is before the rename second", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").
			Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return([]record.PermissionRename{renameRow}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time":                         float64(1),
			"sub":                               user.Subject,
			"grant_id":                          "grant-1",
			"scope":                             "openid authserver:read-users",
			"iat":                               float64(renamedAt.Unix() - 1),
			"authserver_permissions_generation": float64(1),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionRenamed, verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.False(t, verdict.Revocable())
		assert.Equal(t, "authserver:read-users", verdict.Scope)
		assert.Same(t, allowedAdminClient, verdict.Client)
		assert.Same(t, user, verdict.User)
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("user token refused when iat is in the very second of the rename", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").
			Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return([]record.PermissionRename{renameRow}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time":                         float64(1),
			"sub":                               user.Subject,
			"grant_id":                          "grant-1",
			"scope":                             "openid authserver:read-users",
			"iat":                               float64(renamedAt.Unix()),
			"authserver_permissions_generation": float64(1),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionRenamed, verdict.Refusal)
		assert.False(t, verdict.Live())
		assert.False(t, verdict.Revocable())
		assert.Equal(t, "authserver:read-users", verdict.Scope)
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("user token live when marked and iat is after the rename second", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").
			Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return([]record.PermissionRename{renameRow}, nil).Once()
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]string{"authserver:read-users"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time":                         float64(1),
			"sub":                               user.Subject,
			"grant_id":                          "grant-1",
			"scope":                             "openid authserver:read-users",
			"iat":                               float64(renamedAt.Unix() + 1),
			"authserver_permissions_generation": float64(1),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		assert.True(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		assert.Empty(t, verdict.Scope)
	})

	t.Run("higher generation marker with iat after rename is live", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return([]record.PermissionRename{renameRow}, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"authserver:read-users"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":                               clientIdentifier,
			"scope":                             "authserver:read-users",
			"iat":                               float64(renamedAt.Unix() + 1),
			"authserver_permissions_generation": float64(2),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("marked token without integral iat is refused", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return([]record.PermissionRename{renameRow}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":                               clientIdentifier,
			"scope":                             "authserver:read-users",
			"authserver_permissions_generation": float64(1),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionRenamed, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		assert.Equal(t, "authserver:read-users", verdict.Scope)
	})

	t.Run("second of two carried scopes renamed later refuses naming that scope", func(t *testing.T) {
		laterRename := record.PermissionRename{
			ID:                      2,
			PermissionID:            100,
			OldPermissionIdentifier: "read-clients",
			NewPermissionIdentifier: "read-clients-custom",
			RenamedAt:               renamedAt.Add(10 * time.Second),
		}
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users", "read-clients"}).
			Return([]record.PermissionRename{renameRow, laterRename}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":                               clientIdentifier,
			"scope":                             "authserver:read-users authserver:read-clients",
			"iat":                               float64(renamedAt.Unix() + 5),
			"authserver_permissions_generation": float64(1),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionRenamed, verdict.Refusal)
		assert.Equal(t, "authserver:read-clients", verdict.Scope)
		assert.False(t, verdict.Revocable())
	})

	t.Run("an unrenamed scope listed first does not hide a renamed one", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"support-users", "read-users"}).
			Return([]record.PermissionRename{renameRow}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":                               clientIdentifier,
			"scope":                             "authserver:support-users authserver:read-users",
			"iat":                               float64(renamedAt.Unix()),
			"authserver_permissions_generation": float64(1),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionRenamed, verdict.Refusal)
		assert.Equal(t, "authserver:read-users", verdict.Scope)
	})
}

func TestAccessToken_PermissionRenamed_UnmarkedOrMalformedMarkerRefusedEvenWithLaterIAT(t *testing.T) {
	renamedAt := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	renameRow := record.PermissionRename{
		ID:                      1,
		PermissionID:            99,
		OldPermissionIdentifier: "read-users",
		NewPermissionIdentifier: "read-users-custom",
		RenamedAt:               renamedAt,
	}

	cases := []struct {
		name   string
		marker any
		absent bool
	}{
		{name: "absent marker", absent: true},
		{name: "nil marker", marker: nil},
		{name: "zero marker", marker: float64(0)},
		{name: "negative marker", marker: float64(-1)},
		{name: "fractional marker", marker: float64(1.5)},
		{name: "string marker", marker: "1"},
		{name: "bool marker", marker: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			expectEnabledClient(database)
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
			database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
				Return([]record.PermissionRename{renameRow}, nil).Once()

			claims := map[string]interface{}{
				"sub":   clientIdentifier,
				"scope": "authserver:read-users",
				"iat":   float64(renamedAt.Unix() + 60),
			}
			if !tc.absent {
				claims["authserver_permissions_generation"] = tc.marker
			}
			verdict, err := AccessToken(context.Background(), database, accessToken(claims), settings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, PermissionRenamed, verdict.Refusal)
			assert.False(t, verdict.Live())
			assert.False(t, verdict.Revocable())
			assert.Equal(t, "authserver:read-users", verdict.Scope)
			database.AssertNotCalled(t, "GetClientPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestAccessToken_PermissionRenamed_OrderRelativeToOtherChecks(t *testing.T) {
	renamedAt := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	renameRow := record.PermissionRename{
		ID:                      1,
		PermissionID:            99,
		OldPermissionIdentifier: "read-users",
		NewPermissionIdentifier: "read-users-custom",
		RenamedAt:               renamedAt,
	}
	user := &record.User{ID: 22, Subject: "user-renamed-order-22", Enabled: true}

	t.Run("wins over disabled flow, withdrawn administrative allowance and lost permission, and is not revocable", func(t *testing.T) {
		client := &record.Client{
			ID:                          7,
			ClientIdentifier:            clientIdentifier,
			Enabled:                     true,
			AuthorizationCodeEnabled:    false,
			AdministrativeScopesAllowed: false,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-1").
			Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return([]record.PermissionRename{renameRow}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-1",
			"scope":     "openid authserver:read-users",
			"iat":       float64(renamedAt.Unix() - 10),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, PermissionRenamed, verdict.Refusal)
		assert.Empty(t, verdict.Flow)
		assert.Equal(t, "authserver:read-users", verdict.Scope)
		assert.False(t, verdict.Live())
		assert.False(t, verdict.Revocable(), "a renamed token cannot become live again and is not revocable")
		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("revoked grant wins over renamed permission without reading permission_renames", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectAllowedAdminClient(database)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-revoked").
			Return(record.RefreshTokenFamilyLiveness{Live: false}, nil).Once()

		token := accessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       user.Subject,
			"grant_id":  "grant-revoked",
			"scope":     "openid authserver:read-users",
			"iat":       float64(renamedAt.Unix() - 10),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, GrantRevoked, verdict.Refusal)
		database.AssertNotCalled(t, "GetPermissionRenamesByOldIdentifiers", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("revoked jti wins over renamed permission without reading permission_renames", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(true, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:read-users",
			"iat":   float64(renamedAt.Unix() - 10),
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AccessTokenRevoked, verdict.Refusal)
		database.AssertNotCalled(t, "GetPermissionRenamesByOldIdentifiers", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestAccessToken_PermissionRenamed_ScopeFilteringAndFault(t *testing.T) {
	t.Run("new name, other resource with same name, and pre-existing authserver scopes do not read the record", func(t *testing.T) {
		scopes := []string{
			"authserver:read-users-custom",
			"other-api:read-users",
			"authserver:manage",
			"authserver:admin-read",
			"authserver:manage-account",
		}
		for _, scope := range scopes {
			t.Run(scope, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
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
				database.AssertNotCalled(t, "GetPermissionRenamesByOldIdentifiers", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("one of the eleven with no rename row passes through to permission check", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"support-users"}).
			Return(nil, nil).Once()
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), enabledClient.ID).
			Return([]string{"authserver:support-users"}, nil).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:support-users",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
	})

	t.Run("failed read is a fault, not a refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		expectEnabledClient(database)
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()
		database.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return(nil, errors.New("database unreachable")).Once()

		token := accessToken(map[string]interface{}{
			"sub":   clientIdentifier,
			"scope": "authserver:read-users",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "database unreachable")
		assert.Equal(t, Refusal(0), verdict.Refusal)
		assert.False(t, verdict.Live())
		database.AssertNotCalled(t, "GetClientPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
	})
}
