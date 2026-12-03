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

// Issuing-flow liveness for access tokens without a grant (#968 decisions 1 to 4 and 6):
//
//   - A client's own token (no auth_time) is live only while its client's ClientCredentialsEnabled
//     is true (and the client is confidential).
//   - A user's token with no grant_id (implicit flow) is live only while the implicit flow is on
//     for its client by the resolved setting (client override, or global setting when nil).
//   - The admin console's own client has no exemption.
//   - Each flow is judged by its own switch alone.
//   - The flow check runs after every existing check except #944's administrative check, and before
//     that one, at no extra database read.
//   - A token refused for its flow alone (or together with lost administrative authority) remains
//     revocable, while one refused by an earlier check is not.

func boolPtr(v bool) *bool { return &v }

func TestAccessToken_ClientCredentialsFlowLiveness(t *testing.T) {
	t.Run("live while client credentials flow is on, even when other flows are off", func(t *testing.T) {
		client := &record.Client{
			ID:                                      7,
			ClientIdentifier:                        clientIdentifier,
			Enabled:                                 true,
			ClientCredentialsEnabled:                true,
			AuthorizationCodeEnabled:                false,
			ImplicitGrantEnabled:                    boolPtr(false),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(false),
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"sub": clientIdentifier}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, Live, verdict.Refusal)
		assert.True(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		assert.Empty(t, verdict.Flow)
		assert.Same(t, client, verdict.Client)
		assert.Nil(t, verdict.User)
	})

	t.Run("refused when client credentials flow is off, revocable, zero extra reads", func(t *testing.T) {
		client := &record.Client{
			ID:                       7,
			ClientIdentifier:         clientIdentifier,
			Enabled:                  true,
			ClientCredentialsEnabled: false,
			AuthorizationCodeEnabled: true,
			ImplicitGrantEnabled:     boolPtr(true),
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"sub": clientIdentifier}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, FlowDisabled, verdict.Refusal)
		assert.Equal(t, FlowClientCredentials, verdict.Flow)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable(), "a token refused only for its flow remains revocable")
		assert.Same(t, client, verdict.Client)
		assert.Nil(t, verdict.User)
	})

	t.Run("refused when client is public even if column is true", func(t *testing.T) {
		client := &record.Client{
			ID:                       7,
			ClientIdentifier:         clientIdentifier,
			Enabled:                  true,
			IsPublic:                 true,
			ClientCredentialsEnabled: true,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"sub": clientIdentifier}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, FlowDisabled, verdict.Refusal)
		assert.Equal(t, FlowClientCredentials, verdict.Flow)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable())
	})

	t.Run("admin console client has no exemption when client credentials flow is off", func(t *testing.T) {
		consoleClient := &record.Client{
			ID:                       1,
			ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
			Enabled:                  true,
			ClientCredentialsEnabled: false,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		token := accessToken(map[string]interface{}{
			"client_id": builtin.AdminConsoleClientIdentifier,
			"sub":       builtin.AdminConsoleClientIdentifier,
			"scope":     "authserver:browser-sessions",
		})
		verdict, err := AccessToken(context.Background(), database, token, settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, FlowDisabled, verdict.Refusal)
		assert.Equal(t, FlowClientCredentials, verdict.Flow)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		assert.Same(t, consoleClient, verdict.Client)
		database.AssertNotCalled(t, "GetClientPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestAccessToken_ImplicitFlowLiveness(t *testing.T) {
	user := &record.User{ID: 1, Subject: "user-1", Enabled: true}
	implicitClaims := map[string]interface{}{
		"auth_time": float64(1),
		"sub":       user.Subject,
		"sid":       sid,
	}

	cases := []struct {
		name         string
		clientSwitch *bool
		globalSwitch bool
		wantLive     bool
	}{
		{name: "follows global, global on", clientSwitch: nil, globalSwitch: true, wantLive: true},
		{name: "follows global, global off", clientSwitch: nil, globalSwitch: false, wantLive: false},
		{name: "client enabled overrides global off", clientSwitch: boolPtr(true), globalSwitch: false, wantLive: true},
		{name: "client disabled overrides global on", clientSwitch: boolPtr(false), globalSwitch: true, wantLive: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &record.Client{
				ID:                       7,
				ClientIdentifier:         clientIdentifier,
				Enabled:                  true,
				AuthorizationCodeEnabled: false,
				ClientCredentialsEnabled: false,
				ImplicitGrantEnabled:     tc.clientSwitch,
			}
			localSettings := &record.Settings{
				Issuer:                          testIssuer,
				UserSessionIdleTimeoutInSeconds: 3600,
				UserSessionMaxLifetimeInSeconds: 86400,
				ImplicitFlowEnabled:             tc.globalSwitch,
			}
			database := datamocks.NewDatabase(t)
			database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), sid).Return(liveSession(0), nil).Once()
			database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

			verdict, err := AccessToken(context.Background(), database, accessToken(implicitClaims), localSettings, checkedAt)

			require.NoError(t, err)
			assert.Equal(t, tc.wantLive, verdict.Live())
			if tc.wantLive {
				assert.Equal(t, Live, verdict.Refusal)
				assert.Empty(t, verdict.Flow)
			} else {
				assert.Equal(t, FlowDisabled, verdict.Refusal)
				assert.Equal(t, FlowImplicit, verdict.Flow)
			}
			assert.True(t, verdict.Revocable())
			assert.Same(t, client, verdict.Client)
			assert.Same(t, user, verdict.User)
		})
	}

	t.Run("admin console client has no exemption when implicit flow is off", func(t *testing.T) {
		consoleClient := &record.Client{
			ID:                   1,
			ClientIdentifier:     builtin.AdminConsoleClientIdentifier,
			Enabled:              true,
			ImplicitGrantEnabled: boolPtr(false),
		}
		localSettings := &record.Settings{
			Issuer:                          testIssuer,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			ImplicitFlowEnabled:             true,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), sid).Return(liveSession(0), nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		token := accessToken(map[string]interface{}{
			"client_id": builtin.AdminConsoleClientIdentifier,
			"auth_time": float64(1),
			"sub":       user.Subject,
			"sid":       sid,
		})
		verdict, err := AccessToken(context.Background(), database, token, localSettings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, FlowDisabled, verdict.Refusal)
		assert.Equal(t, FlowImplicit, verdict.Flow)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		assert.Same(t, consoleClient, verdict.Client)
		assert.Same(t, user, verdict.User)
	})
}

func TestAccessToken_FlowCheckOrder(t *testing.T) {
	user := &record.User{ID: 1, Subject: "user-1", Enabled: true}

	t.Run("disabled client wins over flow off and is not revocable", func(t *testing.T) {
		client := &record.Client{
			ID:                       7,
			ClientIdentifier:         clientIdentifier,
			Enabled:                  false,
			ClientCredentialsEnabled: false,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"sub": clientIdentifier}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, ClientDisabled, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		database.AssertNotCalled(t, "IsAccessTokenRevoked", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("disabled user wins over implicit flow off and is not revocable", func(t *testing.T) {
		client := &record.Client{
			ID:                   7,
			ClientIdentifier:     clientIdentifier,
			Enabled:              true,
			ImplicitGrantEnabled: boolPtr(false),
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).
			Return(&record.User{ID: 1, Subject: user.Subject, Enabled: false}, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"auth_time": float64(1), "sub": user.Subject}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, UserDisabled, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		database.AssertNotCalled(t, "IsAccessTokenRevoked", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("ended session wins over implicit flow off and is not revocable", func(t *testing.T) {
		client := &record.Client{
			ID:                   7,
			ClientIdentifier:     clientIdentifier,
			Enabled:              true,
			ImplicitGrantEnabled: boolPtr(false),
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), sid).Return(nil, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"auth_time": float64(1), "sub": user.Subject, "sid": sid}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, SessionNotFound, verdict.Refusal)
		assert.False(t, verdict.Revocable())
		database.AssertNotCalled(t, "IsAccessTokenRevoked", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("revoked jti wins over client credentials flow off and is not revocable", func(t *testing.T) {
		client := &record.Client{
			ID:                       7,
			ClientIdentifier:         clientIdentifier,
			Enabled:                  true,
			ClientCredentialsEnabled: false,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(true, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"sub": clientIdentifier}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AccessTokenRevoked, verdict.Refusal)
		assert.False(t, verdict.Revocable())
	})

	t.Run("revoked jti wins over implicit flow off and is not revocable", func(t *testing.T) {
		client := &record.Client{
			ID:                   7,
			ClientIdentifier:     clientIdentifier,
			Enabled:              true,
			ImplicitGrantEnabled: boolPtr(false),
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(true, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"auth_time": float64(1), "sub": user.Subject}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, AccessTokenRevoked, verdict.Refusal)
		assert.False(t, verdict.Revocable())
	})

	t.Run("flow off wins over lost client administrative permission without reading permissions", func(t *testing.T) {
		client := &record.Client{
			ID:                       7,
			ClientIdentifier:         clientIdentifier,
			Enabled:                  true,
			ClientCredentialsEnabled: false,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{"sub": clientIdentifier, "scope": "authserver:manage"}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, FlowDisabled, verdict.Refusal)
		assert.Equal(t, FlowClientCredentials, verdict.Flow)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable(), "refused for flow off together with lost permission remains revocable")
		database.AssertNotCalled(t, "GetClientPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("implicit flow off wins over withdrawn administrative allowance and lost user permission", func(t *testing.T) {
		client := &record.Client{
			ID:                          7,
			ClientIdentifier:            clientIdentifier,
			Enabled:                     true,
			ImplicitGrantEnabled:        boolPtr(false),
			AdministrativeScopesAllowed: false,
		}
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), clientIdentifier).Return(client, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
		database.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), testJTI).Return(false, nil).Once()

		verdict, err := AccessToken(context.Background(), database,
			accessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"scope":     "openid authserver:manage",
			}), settings, checkedAt)

		require.NoError(t, err)
		assert.Equal(t, FlowDisabled, verdict.Refusal)
		assert.Equal(t, FlowImplicit, verdict.Flow)
		assert.False(t, verdict.Live())
		assert.True(t, verdict.Revocable())
		database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}
