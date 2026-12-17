package usersession

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func newReuseUnitFixture(t *testing.T, now time.Time) (
	*record.User, *record.Settings, *record.Client, *record.UserSession, *record.RememberedBrowser,
	rememberedbrowser.Secret, *ceremony.AuthContext, rememberbrowser.SignInPolicy,
) {
	t.Helper()
	secret := rememberedbrowser.MintSecret()

	user := &record.User{
		ID:                  42,
		Subject:             "sub-42",
		Enabled:             true,
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("encrypted-otp"),
		AuthStateGeneration: 3,
		Level2Generation:    5,
	}
	settings := &record.Settings{
		ID:                              1,
		RememberBrowserEnabled:          true,
		RememberBrowserLifetimeDays:     30,
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}
	client := &record.Client{
		ID:                       9,
		ClientIdentifier:         "app-b",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
	mgmtID := "0123456789abcdef0123456789abcdef"
	authTime := now.Add(-10 * time.Minute)
	session := &record.UserSession{
		ID:                            77,
		SessionIdentifier:             "sess-reuse-1",
		Started:                       authTime,
		LastAccessed:                  now.Add(-2 * time.Minute),
		AuthMethods:                   "pwd " + oidc.AMRRememberedBrowser,
		ACRLevel:                      record.ACRLevel2Optional,
		AuthTime:                      authTime,
		Level1AuthTime:                authTime,
		KeepSignedIn:                  true,
		IPAddress:                     "192.0.2.10",
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		UserID:                        user.ID,
	}
	entry := &record.RememberedBrowser{
		ID:                  15,
		UserID:              user.ID,
		ManagementID:        mgmtID,
		CreatedAt:           now.Add(-24 * time.Hour),
		ExpiresAt:           now.Add(29 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	req := ceremony.Request{
		CeremonyID:             ceremony.NewID(),
		ClientID:               client.ClientIdentifier,
		RedirectURI:            "https://app-b.example/cb",
		ResponseType:           "code",
		RequestedScope:         "openid",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: 30,
	}
	ac := ceremony.NewAuthContext(req)
	ac.AdoptSession(session)
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted

	policy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true))
	return user, settings, client, session, entry, secret, ac, policy
}

func TestBindUserSessionWithReuse_ConfirmedAcquiresLocksInOrderAndPreservesProof(t *testing.T) {
	t.Parallel()

	initial := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	postWait := initial.Add(5 * time.Second)
	user, settings, client, session, entry, secret, ac, policy := newReuseUnitFixture(t, initial)

	db := datamocks.NewDatabase(t)
	tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(db, tx)

	var order []string
	var clockCalls int
	mgr := &Manager{
		database: db,
		now: func() time.Time {
			clockCalls++
			return postWait
		},
	}

	db.On("GetUserByIDForUpdate", mock.Anything, tx, user.ID).Run(func(mock.Arguments) {
		order = append(order, "user")
	}).Return(user, nil).Once()
	db.On("GetSettingsByIDForShare", mock.Anything, tx, settings.ID).Run(func(mock.Arguments) {
		order = append(order, "settings")
	}).Return(settings, nil).Once()
	db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Run(func(mock.Arguments) {
		order = append(order, "client")
	}).Return(client, nil).Once()
	db.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, tx, secret.Digest()).Run(func(mock.Arguments) {
		order = append(order, "entry")
	}).Return(entry, nil).Once()
	db.On("AcquireUserSessionRow", mock.Anything, tx, session.SessionIdentifier).Run(func(mock.Arguments) {
		order = append(order, "session_lock")
	}).Return(true, nil).Once()
	db.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, session.SessionIdentifier).Run(func(mock.Arguments) {
		order = append(order, "session_read")
		assert.Equal(t, 0, clockCalls, "clock must be sampled only after all lock waits")
	}).Return(session, nil).Once()
	db.On("UserSessionLoadClients", mock.Anything, tx, session).Return(nil).Once()
	var updatedSession *record.UserSession
	db.On("UpdateUserSession", mock.Anything, tx, mock.AnythingOfType("*record.UserSession")).Run(func(args mock.Arguments) {
		copied := *args.Get(2).(*record.UserSession)
		updatedSession = &copied
	}).Return(nil).Once()
	db.On("CreateUserSessionClient", mock.Anything, tx, mock.MatchedBy(func(c *record.UserSessionClient) bool {
		return c.UserSessionID == session.ID && c.ClientID == client.ID && c.Started.Equal(postWait) && c.LastAccessed.Equal(postWait)
	})).Return(nil).Once()

	adoptedAt := session.AuthTime
	got, err := mgr.BindUserSessionWithReuse(context.Background(), session.SessionIdentifier, client.ID,
		Authentication{
			UserID:          user.ID,
			AdoptedAuthTime: &adoptedAt,
		}, "198.51.100.22", &RememberedBrowserReuse{
			SettingsID:      settings.ID,
			Policy:          policy,
			AuthContext:     *ac,
			PresentedSecret: secret,
		})

	require.NoError(t, err)
	require.NotNil(t, got)
	require.NotNil(t, updatedSession)
	assert.Equal(t, []string{"user", "settings", "client", "entry", "session_lock", "session_read"}, order)
	assert.Equal(t, 1, clockCalls, "clock must be sampled once after waits")
	assert.Equal(t, postWait, updatedSession.LastAccessed)
	assert.Equal(t, "198.51.100.22", updatedSession.IPAddress)
	assert.Equal(t, record.ACRLevel2Optional, updatedSession.ACRLevel)
	assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, updatedSession.AuthMethods)
	assert.Equal(t, adoptedAt, updatedSession.AuthTime)
	assert.Equal(t, adoptedAt, updatedSession.Level1AuthTime)
	assert.True(t, updatedSession.KeepSignedIn)
	assert.Equal(t, entry.ManagementID, updatedSession.RememberedBrowserManagementID.String)
	db.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "SetUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "ClearUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

func TestBindUserSessionWithReuse_RefusalsWriteNothing(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)

	testCases := []struct {
		name      string
		mutate    func(user *record.User, settings *record.Settings, client *record.Client, session *record.UserSession, entry **record.RememberedBrowser, secret *rememberedbrowser.Secret, ac *ceremony.AuthContext, policy *rememberbrowser.SignInPolicy, auth *Authentication)
		sessionOK bool
		wantErr   error
	}{
		{
			name:      "session gone under lock",
			sessionOK: false,
			wantErr:   ErrRememberedBrowserSessionInvalid,
		},
		{
			name:      "foreign session owner",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, session *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				session.UserID = 999
			},
			wantErr: ErrRememberedBrowserSessionInvalid,
		},
		{
			name:      "expired session under lock",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, session *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				session.LastAccessed = now.Add(-2 * time.Hour)
			},
			wantErr: ErrRememberedBrowserSessionInvalid,
		},
		{
			name:      "disabled user under lock",
			sessionOK: true,
			mutate: func(user *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				user.Enabled = false
			},
			wantErr: ErrRememberedBrowserUserDisabled,
		},
		{
			name:      "auth_state_generation moved under lock",
			sessionOK: true,
			mutate: func(user *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				user.AuthStateGeneration++
			},
			wantErr: ErrRememberedBrowserSessionInvalid,
		},
		{
			name:      "stale adopted auth_time (newer sign-in reached session)",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, session *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				session.AuthTime = session.AuthTime.Add(2 * time.Microsecond)
			},
			wantErr: ErrStaleAuthentication,
		},
		{
			name:      "plain HTTP transport",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, policy *rememberbrowser.SignInPolicy, _ *Authentication) {
				*policy = rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "strict optional client disallowed under lock",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, client *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				client.AllowRememberedBrowser = false
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "global switch disabled under lock",
			sessionOK: true,
			mutate: func(_ *record.User, settings *record.Settings, _ *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				settings.RememberBrowserEnabled = false
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "entry forgotten under lock",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, entry **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				*entry = nil
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "entry expired at post-wait equality boundary",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, entry **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				(*entry).ExpiresAt = now
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "entry management id mismatches session association",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, entry **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				(*entry).ManagementID = "fedcba9876543210fedcba9876543210"
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "missing presented cookie",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, secret *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				*secret = rememberedbrowser.Secret{}
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "otp_config_generation moved under lock",
			sessionOK: true,
			mutate: func(user *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				user.Level2Generation++
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "authenticator disabled under lock",
			sessionOK: true,
			mutate: func(user *record.User, _ *record.Settings, _ *record.Client, _ *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, _ *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
		{
			name:      "non-canonical session auth methods",
			sessionOK: true,
			mutate: func(_ *record.User, _ *record.Settings, _ *record.Client, session *record.UserSession, _ **record.RememberedBrowser, _ *rememberedbrowser.Secret, ac *ceremony.AuthContext, _ *rememberbrowser.SignInPolicy, _ *Authentication) {
				session.AuthMethods = oidc.AMRRememberedBrowser + " pwd"
				ac.AuthMethods = session.AuthMethods
			},
			wantErr: ErrRememberedBrowserReuseDeclined,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			user, settings, client, session, entry, secret, ac, policy := newReuseUnitFixture(t, now)
			adoptedAt := session.AuthTime
			auth := Authentication{UserID: user.ID, AdoptedAuthTime: &adoptedAt}
			if tc.mutate != nil {
				tc.mutate(user, settings, client, session, &entry, &secret, ac, &policy, &auth)
			}

			db := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(db, tx)
			mgr := &Manager{database: db, now: func() time.Time { return now }}

			db.On("GetUserByIDForUpdate", mock.Anything, tx, user.ID).Return(user, nil).Once()
			db.On("GetSettingsByIDForShare", mock.Anything, tx, settings.ID).Return(settings, nil).Once()
			db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
			if !secret.IsZero() {
				db.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, tx, secret.Digest()).Return(entry, nil).Once()
			}
			db.On("AcquireUserSessionRow", mock.Anything, tx, session.SessionIdentifier).Return(tc.sessionOK, nil).Once()
			if tc.sessionOK {
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, session.SessionIdentifier).Return(session, nil).Once()
			}

			got, err := mgr.BindUserSessionWithReuse(context.Background(), session.SessionIdentifier, client.ID,
				auth, "198.51.100.22", &RememberedBrowserReuse{
					SettingsID:      settings.ID,
					Policy:          policy,
					AuthContext:     *ac,
					PresentedSecret: secret,
				})

			require.ErrorIs(t, err, tc.wantErr)
			assert.Nil(t, got)
			db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestBindUserSessionWithReuse_LockedDeploymentMethodsVeto(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	reg := syntheticRememberBrowserUsersessionRegistry(t)

	for _, tc := range []struct {
		name string
		l1   string
		l2   string
	}{
		{name: "locked settings replaced level 1 password with passkey", l1: `["passkey"]`, l2: `["otp"]`},
		{name: "locked settings replaced level 2 TOTP with webauthn", l1: `["pwd"]`, l2: `["webauthn"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			user, settings, client, session, entry, secret, ac, policy := newReuseUnitFixture(t, now)
			settings.SignInMethodsLevel1 = tc.l1
			settings.SignInMethodsLevel2 = tc.l2

			adoptedAt := session.AuthTime
			auth := Authentication{UserID: user.ID, AdoptedAuthTime: &adoptedAt}

			db := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(db, tx)
			mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)

			db.On("GetUserByIDForUpdate", mock.Anything, tx, user.ID).Return(user, nil).Once()
			db.On("GetSettingsByIDForShare", mock.Anything, tx, settings.ID).Return(settings, nil).Once()
			db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
			db.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, tx, secret.Digest()).Return(entry, nil).Once()
			db.On("AcquireUserSessionRow", mock.Anything, tx, session.SessionIdentifier).Return(true, nil).Once()
			db.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, session.SessionIdentifier).Return(session, nil).Once()

			got, err := mgr.BindUserSessionWithReuse(context.Background(), session.SessionIdentifier, client.ID,
				auth, "198.51.100.22", &RememberedBrowserReuse{
					SettingsID:      settings.ID,
					Policy:          policy,
					AuthContext:     *ac,
					PresentedSecret: secret,
				})

			require.ErrorIs(t, err, ErrRememberedBrowserReuseDeclined)
			assert.Nil(t, got)
			db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func syntheticRememberBrowserUsersessionRegistry(t *testing.T) *signinmethods.Registry {
	t.Helper()
	pwd, ok := signinmethods.Default().Method(signinmethods.IDPassword)
	require.True(t, ok)
	otp, ok := signinmethods.Default().Method(signinmethods.IDOTP)
	require.True(t, ok)
	passkey := signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "passkey", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
		Flow: signinmethods.Flow{
			AllowedLevels:      signinmethods.Level1,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil },
			Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
		},
	}
	webauthn := signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "webauthn", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
		Flow: signinmethods.Flow{
			AllowedLevels:      signinmethods.Level2,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil },
			Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
		},
	}
	reg, err := signinmethods.NewRegistryWithDefaults(
		signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{signinmethods.IDOTP}},
		pwd, otp, passkey, webauthn,
	)
	require.NoError(t, err)
	return reg
}
