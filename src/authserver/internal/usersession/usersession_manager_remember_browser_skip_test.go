package usersession

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data"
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

func makeUnitSkipReference(t *testing.T, user *record.User, secret rememberedbrowser.Secret, now time.Time, mgmtID string) rememberedbrowser.SkipReference {
	t.Helper()
	db := datamocks.NewDatabase(t)
	row := &record.RememberedBrowser{
		ID:                  88,
		UserID:              user.ID,
		ManagementID:        mgmtID,
		BrowserName:         "Firefox",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-2 * time.Hour),
		ExpiresAt:           now.Add(20 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), secret.Digest()).Return(row, nil).Once()
	db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	authGen := user.AuthStateGeneration
	otpGen := user.Level2Generation
	ref, err := rememberedbrowser.SelectSkipCandidate(context.Background(), db, rememberedbrowser.SkipSelectionRequest{
		UserID:          user.ID,
		PresentedSecret: secret,
		Policy:          rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
		ClientAllowed:   true,
		Proof: rememberedbrowser.SkipProof{
			Purpose:             rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
			Ceremony:            rememberedbrowser.CeremonyActive,
			PasswordVerifiedAt:  now.Add(-2 * time.Minute),
			AuthStateGeneration: &authGen,
			Level2Generation:    &otpGen,
		},
		Now: now,
	})
	require.NoError(t, err)
	require.True(t, ref.IsSelected())
	return ref
}

func makeUnitSkipBundle(t *testing.T, user *record.User, client *record.Client, secret rememberedbrowser.Secret,
	now time.Time, mgmtID string, policy rememberbrowser.SignInPolicy) *RememberedBrowserSkip {
	t.Helper()
	req := ceremony.Request{
		CeremonyID:             "cer-unit-skip",
		ClientID:               client.ClientIdentifier,
		ResponseType:           "code",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: 30,
	}
	ac := ceremony.NewAuthContext(req)
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-2*time.Minute))
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	ac.RememberBrowserSpent = true
	return &RememberedBrowserSkip{
		SettingsID:      1,
		Policy:          policy,
		AuthContext:     *ac,
		Reference:       makeUnitSkipReference(t, user, secret, now, mgmtID),
		PresentedSecret: secret,
	}
}

func TestStartNewUserSessionWithSkip_LockOrderPostWaitClockAndDecline(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	const mgmtID = "0123456789abcdef0123456789abcdef"
	secret := rememberedbrowser.MintSecret()
	user := &record.User{
		ID:                  42,
		Enabled:             true,
		Subject:             "sub-42",
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("enc-secret"),
		AuthStateGeneration: 3,
		Level2Generation:    2,
	}
	client := &record.Client{
		ID:                       9,
		ClientIdentifier:         "app-1",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
	settings := &record.Settings{
		ID:                               1,
		RememberBrowserEnabled:           true,
		RememberBrowserLifetimeDays:      30,
		UserSessionIdleTimeoutInSeconds:  3600,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedInIdleTimeoutInSeconds: 3600,
		KeepSignedInMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:              `["pwd"]`,
		SignInMethodsLevel2:              `["otp"]`,
	}
	activeRow := &record.RememberedBrowser{
		ID:                  88,
		UserID:              user.ID,
		ManagementID:        mgmtID,
		BrowserName:         "Firefox",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-2 * time.Hour),
		ExpiresAt:           now.Add(20 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}

	t.Run("acquires locks in decision 5 order, samples post-wait clock, and stamps canonical proof and association", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		var order []string
		clockCalls := 0
		postWaitNow := now.Add(5 * time.Second)

		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.User, error) {
			order = append(order, "lock:user")
			return user, nil
		}).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
			order = append(order, "lock:settings")
			return settings, nil
		}).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Client, error) {
			order = append(order, "lock:client")
			return client, nil
		}).Once()
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).RunAndReturn(func(context.Context, *sql.Tx, record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error) {
			order = append(order, "lock:entry")
			return activeRow, nil
		}).Once()
		replacing := &record.UserSession{
			ID:                50,
			SessionIdentifier: "old-sess-50",
			UserID:            user.ID,
			AuthTime:          now.Add(-1 * time.Hour),
			Level1AuthTime:    now.Add(-1 * time.Hour),
		}
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, replacing.SessionIdentifier).RunAndReturn(func(context.Context, *sql.Tx, string) (bool, error) {
			order = append(order, "lock:session")
			return true, nil
		}).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, replacing.SessionIdentifier).Return(replacing, nil).Once()
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.ACRLevel == record.ACRLevel2Optional &&
				s.AuthMethods == oidc.AuthMethodPassword.String()+" "+oidc.AMRRememberedBrowser &&
				s.AuthTime.Equal(pwdAt) &&
				s.Level1AuthTime.Equal(pwdAt) &&
				s.Started.Equal(postWaitNow) &&
				s.RememberedBrowserManagementID.Valid &&
				s.RememberedBrowserManagementID.String == mgmtID
		})).RunAndReturn(func(_ context.Context, _ *sql.Tx, s *record.UserSession) error {
			order = append(order, "write:create_session")
			s.ID = 99
			return nil
		}).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, user.ID).Return([]record.UserSession{}, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time {
			clockCalls++
			order = append(order, "clock:sample")
			return postWaitNow
		}

		otpGen := user.Level2Generation
		sess, _, skipRes, err := mgr.StartNewUserSessionWithSkip(
			context.Background(), client.ID,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    oidc.AuthMethodPassword.String(),
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &pwdAt,
				Level1AuthTime: &pwdAt,
				KeepSignedIn:   true,
			},
			user.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1", Name: "Firefox", Type: "Desktop", OS: "Linux"},
			"198.51.100.1", replacing, settings,
			makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
		)
		require.NoError(t, err)
		require.NotNil(t, sess)
		assert.Equal(t, []string{
			"lock:user", "lock:settings", "lock:client", "lock:entry", "lock:session", "clock:sample", "write:create_session",
		}, order)
		assert.Equal(t, 1, clockCalls, "clock must be sampled once after all lock waits")
		assert.True(t, skipRes.Confirmed)
		assert.False(t, skipRes.LastUse.IsZero())
		assert.Equal(t, postWaitNow.UTC().Truncate(time.Microsecond), skipRes.LastUse.UsedAt())
	})

	t.Run("declined confirmation (revoked entry under lock) returns ErrRememberedBrowserSkipDeclined with zero writes", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}

		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(nil, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }

		otpGen := user.Level2Generation
		sess, removed, skipRes, err := mgr.StartNewUserSessionWithSkip(
			context.Background(), client.ID,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    oidc.AuthMethodPassword.String(),
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &pwdAt,
				Level1AuthTime: &pwdAt,
			},
			user.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1"}, "198.51.100.1", nil, settings,
			makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
		)
		require.ErrorIs(t, err, ErrRememberedBrowserSkipDeclined)
		assert.Nil(t, sess)
		assert.Nil(t, removed)
		assert.False(t, skipRes.Confirmed)
		assert.True(t, skipRes.LastUse.IsZero())
	})

	t.Run("commit failure discards transient NewSkipResult", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		commitErr := errors.Join(data.ErrCommitOutcomeUnknown, errors.New("connection reset"))

		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			require.NoError(t, fn(tx))
			return commitErr
		}).Once()
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(activeRow, nil).Once()
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, user.ID).Return(nil, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }

		otpGen := user.Level2Generation
		sess, _, skipRes, err := mgr.StartNewUserSessionWithSkip(
			context.Background(), client.ID,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    oidc.AuthMethodPassword.String(),
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &pwdAt,
				Level1AuthTime: &pwdAt,
			},
			user.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1"}, "198.51.100.1", nil, settings,
			makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
		)
		require.ErrorIs(t, err, data.ErrCommitOutcomeUnknown)
		assert.Nil(t, sess)
		assert.False(t, skipRes.Confirmed)
		assert.True(t, skipRes.LastUse.IsZero())
	})
}

func TestBindUserSessionWithSkip_LockOrderAssociationAndConflictRetry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	const mgmtID = "0123456789abcdef0123456789abcdef"
	secret := rememberedbrowser.MintSecret()
	user := &record.User{
		ID:                  42,
		Enabled:             true,
		Subject:             "sub-42",
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("enc-secret"),
		AuthStateGeneration: 3,
		Level2Generation:    2,
	}
	client := &record.Client{
		ID:                       9,
		ClientIdentifier:         "app-1",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
	settings := &record.Settings{
		ID:                               1,
		RememberBrowserEnabled:           true,
		RememberBrowserLifetimeDays:      30,
		UserSessionIdleTimeoutInSeconds:  3600,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedInIdleTimeoutInSeconds: 3600,
		KeepSignedInMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:              `["pwd"]`,
		SignInMethodsLevel2:              `["otp"]`,
	}
	activeRow := &record.RememberedBrowser{
		ID:                  88,
		UserID:              user.ID,
		ManagementID:        mgmtID,
		BrowserName:         "Firefox",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-2 * time.Hour),
		ExpiresAt:           now.Add(20 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}

	t.Run("requires replace=true", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		mgr := NewManager(db)
		otpGen := user.Level2Generation
		sess, skipRes, err := mgr.BindUserSessionWithSkip(
			context.Background(), "sess-1", client.ID,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    oidc.AuthMethodPassword.String(),
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &pwdAt,
				Level1AuthTime: &pwdAt,
			},
			false, &otpGen, "198.51.100.1",
			makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
		)
		require.ErrorIs(t, err, ErrRememberedBrowserSkipDeclined)
		assert.Nil(t, sess)
		assert.False(t, skipRes.Confirmed)
	})

	t.Run("binds proof, promotes OTP generation, and sets exact association in one tx across conflict retry", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx1 := &sql.Tx{}
		tx2 := &sql.Tx{}
		attempt := 0
		db.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			attempt++
			if attempt == 1 {
				return fn(tx1)
			}
			return fn(tx2)
		}).Twice()

		for i, tx := range []*sql.Tx{tx1, tx2} {
			existing := &record.UserSession{
				ID:                            60,
				SessionIdentifier:             "sess-60",
				UserID:                        user.ID,
				Started:                       now.Add(-10 * time.Minute),
				LastAccessed:                  now.Add(-5 * time.Minute),
				AuthTime:                      now.Add(-10 * time.Minute),
				Level1AuthTime:                now.Add(-10 * time.Minute),
				AuthMethods:                   "pwd otp",
				ACRLevel:                      record.ACRLevel2Mandatory,
				AuthStateGeneration:           user.AuthStateGeneration,
				Level2Generation:              1,
				RememberedBrowserManagementID: sql.NullString{String: "fedcba9876543210fedcba9876543210", Valid: true},
			}
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
			db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(settings, nil).Once()
			db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
			db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(activeRow, nil).Once()
			db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, existing.SessionIdentifier).Return(true, nil).Once()
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, existing.SessionIdentifier).Return(existing, nil).Once()
			db.EXPECT().UserSessionLoadClients(mock.Anything, tx, existing).Return(nil).Once()
			db.EXPECT().UpdateUserSession(mock.Anything, tx, mock.MatchedBy(func(s *record.UserSession) bool {
				return s.ACRLevel == record.ACRLevel2Optional &&
					s.AuthMethods == oidc.AuthMethodPassword.String()+" "+oidc.AMRRememberedBrowser &&
					s.AuthTime.Equal(pwdAt) &&
					s.Level1AuthTime.Equal(pwdAt) &&
					s.KeepSignedIn
			})).Return(nil).Once()
			db.EXPECT().PromoteUserSessionLevel2Generation(mock.Anything, tx, existing.ID, user.Level2Generation).Return(nil).Once()
			db.EXPECT().SetUserSessionRememberedBrowserManagementID(mock.Anything, tx, existing.ID, user.ID, mgmtID).Return(true, nil).Once()
			if i == 0 {
				db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(data.ErrUniqueViolation).Once()
			} else {
				db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
			}
		}

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }

		otpGen := user.Level2Generation
		bound, skipRes, err := mgr.BindUserSessionWithSkip(
			context.Background(), "sess-60", client.ID,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    oidc.AuthMethodPassword.String(),
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &pwdAt,
				Level1AuthTime: &pwdAt,
				KeepSignedIn:   true,
			},
			true, &otpGen, "198.51.100.2",
			makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
		)
		require.NoError(t, err)
		require.NotNil(t, bound)
		assert.Equal(t, 2, attempt)
		assert.Equal(t, record.ACRLevel2Optional, bound.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, bound.AuthMethods)
		assert.Equal(t, user.Level2Generation, bound.Level2Generation)
		assert.True(t, bound.RememberedBrowserManagementID.Valid)
		assert.Equal(t, mgmtID, bound.RememberedBrowserManagementID.String)
		assert.True(t, skipRes.Confirmed)
		assert.False(t, skipRes.LastUse.IsZero())
	})

	t.Run("stale authentication under lock returns ErrStaleAuthentication rather than skip decline", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		newer := now.Add(-30 * time.Second)
		existing := &record.UserSession{
			ID:                  61,
			SessionIdentifier:   "sess-61",
			UserID:              user.ID,
			AuthTime:            newer,
			Level1AuthTime:      newer,
			AuthStateGeneration: user.AuthStateGeneration,
		}
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(nil, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, existing.SessionIdentifier).Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, existing.SessionIdentifier).Return(existing, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }

		otpGen := user.Level2Generation
		bound, skipRes, err := mgr.BindUserSessionWithSkip(
			context.Background(), existing.SessionIdentifier, client.ID,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    oidc.AuthMethodPassword.String(),
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &pwdAt,
				Level1AuthTime: &pwdAt,
			},
			true, &otpGen, "198.51.100.3",
			makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
		)
		require.ErrorIs(t, err, ErrStaleAuthentication)
		assert.Nil(t, bound)
		assert.False(t, skipRes.Confirmed)
	})

	t.Run("expired password at post-wait sample returns ErrLevel1ProofExpired with zero writes", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		expiredPwdAt := now.Add(-ceremony.Level1ProofMaxAge - time.Second)
		existing := &record.UserSession{
			ID:                  62,
			SessionIdentifier:   "sess-62",
			UserID:              user.ID,
			Started:             now.Add(-40 * time.Minute),
			LastAccessed:        now.Add(-5 * time.Minute),
			AuthTime:            now.Add(-40 * time.Minute),
			Level1AuthTime:      now.Add(-40 * time.Minute),
			AuthStateGeneration: user.AuthStateGeneration,
		}
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(activeRow, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, existing.SessionIdentifier).Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, existing.SessionIdentifier).Return(existing, nil).Once()

		mgr := NewManager(db).WithNow(func() time.Time { return now })
		otpGen := user.Level2Generation
		bound, skipRes, err := mgr.BindUserSessionWithSkip(
			context.Background(), existing.SessionIdentifier, client.ID,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    oidc.AuthMethodPassword.String(),
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &expiredPwdAt,
				Level1AuthTime: &expiredPwdAt,
			},
			true, &otpGen, "198.51.100.4",
			makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
		)
		require.ErrorIs(t, err, ErrLevel1ProofExpired)
		assert.Nil(t, bound)
		assert.False(t, skipRes.Confirmed)
		db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "SetUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unmodified session past existing idle timeout or proposed KeepSignedIn lifetime returns ErrRememberedBrowserSessionInvalid", func(t *testing.T) {
		t.Parallel()
		lifetimeSettings := &record.Settings{
			ID:                               1,
			RememberBrowserEnabled:           true,
			RememberBrowserLifetimeDays:      30,
			UserSessionIdleTimeoutInSeconds:  900,
			UserSessionMaxLifetimeInSeconds:  3600,
			KeepSignedInIdleTimeoutInSeconds: 86400,
			KeepSignedInMaxLifetimeInSeconds: 604800,
			SignInMethodsLevel1:              `["pwd"]`,
			SignInMethodsLevel2:              `["otp"]`,
		}
		for _, tc := range []struct {
			name             string
			existing         *record.UserSession
			nextKeepSignedIn bool
		}{
			{
				name: "idle expired at 15m1s under existing regular lifetime even when proposed KeepSignedIn=true",
				existing: &record.UserSession{
					ID:                  63,
					SessionIdentifier:   "sess-63",
					UserID:              user.ID,
					Started:             now.Add(-20 * time.Minute),
					LastAccessed:        now.Add(-15*time.Minute - time.Second),
					AuthTime:            now.Add(-20 * time.Minute),
					Level1AuthTime:      now.Add(-20 * time.Minute),
					KeepSignedIn:        false,
					AuthStateGeneration: user.AuthStateGeneration,
				},
				nextKeepSignedIn: true,
			},
			{
				name: "valid under existing KeepSignedIn=true but past regular max lifetime under proposed KeepSignedIn=false",
				existing: &record.UserSession{
					ID:                  64,
					SessionIdentifier:   "sess-64",
					UserID:              user.ID,
					Started:             now.Add(-2 * time.Hour),
					LastAccessed:        now.Add(-5 * time.Minute),
					AuthTime:            now.Add(-2 * time.Hour),
					Level1AuthTime:      now.Add(-2 * time.Hour),
					KeepSignedIn:        true,
					AuthStateGeneration: user.AuthStateGeneration,
				},
				nextKeepSignedIn: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(db, tx)
				db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
				db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(lifetimeSettings, nil).Once()
				db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
				db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(activeRow, nil).Once()
				db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, tc.existing.SessionIdentifier).Return(true, nil).Once()
				db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, tc.existing.SessionIdentifier).Return(tc.existing, nil).Once()

				mgr := NewManager(db).WithNow(func() time.Time { return now })
				otpGen := user.Level2Generation
				bound, skipRes, err := mgr.BindUserSessionWithSkip(
					context.Background(), tc.existing.SessionIdentifier, client.ID,
					Authentication{
						UserID:         user.ID,
						AuthMethods:    oidc.AuthMethodPassword.String(),
						ACRLevel:       record.ACRLevel2Optional,
						AuthTime:       &pwdAt,
						Level1AuthTime: &pwdAt,
						KeepSignedIn:   tc.nextKeepSignedIn,
					},
					true, &otpGen, "198.51.100.5",
					makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
				)
				require.ErrorIs(t, err, ErrRememberedBrowserSessionInvalid)
				assert.Nil(t, bound)
				assert.False(t, skipRes.Confirmed)
				db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
				db.AssertNotCalled(t, "SetUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("locked settings removing TOTP from level 2 vetoes new skip with zero writes", func(t *testing.T) {
		t.Parallel()
		reg := syntheticRememberBrowserUsersessionRegistry(t)
		lockedSettings := *settings
		lockedSettings.SignInMethodsLevel1 = `["pwd"]`
		lockedSettings.SignInMethodsLevel2 = `["webauthn"]`

		t.Run("StartNewUserSessionWithSkip", func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
			db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&lockedSettings, nil).Once()
			db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
			db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(activeRow, nil).Once()

			mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)
			otpGen := user.Level2Generation
			sess, removed, skipRes, err := mgr.StartNewUserSessionWithSkip(
				context.Background(), client.ID,
				Authentication{
					UserID:            user.ID,
					AuthMethods:       oidc.AuthMethodPassword.String(),
					ACRLevel:          record.ACRLevel2Optional,
					AuthTime:          &pwdAt,
					Level1AuthTime:    &pwdAt,
					FreshLevel1Method: signinmethods.IDPassword,
				},
				user.AuthStateGeneration, &otpGen,
				Device{Identifier: "dev-1"}, "198.51.100.6", nil, settings,
				makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
			)
			require.ErrorIs(t, err, ErrRememberedBrowserSkipDeclined)
			assert.Nil(t, sess)
			assert.Nil(t, removed)
			assert.False(t, skipRes.Confirmed)
			db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "SetUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("BindUserSessionWithSkip", func(t *testing.T) {
			t.Parallel()
			existing := &record.UserSession{
				ID:                  65,
				SessionIdentifier:   "sess-65",
				UserID:              user.ID,
				Started:             now.Add(-10 * time.Minute),
				LastAccessed:        now.Add(-5 * time.Minute),
				AuthTime:            now.Add(-10 * time.Minute),
				Level1AuthTime:      now.Add(-10 * time.Minute),
				AuthStateGeneration: user.AuthStateGeneration,
			}
			db := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
			db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&lockedSettings, nil).Once()
			db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
			db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(activeRow, nil).Once()
			db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, existing.SessionIdentifier).Return(true, nil).Once()
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, existing.SessionIdentifier).Return(existing, nil).Once()

			mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)
			otpGen := user.Level2Generation
			bound, skipRes, err := mgr.BindUserSessionWithSkip(
				context.Background(), existing.SessionIdentifier, client.ID,
				Authentication{
					UserID:            user.ID,
					AuthMethods:       oidc.AuthMethodPassword.String(),
					ACRLevel:          record.ACRLevel2Optional,
					AuthTime:          &pwdAt,
					Level1AuthTime:    &pwdAt,
					FreshLevel1Method: signinmethods.IDPassword,
				},
				true, &otpGen, "198.51.100.7",
				makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
			)
			require.ErrorIs(t, err, ErrRememberedBrowserSkipDeclined)
			assert.Nil(t, bound)
			assert.False(t, skipRes.Confirmed)
			db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "SetUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})

		for _, tc := range []struct {
			name    string
			level1  string
			wantErr error
		}{
			{"level 1 switched to passkey returns ErrFreshProofDisallowed", `["passkey"]`, signinmethods.ErrFreshProofDisallowed},
			{"level 1 empty returns ErrUnusablePolicy", `[]`, signinmethods.ErrUnusablePolicy},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				policySettings := *settings
				policySettings.SignInMethodsLevel1 = tc.level1
				policySettings.SignInMethodsLevel2 = `["otp"]`

				t.Run("StartNewUserSessionWithSkip", func(t *testing.T) {
					t.Parallel()
					db := datamocks.NewDatabase(t)
					tx := &sql.Tx{}
					db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
					datamocks.ExpectRunInTransaction(db, tx)
					db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
					db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&policySettings, nil).Once()
					db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()

					mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)
					otpGen := user.Level2Generation
					sess, removed, skipRes, err := mgr.StartNewUserSessionWithSkip(
						context.Background(), client.ID,
						Authentication{
							UserID:            user.ID,
							AuthMethods:       oidc.AuthMethodPassword.String(),
							ACRLevel:          record.ACRLevel2Optional,
							AuthTime:          &pwdAt,
							Level1AuthTime:    &pwdAt,
							FreshLevel1Method: signinmethods.IDPassword,
						},
						user.AuthStateGeneration, &otpGen,
						Device{Identifier: "dev-1"}, "198.51.100.8", nil, settings,
						makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
					)
					require.ErrorIs(t, err, tc.wantErr)
					assert.Nil(t, sess)
					assert.Nil(t, removed)
					assert.False(t, skipRes.Confirmed)
					db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
					db.AssertNotCalled(t, "SetUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				})

				t.Run("BindUserSessionWithSkip", func(t *testing.T) {
					t.Parallel()
					db := datamocks.NewDatabase(t)
					tx := &sql.Tx{}
					datamocks.ExpectRunInTransaction(db, tx)
					db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
					db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&policySettings, nil).Once()
					db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()

					mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)
					otpGen := user.Level2Generation
					bound, skipRes, err := mgr.BindUserSessionWithSkip(
						context.Background(), "sess-66", client.ID,
						Authentication{
							UserID:            user.ID,
							AuthMethods:       oidc.AuthMethodPassword.String(),
							ACRLevel:          record.ACRLevel2Optional,
							AuthTime:          &pwdAt,
							Level1AuthTime:    &pwdAt,
							FreshLevel1Method: signinmethods.IDPassword,
						},
						true, &otpGen, "198.51.100.9",
						makeUnitSkipBundle(t, user, client, secret, now, mgmtID, enabledOptInPolicy()),
					)
					require.ErrorIs(t, err, tc.wantErr)
					assert.Nil(t, bound)
					assert.False(t, skipRes.Confirmed)
					db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
					db.AssertNotCalled(t, "SetUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				})
			})
		}
	})
}
