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
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func enabledOptInPolicy() rememberbrowser.SignInPolicy {
	return rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true))
}

func makeOptInEvidence(now time.Time, frozen, displayed, accepted int, authGen, otpGen int64) (*ceremony.Request, *ceremony.RememberBrowserOptIn) {
	req := &ceremony.Request{
		CeremonyID:             "cer-optin-1",
		ClientID:               "app-1",
		ResponseType:           "code",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: frozen,
	}
	pwdAt := now.Add(-2 * time.Minute)
	otpAt := now.Add(-1 * time.Minute)
	optIn := &ceremony.RememberBrowserOptIn{
		OfferID:             "offer-1",
		DisplayedDays:       displayed,
		AcceptedDays:        accepted,
		ProofKind:           ceremony.RememberBrowserProofKindPasswordAndExistingTOTP,
		PasswordVerifiedAt:  pwdAt,
		OTPVerifiedAt:       otpAt,
		AuthStateGeneration: &authGen,
		Level2Generation:    &otpGen,
	}
	return req, optIn
}

func discoverTestPredecessorHint(t *testing.T, owner *record.User, mgmtID string, now time.Time) (rememberedbrowser.PredecessorHint, rememberedbrowser.Secret) {
	t.Helper()
	secret := rememberedbrowser.MintSecret()
	db := datamocks.NewDatabase(t)
	row := &record.RememberedBrowser{
		ID:                  55,
		UserID:              owner.ID,
		ManagementID:        mgmtID,
		CreatedAt:           now.Add(-24 * time.Hour),
		ExpiresAt:           now.Add(29 * 24 * time.Hour),
		AuthStateGeneration: owner.AuthStateGeneration,
		Level2Generation:    owner.Level2Generation,
	}
	db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), secret.Digest()).Return(row, nil).Once()
	db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), owner.ID).Return(owner, nil).Once()
	hint, err := rememberedbrowser.DiscoverPredecessorHint(context.Background(), db, secret, rememberedbrowser.Policy{
		Enabled:      true,
		LifetimeDays: 30,
	}, now)
	require.NoError(t, err)
	require.True(t, hint.IsRecognized())
	return hint, secret
}

func TestStartNewUserSessionWithOptIn_LockOrderPredecessorAndBoundedDays(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	otpAt := now.Add(-1 * time.Minute)

	t.Run("cross-account replacement locks users ascending before settings client entries and session, bounds days, and commits together", func(t *testing.T) {
		t.Parallel()

		prevOwner := &record.User{
			ID:                  10,
			Subject:             "sub-10",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-10"),
			AuthStateGeneration: 1,
			Level2Generation:    2,
		}
		signingUser := &record.User{
			ID:                  20,
			Subject:             "sub-20",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-20"),
			AuthStateGeneration: 4,
			Level2Generation:    6,
		}
		const prevMgmtID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		hint, prevSecret := discoverTestPredecessorHint(t, prevOwner, prevMgmtID, now)

		// Frozen=30, Displayed=14, Accepted=14, LockedCurrent=30 -> effective must stay bounded to 14!
		req, optInEvidence := makeOptInEvidence(now, 30, 14, 14, signingUser.AuthStateGeneration, signingUser.Level2Generation)

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		var order []string

		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)

		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, prevOwner.ID).RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.User, error) {
			order = append(order, "user:10")
			return prevOwner, nil
		}).Once()
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.User, error) {
			order = append(order, "user:20")
			return signingUser, nil
		}).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
			order = append(order, "settings")
			return &record.Settings{ID: 1, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, nil
		}).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, int64(9)).RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Client, error) {
			order = append(order, "client")
			return &record.Client{
				ID:                       9,
				ClientIdentifier:         "app-1",
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				DefaultACRLevel:          record.ACRLevel2Optional,
				AllowRememberedBrowser:   true,
			}, nil
		}).Once()
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, prevSecret.Digest()).RunAndReturn(func(context.Context, *sql.Tx, record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error) {
			order = append(order, "pred_entry")
			return &record.RememberedBrowser{
				ID:                  55,
				UserID:              prevOwner.ID,
				ManagementID:        prevMgmtID,
				CreatedAt:           now.Add(-24 * time.Hour),
				ExpiresAt:           now.Add(29 * 24 * time.Hour),
				AuthStateGeneration: prevOwner.AuthStateGeneration,
				Level2Generation:    prevOwner.Level2Generation,
			}, nil
		}).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).RunAndReturn(func(context.Context, *sql.Tx, int64) ([]record.RememberedBrowser, error) {
			order = append(order, "owner_entries")
			return nil, nil
		}).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, "old-sess").RunAndReturn(func(context.Context, *sql.Tx, string) (bool, error) {
			order = append(order, "session_lock")
			return true, nil
		}).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, "old-sess").Return(&record.UserSession{
			ID:                77,
			UserID:            signingUser.ID,
			SessionIdentifier: "old-sess",
			AuthTime:          now.Add(-10 * time.Minute),
			Level1AuthTime:    now.Add(-10 * time.Minute),
		}, nil).Once()

		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(mock.Anything, tx, prevOwner.ID, prevMgmtID).RunAndReturn(func(context.Context, *sql.Tx, int64, string) (bool, error) {
			order = append(order, "delete_pred")
			return true, nil
		}).Once()
		var createdEntry *record.RememberedBrowser
		db.EXPECT().CreateRememberedBrowser(mock.Anything, tx, mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, _ *sql.Tx, entry *record.RememberedBrowser, _ record.RememberedBrowserSecretHash) error {
			order = append(order, "create_entry")
			createdEntry = entry
			return nil
		}).Once()
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.Anything).RunAndReturn(func(_ context.Context, _ *sql.Tx, us *record.UserSession) error {
			order = append(order, "create_session")
			us.ID = 88
			return nil
		}).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time {
			order = append(order, "clock")
			return now
		}

		otpGen := signingUser.Level2Generation
		sess, _, optInRes, err := mgr.StartNewUserSessionWithOptIn(
			context.Background(), 9,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			signingUser.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1", Name: "Firefox 130", OS: "Linux"},
			"127.0.0.1",
			&record.UserSession{ID: 77, UserID: signingUser.ID, SessionIdentifier: "old-sess"},
			&record.Settings{ID: 1, UserSessionIdleTimeoutInSeconds: 3600, UserSessionMaxLifetimeInSeconds: 7200},
			&RememberedBrowserOptIn{
				SettingsID:  1,
				Policy:      enabledOptInPolicy(),
				Request:     *req,
				OptIn:       optInEvidence,
				Predecessor: hint,
				BrowserName: "Firefox 130",
				BrowserOS:   "Linux",
			},
		)

		require.NoError(t, err)
		require.NotNil(t, sess)
		assert.Equal(t, []string{
			"user:10", "user:20", "settings", "client", "pred_entry", "owner_entries",
			"session_lock", "clock", "delete_pred", "create_entry", "create_session",
		}, order)
		require.True(t, optInRes.Created)
		require.NotNil(t, createdEntry)
		assert.Equal(t, now.Add(14*24*time.Hour), createdEntry.ExpiresAt, "deadline must stay bounded by displayed/accepted 14 days even when settings increased to 30")
		assert.Equal(t, "Firefox 130", createdEntry.BrowserName)
		assert.Equal(t, "Linux", createdEntry.BrowserOS)
		require.Len(t, optInRes.AuditRemovals, 1)
		assert.Equal(t, prevOwner.ID, optInRes.AuditRemovals[0].UserID)
		assert.Equal(t, rememberedbrowser.ChangeReasonReplaced, optInRes.AuditRemovals[0].Reason)
		optInRes.Discard()
	})

	t.Run("uncertain commit discards transient candidate and returns zero OptInResult", func(t *testing.T) {
		t.Parallel()

		signingUser := &record.User{
			ID:                  20,
			Subject:             "sub-20",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-20"),
			AuthStateGeneration: 4,
			Level2Generation:    6,
		}
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			require.NoError(t, fn(tx))
			return data.ErrCommitOutcomeUnknown
		}).Once()
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{ID: 1, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, int64(9)).Return(&record.Client{
			ID:                       9,
			ClientIdentifier:         "app-1",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
		}, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()
		db.EXPECT().CreateRememberedBrowser(mock.Anything, tx, mock.Anything, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }
		otpGen := signingUser.Level2Generation

		sess, _, optInRes, err := mgr.StartNewUserSessionWithOptIn(
			context.Background(), 9,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			signingUser.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1"}, "127.0.0.1", nil,
			&record.Settings{ID: 1},
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     enabledOptInPolicy(),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.ErrorIs(t, err, data.ErrCommitOutcomeUnknown)
		assert.Nil(t, sess)
		assert.False(t, optInRes.Created)
		assert.True(t, optInRes.Issued.IsZero())
		assert.Empty(t, optInRes.AuditRemovals)
	})

	t.Run("plain HTTP declines opt-in with zero remembered-browser writes while committing genuine OTP session", func(t *testing.T) {
		t.Parallel()

		signingUser := &record.User{
			ID:                  20,
			Subject:             "sub-20",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-20"),
			AuthStateGeneration: 4,
			Level2Generation:    6,
		}
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{ID: 1, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, int64(9)).Return(&record.Client{
			ID:                       9,
			ClientIdentifier:         "app-1",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
		}, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()
		// CreateRememberedBrowser MUST NOT be called on plain HTTP.
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }
		otpGen := signingUser.Level2Generation

		sess, _, optInRes, err := mgr.StartNewUserSessionWithOptIn(
			context.Background(), 9,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			signingUser.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1"}, "127.0.0.1", nil,
			&record.Settings{ID: 1},
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.NoError(t, err)
		require.NotNil(t, sess)
		assert.False(t, optInRes.Created)
		assert.True(t, optInRes.Issued.IsZero())
	})
}

func TestBindUserSessionWithOptIn_ConflictRetryStaleRefusalAndPromotion(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	otpAt := now.Add(-1 * time.Minute)

	t.Run("conflict retry discards attempt 1 candidate and commits session promotion and opt-in on attempt 2", func(t *testing.T) {
		t.Parallel()

		user := &record.User{
			ID:                  20,
			Subject:             "sub-20",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-20"),
			AuthStateGeneration: 4,
			Level2Generation:    6,
		}
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, user.AuthStateGeneration, user.Level2Generation)

		db := datamocks.NewDatabase(t)
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)
		attempt := 0
		db.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			attempt++
			if attempt == 1 {
				return fn(tx1)
			}
			return fn(tx2)
		}).Twice()

		setupAttempt := func(tx *sql.Tx, clientInsertErr error) {
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
			db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{
				ID:                              1,
				RememberBrowserEnabled:          true,
				RememberBrowserLifetimeDays:     30,
				UserSessionIdleTimeoutInSeconds: 3600,
				UserSessionMaxLifetimeInSeconds: 86400,
				SignInMethodsLevel1:             `["pwd"]`,
				SignInMethodsLevel2:             `["otp"]`,
			}, nil).Once()
			db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, int64(9)).Return(&record.Client{
				ID:                       9,
				ClientIdentifier:         "app-1",
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				DefaultACRLevel:          record.ACRLevel2Optional,
				AllowRememberedBrowser:   true,
			}, nil).Once()
			db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, user.ID).Return(nil, nil).Once()
			db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, "sess-1").Return(true, nil).Once()
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, "sess-1").Return(&record.UserSession{
				ID:                50,
				UserID:            user.ID,
				SessionIdentifier: "sess-1",
				Started:           now.Add(-5 * time.Minute),
				LastAccessed:      now.Add(-5 * time.Minute),
				AuthTime:          now.Add(-5 * time.Minute),
				Level1AuthTime:    now.Add(-5 * time.Minute),
			}, nil).Once()
			db.EXPECT().UserSessionLoadClients(mock.Anything, tx, mock.Anything).Return(nil).Once()
			db.EXPECT().CreateRememberedBrowser(mock.Anything, tx, mock.Anything, mock.Anything).Return(nil).Once()
			db.EXPECT().UpdateUserSession(mock.Anything, tx, mock.Anything).Return(nil).Once()
			db.EXPECT().PromoteUserSessionLevel2Generation(mock.Anything, tx, int64(50), user.Level2Generation).Return(nil).Once()
			db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(clientInsertErr).Once()
		}
		setupAttempt(tx1, data.ErrUniqueViolation)
		setupAttempt(tx2, nil)

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }
		otpGen := user.Level2Generation

		bound, optInRes, err := mgr.BindUserSessionWithOptIn(
			context.Background(), "sess-1", 9,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			true, &otpGen, "127.0.0.1",
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     enabledOptInPolicy(),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.NoError(t, err)
		require.NotNil(t, bound)
		assert.Equal(t, user.Level2Generation, bound.Level2Generation)
		assert.Equal(t, 2, attempt)
		assert.True(t, optInRes.Created)
		assert.False(t, optInRes.Issued.IsZero())
		optInRes.Discard()
	})

	t.Run("stale authentication aborts before ConfirmOptInTx and writes nothing", func(t *testing.T) {
		t.Parallel()

		user := &record.User{
			ID:                  20,
			Subject:             "sub-20",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-20"),
			AuthStateGeneration: 4,
			Level2Generation:    6,
		}
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, user.AuthStateGeneration, user.Level2Generation)

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{ID: 1, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, int64(9)).Return(&record.Client{
			ID:                       9,
			ClientIdentifier:         "app-1",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
		}, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, user.ID).Return(nil, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, "sess-1").Return(true, nil).Once()
		// Session holds a newer password auth time than this ceremony's -> stale!
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, "sess-1").Return(&record.UserSession{
			ID:                50,
			UserID:            user.ID,
			SessionIdentifier: "sess-1",
			AuthTime:          now.Add(10 * time.Second),
			Level1AuthTime:    now.Add(10 * time.Second),
		}, nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }
		otpGen := user.Level2Generation

		bound, optInRes, err := mgr.BindUserSessionWithOptIn(
			context.Background(), "sess-1", 9,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			true, &otpGen, "127.0.0.1",
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     enabledOptInPolicy(),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.ErrorIs(t, err, ErrStaleAuthentication)
		assert.Nil(t, bound)
		assert.False(t, optInRes.Created)
		assert.True(t, optInRes.Issued.IsZero())
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("losing predecessor under lock declines opt-in cleanly while genuine OTP bind succeeds", func(t *testing.T) {
		t.Parallel()

		prevOwner := &record.User{
			ID:                  10,
			Subject:             "sub-10",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-10"),
			AuthStateGeneration: 1,
			Level2Generation:    2,
		}
		signingUser := &record.User{
			ID:                  20,
			Subject:             "sub-20",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-20"),
			AuthStateGeneration: 4,
			Level2Generation:    6,
		}
		const prevMgmtID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		hint, prevSecret := discoverTestPredecessorHint(t, prevOwner, prevMgmtID, now)
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, prevOwner.ID).Return(prevOwner, nil).Once()
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{
			ID:                              1,
			RememberBrowserEnabled:          true,
			RememberBrowserLifetimeDays:     30,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
		}, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, int64(9)).Return(&record.Client{
			ID:                       9,
			ClientIdentifier:         "app-1",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
		}, nil).Once()
		// Predecessor disappeared before lock!
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, prevSecret.Digest()).Return(nil, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, "sess-1").Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, "sess-1").Return(&record.UserSession{
			ID:                50,
			UserID:            signingUser.ID,
			SessionIdentifier: "sess-1",
			Started:           now.Add(-5 * time.Minute),
			LastAccessed:      now.Add(-5 * time.Minute),
			AuthTime:          now.Add(-5 * time.Minute),
			Level1AuthTime:    now.Add(-5 * time.Minute),
		}, nil).Once()
		db.EXPECT().UserSessionLoadClients(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().UpdateUserSession(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }
		otpGen := signingUser.Level2Generation

		bound, optInRes, err := mgr.BindUserSessionWithOptIn(
			context.Background(), "sess-1", 9,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			true, nil, "127.0.0.1",
			&RememberedBrowserOptIn{
				SettingsID:  1,
				Policy:      enabledOptInPolicy(),
				Request:     *req,
				OptIn:       optInEvidence,
				Predecessor: hint,
			},
		)

		require.NoError(t, err)
		require.NotNil(t, bound)
		assert.False(t, optInRes.Created)
		assert.True(t, optInRes.Issued.IsZero())
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("hard write error rolls back and returns error", func(t *testing.T) {
		t.Parallel()
		user := &record.User{
			ID:                  20,
			Subject:             "sub-20",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-20"),
			AuthStateGeneration: 4,
			Level2Generation:    6,
		}
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, user.AuthStateGeneration, user.Level2Generation)

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		boom := errors.New("disk full")
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{
			ID:                              1,
			RememberBrowserEnabled:          true,
			RememberBrowserLifetimeDays:     30,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
		}, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, int64(9)).Return(&record.Client{
			ID:                       9,
			ClientIdentifier:         "app-1",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
		}, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, user.ID).Return(nil, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, "sess-1").Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, "sess-1").Return(&record.UserSession{
			ID:                50,
			UserID:            user.ID,
			SessionIdentifier: "sess-1",
			Started:           now.Add(-5 * time.Minute),
			LastAccessed:      now.Add(-5 * time.Minute),
			AuthTime:          now.Add(-5 * time.Minute),
			Level1AuthTime:    now.Add(-5 * time.Minute),
		}, nil).Once()
		db.EXPECT().CreateRememberedBrowser(mock.Anything, tx, mock.Anything, mock.Anything).Return(boom).Once()

		mgr := NewManager(db)
		mgr.now = func() time.Time { return now }
		otpGen := user.Level2Generation

		bound, optInRes, err := mgr.BindUserSessionWithOptIn(
			context.Background(), "sess-1", 9,
			Authentication{
				UserID:         user.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			true, nil, "127.0.0.1",
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     enabledOptInPolicy(),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.ErrorIs(t, err, boom)
		assert.Nil(t, bound)
		assert.False(t, optInRes.Created)
		assert.True(t, optInRes.Issued.IsZero())
	})
}

func TestRememberedBrowserOptIn_PostWaitPasswordCapAndSessionLifetimes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	otpAt := now.Add(-30 * time.Second)
	signingUser := &record.User{
		ID:                  20,
		Subject:             "sub-20",
		Enabled:             true,
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("enc-20"),
		AuthStateGeneration: 4,
		Level2Generation:    6,
	}
	client := &record.Client{
		ID:                       9,
		ClientIdentifier:         "app-1",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
	baseSettings := func() *record.Settings {
		return &record.Settings{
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
	}

	t.Run("StartNewUserSessionWithOptIn rejects expired password at post-wait sample even over insecure transport", func(t *testing.T) {
		t.Parallel()
		pwdAt := now.Add(-ceremony.Level1ProofMaxAge - time.Second)
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)
		optInEvidence.PasswordVerifiedAt = pwdAt
		optInEvidence.OTPVerifiedAt = otpAt

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(baseSettings(), nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()

		mgr := NewManager(db).WithNow(func() time.Time { return now })
		otpGen := signingUser.Level2Generation
		sess, removed, optInRes, err := mgr.StartNewUserSessionWithOptIn(
			context.Background(), client.ID,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			signingUser.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1"}, "127.0.0.1", nil, baseSettings(),
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.ErrorIs(t, err, ErrLevel1ProofExpired)
		assert.Nil(t, sess)
		assert.Nil(t, removed)
		assert.False(t, optInRes.Created)
		db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("StartNewUserSessionWithOptIn accepts exact 30-minute boundary at post-wait sample", func(t *testing.T) {
		t.Parallel()
		pwdAt := now.Add(-ceremony.Level1ProofMaxAge)
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)
		optInEvidence.PasswordVerifiedAt = pwdAt
		optInEvidence.OTPVerifiedAt = otpAt

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(baseSettings(), nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()
		db.EXPECT().CreateRememberedBrowser(mock.Anything, tx, mock.Anything, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()

		mgr := NewManager(db).WithNow(func() time.Time { return now })
		otpGen := signingUser.Level2Generation
		sess, _, optInRes, err := mgr.StartNewUserSessionWithOptIn(
			context.Background(), client.ID,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			signingUser.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1"}, "127.0.0.1", nil, baseSettings(),
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     enabledOptInPolicy(),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.NoError(t, err)
		require.NotNil(t, sess)
		assert.True(t, optInRes.Created)
		optInRes.Discard()
	})

	t.Run("BindUserSessionWithOptIn rejects expired password at post-wait sample with zero writes", func(t *testing.T) {
		t.Parallel()
		pwdAt := now.Add(-ceremony.Level1ProofMaxAge - time.Second)
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)
		optInEvidence.PasswordVerifiedAt = pwdAt
		optInEvidence.OTPVerifiedAt = otpAt

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(baseSettings(), nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, "sess-1").Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, "sess-1").Return(&record.UserSession{
			ID:                  50,
			UserID:              signingUser.ID,
			SessionIdentifier:   "sess-1",
			Started:             now.Add(-40 * time.Minute),
			LastAccessed:        now.Add(-5 * time.Minute),
			AuthTime:            now.Add(-40 * time.Minute),
			Level1AuthTime:      now.Add(-40 * time.Minute),
			AuthStateGeneration: signingUser.AuthStateGeneration,
		}, nil).Once()

		mgr := NewManager(db).WithNow(func() time.Time { return now })
		otpGen := signingUser.Level2Generation
		bound, optInRes, err := mgr.BindUserSessionWithOptIn(
			context.Background(), "sess-1", client.ID,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			true, &otpGen, "127.0.0.1",
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     enabledOptInPolicy(),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.ErrorIs(t, err, ErrLevel1ProofExpired)
		assert.Nil(t, bound)
		assert.False(t, optInRes.Created)
		db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("BindUserSessionWithOptIn rejects idle-expired or proposed-lifetime-expired unmodified session", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name             string
			existingSession  *record.UserSession
			nextKeepSignedIn bool
		}{
			{
				name: "existing idle expired even when proposed KeepSignedIn would lengthen idle timeout",
				existingSession: &record.UserSession{
					ID:                  51,
					UserID:              signingUser.ID,
					SessionIdentifier:   "sess-51",
					Started:             now.Add(-20 * time.Minute),
					LastAccessed:        now.Add(-15*time.Minute - time.Second),
					AuthTime:            now.Add(-20 * time.Minute),
					Level1AuthTime:      now.Add(-20 * time.Minute),
					KeepSignedIn:        false,
					AuthStateGeneration: signingUser.AuthStateGeneration,
				},
				nextKeepSignedIn: true,
			},
			{
				name: "valid under existing KeepSignedIn=true but past regular max lifetime when proposed KeepSignedIn=false",
				existingSession: &record.UserSession{
					ID:                  52,
					UserID:              signingUser.ID,
					SessionIdentifier:   "sess-52",
					Started:             now.Add(-2 * time.Hour),
					LastAccessed:        now.Add(-5 * time.Minute),
					AuthTime:            now.Add(-2 * time.Hour),
					Level1AuthTime:      now.Add(-2 * time.Hour),
					KeepSignedIn:        true,
					AuthStateGeneration: signingUser.AuthStateGeneration,
				},
				nextKeepSignedIn: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pwdAt := now.Add(-2 * time.Minute)
				req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)

				db := datamocks.NewDatabase(t)
				tx := new(sql.Tx)
				datamocks.ExpectRunInTransaction(db, tx)
				db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
				db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(baseSettings(), nil).Once()
				db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
				db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()
				db.EXPECT().AcquireUserSessionRow(mock.Anything, tx, tc.existingSession.SessionIdentifier).Return(true, nil).Once()
				db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, tx, tc.existingSession.SessionIdentifier).Return(tc.existingSession, nil).Once()

				mgr := NewManager(db).WithNow(func() time.Time { return now })
				otpGen := signingUser.Level2Generation
				bound, optInRes, err := mgr.BindUserSessionWithOptIn(
					context.Background(), tc.existingSession.SessionIdentifier, client.ID,
					Authentication{
						UserID:         signingUser.ID,
						AuthMethods:    "pwd otp",
						ACRLevel:       record.ACRLevel2Optional,
						AuthTime:       &otpAt,
						Level1AuthTime: &pwdAt,
						KeepSignedIn:   tc.nextKeepSignedIn,
						Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
					},
					true, &otpGen, "127.0.0.1",
					&RememberedBrowserOptIn{
						SettingsID: 1,
						Policy:     enabledOptInPolicy(),
						Request:    *req,
						OptIn:      optInEvidence,
					},
				)

				require.ErrorIs(t, err, ErrRememberedBrowserSessionInvalid)
				assert.Nil(t, bound)
				assert.False(t, optInRes.Created)
				db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
				db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("SuppressCreation keeps post-wait password cap and session lifetime checks active without touching remembered_browsers", func(t *testing.T) {
		t.Parallel()

		t.Run("StartNewUserSessionWithOptIn rejects 30m1s password with zero writes", func(t *testing.T) {
			t.Parallel()
			pwdAt := now.Add(-ceremony.Level1ProofMaxAge - time.Second)
			req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)
			optInEvidence.PasswordVerifiedAt = pwdAt
			optInEvidence.OTPVerifiedAt = otpAt

			db := datamocks.NewDatabase(t)
			tx := new(sql.Tx)
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()

			mgr := NewManager(db).WithNow(func() time.Time { return now })
			otpGen := signingUser.Level2Generation
			sess, removed, optInRes, err := mgr.StartNewUserSessionWithOptIn(
				context.Background(), client.ID,
				Authentication{
					UserID:         signingUser.ID,
					AuthMethods:    "pwd otp",
					ACRLevel:       record.ACRLevel2Optional,
					AuthTime:       &otpAt,
					Level1AuthTime: &pwdAt,
					Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
				},
				signingUser.AuthStateGeneration, &otpGen,
				Device{Identifier: "dev-1"}, "127.0.0.1", nil, baseSettings(),
				&RememberedBrowserOptIn{
					SettingsID:       1,
					Policy:           enabledOptInPolicy(),
					Request:          *req,
					OptIn:            optInEvidence,
					SuppressCreation: true,
				},
			)

			require.ErrorIs(t, err, ErrLevel1ProofExpired)
			assert.Nil(t, sess)
			assert.Nil(t, removed)
			assert.False(t, optInRes.Created)
			db.AssertNotCalled(t, "GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("BindUserSessionWithOptIn rejects idle-expired session and updates valid marked session clearing obsolete association without creating an entry", func(t *testing.T) {
			t.Parallel()
			pwdAt := now.Add(-2 * time.Minute)
			req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)

			// Expired session rolls back with zero writes.
			expiredDB := datamocks.NewDatabase(t)
			expiredTx := new(sql.Tx)
			datamocks.ExpectRunInTransaction(expiredDB, expiredTx)
			expiredDB.EXPECT().GetUserByIDForUpdate(mock.Anything, expiredTx, signingUser.ID).Return(signingUser, nil).Once()
			expiredDB.EXPECT().GetSettingsByIDForShare(mock.Anything, expiredTx, int64(1)).Return(baseSettings(), nil).Once()
			expiredDB.EXPECT().AcquireUserSessionRow(mock.Anything, expiredTx, "sess-sup-exp").Return(true, nil).Once()
			expiredDB.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, expiredTx, "sess-sup-exp").Return(&record.UserSession{
				ID:                  61,
				UserID:              signingUser.ID,
				SessionIdentifier:   "sess-sup-exp",
				Started:             now.Add(-20 * time.Minute),
				LastAccessed:        now.Add(-15*time.Minute - time.Second),
				AuthTime:            now.Add(-20 * time.Minute),
				Level1AuthTime:      now.Add(-20 * time.Minute),
				AuthStateGeneration: signingUser.AuthStateGeneration,
			}, nil).Once()

			otpGen := signingUser.Level2Generation
			bound, optInRes, err := NewManager(expiredDB).WithNow(func() time.Time { return now }).BindUserSessionWithOptIn(
				context.Background(), "sess-sup-exp", client.ID,
				Authentication{
					UserID:         signingUser.ID,
					AuthMethods:    "pwd otp",
					ACRLevel:       record.ACRLevel2Optional,
					AuthTime:       &otpAt,
					Level1AuthTime: &pwdAt,
					Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
				},
				true, &otpGen, "127.0.0.1",
				&RememberedBrowserOptIn{
					SettingsID:       1,
					Policy:           enabledOptInPolicy(),
					Request:          *req,
					OptIn:            optInEvidence,
					SuppressCreation: true,
				},
			)
			require.ErrorIs(t, err, ErrRememberedBrowserSessionInvalid)
			assert.Nil(t, bound)
			assert.False(t, optInRes.Created)
			expiredDB.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			expiredDB.AssertNotCalled(t, "GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
			expiredDB.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

			// Valid previously-marked session updates in place, clears obsolete association, and creates no entry.
			validDB := datamocks.NewDatabase(t)
			validTx := new(sql.Tx)
			marked := &record.UserSession{
				ID:                            62,
				UserID:                        signingUser.ID,
				SessionIdentifier:             "sess-sup-ok",
				Started:                       now.Add(-20 * time.Minute),
				LastAccessed:                  now.Add(-5 * time.Minute),
				AuthTime:                      now.Add(-20 * time.Minute),
				Level1AuthTime:                now.Add(-20 * time.Minute),
				ACRLevel:                      record.ACRLevel2Optional,
				AuthMethods:                   "pwd remembered_browser",
				AuthStateGeneration:           signingUser.AuthStateGeneration,
				RememberedBrowserManagementID: sql.NullString{String: "0123456789abcdef0123456789abcdef", Valid: true},
			}
			datamocks.ExpectRunInTransaction(validDB, validTx)
			validDB.EXPECT().GetUserByIDForUpdate(mock.Anything, validTx, signingUser.ID).Return(signingUser, nil).Once()
			validDB.EXPECT().GetSettingsByIDForShare(mock.Anything, validTx, int64(1)).Return(baseSettings(), nil).Once()
			validDB.EXPECT().AcquireUserSessionRow(mock.Anything, validTx, marked.SessionIdentifier).Return(true, nil).Once()
			validDB.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, validTx, marked.SessionIdentifier).Return(marked, nil).Once()
			validDB.EXPECT().UserSessionLoadClients(mock.Anything, validTx, marked).Return(nil).Once()
			validDB.EXPECT().UpdateUserSession(mock.Anything, validTx, marked).Return(nil).Once()
			validDB.EXPECT().PromoteUserSessionLevel2Generation(mock.Anything, validTx, marked.ID, otpGen).Return(nil).Once()
			validDB.EXPECT().ClearUserSessionRememberedBrowserManagementID(mock.Anything, validTx, marked.ID, signingUser.ID).Return(true, nil).Once()
			validDB.EXPECT().CreateUserSessionClient(mock.Anything, validTx, mock.Anything).Return(nil).Once()

			bound, optInRes, err = NewManager(validDB).WithNow(func() time.Time { return now }).BindUserSessionWithOptIn(
				context.Background(), marked.SessionIdentifier, client.ID,
				Authentication{
					UserID:         signingUser.ID,
					AuthMethods:    "pwd otp",
					ACRLevel:       record.ACRLevel2Optional,
					AuthTime:       &otpAt,
					Level1AuthTime: &pwdAt,
					Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
				},
				true, &otpGen, "127.0.0.1",
				&RememberedBrowserOptIn{
					SettingsID:       1,
					Policy:           enabledOptInPolicy(),
					Request:          *req,
					OptIn:            optInEvidence,
					SuppressCreation: true,
				},
			)
			require.NoError(t, err)
			require.NotNil(t, bound)
			assert.False(t, optInRes.Created)
			assert.Equal(t, "pwd otp", bound.AuthMethods)
			assert.False(t, bound.RememberedBrowserManagementID.Valid)
			validDB.AssertNotCalled(t, "GetClientByIDForPolicyShare", mock.Anything, mock.Anything, mock.Anything)
			validDB.AssertNotCalled(t, "GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
			validDB.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	})

	t.Run("locked settings removing password from level 1 vetoes opt-in creation with zero remembered-browser writes", func(t *testing.T) {
		t.Parallel()
		reg := syntheticRememberBrowserUsersessionRegistry(t)
		pwdAt := now.Add(-2 * time.Minute)
		otpAt := now.Add(-1 * time.Minute)
		req, optInEvidence := makeOptInEvidence(now, 30, 30, 30, signingUser.AuthStateGeneration, signingUser.Level2Generation)

		lockedSettings := baseSettings()
		lockedSettings.SignInMethodsLevel1 = `["passkey"]`
		lockedSettings.SignInMethodsLevel2 = `["otp"]`

		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(lockedSettings, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, signingUser.ID).Return(nil, nil).Once()

		mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)
		otpGen := signingUser.Level2Generation
		sess, _, optInRes, err := mgr.StartNewUserSessionWithOptIn(
			context.Background(), client.ID,
			Authentication{
				UserID:         signingUser.ID,
				AuthMethods:    "pwd otp",
				ACRLevel:       record.ACRLevel2Optional,
				AuthTime:       &otpAt,
				Level1AuthTime: &pwdAt,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
			},
			signingUser.AuthStateGeneration, &otpGen,
			Device{Identifier: "dev-1"}, "127.0.0.1", nil, baseSettings(),
			&RememberedBrowserOptIn{
				SettingsID: 1,
				Policy:     enabledOptInPolicy(),
				Request:    *req,
				OptIn:      optInEvidence,
			},
		)

		require.NoError(t, err)
		require.NotNil(t, sess)
		assert.False(t, optInRes.Created, "locked settings without password at level 1 must veto remembered-browser creation")
		assert.True(t, optInRes.Issued.IsZero())
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		for _, tc := range []struct {
			name    string
			level1  string
			wantErr error
		}{
			{"fresh level 1 proof disallowed when level 1 switched to passkey", `["passkey"]`, signinmethods.ErrFreshProofDisallowed},
			{"unusable policy when level 1 is empty", `[]`, signinmethods.ErrUnusablePolicy},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				policySettings := baseSettings()
				policySettings.SignInMethodsLevel1 = tc.level1
				policySettings.SignInMethodsLevel2 = `["otp"]`

				t.Run("StartNewUserSessionWithOptIn", func(t *testing.T) {
					t.Parallel()
					db := datamocks.NewDatabase(t)
					tx := new(sql.Tx)
					db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), signingUser.ID).Return(signingUser, nil).Once()
					datamocks.ExpectRunInTransaction(db, tx)
					db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
					db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(policySettings, nil).Once()
					if errors.Is(tc.wantErr, signinmethods.ErrFreshProofDisallowed) {
						db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
					}

					mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)
					otpGen := signingUser.Level2Generation
					gotSess, removed, gotOptIn, gotErr := mgr.StartNewUserSessionWithOptIn(
						context.Background(), client.ID,
						Authentication{
							UserID:            signingUser.ID,
							AuthMethods:       "pwd otp",
							ACRLevel:          record.ACRLevel2Optional,
							AuthTime:          &otpAt,
							Level1AuthTime:    &pwdAt,
							FreshLevel1Method: signinmethods.IDPassword,
							Level2Evidence:    signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
						},
						signingUser.AuthStateGeneration, &otpGen,
						Device{Identifier: "dev-1"}, "127.0.0.1", nil, baseSettings(),
						&RememberedBrowserOptIn{
							SettingsID: 1,
							Policy:     enabledOptInPolicy(),
							Request:    *req,
							OptIn:      optInEvidence,
						},
					)
					require.ErrorIs(t, gotErr, tc.wantErr)
					assert.Nil(t, gotSess)
					assert.Nil(t, removed)
					assert.False(t, gotOptIn.Created)
					db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
					db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
					db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				})

				t.Run("BindUserSessionWithOptIn", func(t *testing.T) {
					t.Parallel()
					db := datamocks.NewDatabase(t)
					tx := new(sql.Tx)
					datamocks.ExpectRunInTransaction(db, tx)
					db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, signingUser.ID).Return(signingUser, nil).Once()
					db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(policySettings, nil).Once()
					if errors.Is(tc.wantErr, signinmethods.ErrFreshProofDisallowed) {
						db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
					}

					mgr := NewManager(db).WithNow(func() time.Time { return now }).WithRegistry(reg)
					otpGen := signingUser.Level2Generation
					bound, gotOptIn, gotErr := mgr.BindUserSessionWithOptIn(
						context.Background(), "sess-optin-policy", client.ID,
						Authentication{
							UserID:            signingUser.ID,
							AuthMethods:       "pwd otp",
							ACRLevel:          record.ACRLevel2Optional,
							AuthTime:          &otpAt,
							Level1AuthTime:    &pwdAt,
							FreshLevel1Method: signinmethods.IDPassword,
							Level2Evidence:    signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
						},
						true, &otpGen, "127.0.0.1",
						&RememberedBrowserOptIn{
							SettingsID: 1,
							Policy:     enabledOptInPolicy(),
							Request:    *req,
							OptIn:      optInEvidence,
						},
					)
					require.ErrorIs(t, gotErr, tc.wantErr)
					assert.Nil(t, bound)
					assert.False(t, gotOptIn.Created)
					db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
					db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
					db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				})
			})
		}
	})
}
