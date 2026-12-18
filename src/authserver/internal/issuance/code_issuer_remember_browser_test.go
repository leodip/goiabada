package issuance

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func markedOptionalCodeFixture(now time.Time) (
	*CreateCodeInput, *record.User, *record.Settings, *record.Client, *record.RememberedBrowser, *record.UserSession,
) {
	const mgmtID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	secret := rememberedbrowser.MintSecret()
	pwdAt := now.Add(-45 * time.Minute) // beyond 30-minute pre-bind cap

	user := &record.User{
		ID:                  123,
		Enabled:             true,
		Subject:             "user-sub-123",
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("sealed-totp"),
		AuthStateGeneration: 5,
		Level2Generation:    3,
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
		ID:                       10,
		ClientIdentifier:         "test-client",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
	entry := &record.RememberedBrowser{
		ID:                  77,
		ManagementID:        mgmtID,
		UserID:              user.ID,
		CreatedAt:           now.Add(-24 * time.Hour),
		ExpiresAt:           now.Add(29 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	session := &record.UserSession{
		ID:                            55,
		SessionIdentifier:             issueSid,
		UserID:                        user.ID,
		Started:                       pwdAt,
		LastAccessed:                  now.Add(-2 * time.Minute),
		AuthTime:                      pwdAt,
		Level1AuthTime:                pwdAt,
		ACRLevel:                      record.ACRLevel2Optional,
		AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
	}

	input := issueCodeInput()
	input.ACRLevel = record.ACRLevel2Optional
	input.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser
	input.AuthenticatedAt = &pwdAt
	input.AuthStateGeneration = user.AuthStateGeneration
	input.RememberedBrowser = &RememberedBrowserIssuanceCheck{
		SettingsID:      settings.ID,
		ClientRowID:     client.ID,
		PresentedSecret: secret,
		EvaluatePolicy: func(time.Time, *record.Settings, *record.Client, *record.User, *record.UserSession, bool) bool {
			return true
		},
	}
	return input, user, settings, client, entry, session
}

// TestIssueAuthCodeTx_MarkedOptionalCodeWithoutLockedCheckFailsClosed pins #1172 decision 8:
// IssueAuthCodeTx must never insert a level2_optional code carrying the remembered_browser marker
// without a locked remembered-browser recheck.
func TestIssueAuthCodeTx_MarkedOptionalCodeWithoutLockedCheckFailsClosed(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	input := issueCodeInput()
	input.ACRLevel = record.ACRLevel2Optional
	input.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser

	datamocks.ExpectRunInTransaction(mockDB, issueTx)

	code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), input)

	require.ErrorIs(t, err, ErrIssuingRememberedBrowserDenied)
	assert.Nil(t, code)
	mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
}

func TestIssueAuthCodeTx_MarkedOptionalCodeLockOrderAndSuccess(t *testing.T) {
	now := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	input, user, settings, client, entry, session := markedOptionalCodeFixture(now)

	mockDB := datamocks.NewDatabase(t)
	var order []string
	note := func(label string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, label) }
	}
	datamocks.ExpectRunInTransaction(mockDB, issueTx, func(edge string) { order = append(order, edge) })
	mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Run(note("user")).Return(user, nil).Once()
	mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Run(note("settings")).Return(settings, nil).Once()
	mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Run(note("client")).Return(client, nil).Once()
	mockDB.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, issueTx, input.RememberedBrowser.PresentedSecret.Digest()).
		Run(note("entry")).Return(entry, nil).Once()
	mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Run(note("session lock")).Return(true, nil).Once()
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, issueTx, issueSid).Run(note("session read")).Return(session, nil).Once()
	var written *record.Code
	mockDB.On("CreateCode", mock.Anything, issueTx, mock.AnythingOfType("*record.Code")).Run(func(args mock.Arguments) {
		order = append(order, "insert")
		written = args.Get(2).(*record.Code)
	}).Return(nil).Once()

	var policyCalledWithNow time.Time
	input.RememberedBrowser.EvaluatePolicy = func(sampled time.Time, s *record.Settings, c *record.Client,
		u *record.User, sess *record.UserSession, entryConfirmed bool) bool {
		policyCalledWithNow = sampled
		assert.Same(t, settings, s)
		assert.Same(t, client, c)
		assert.Same(t, user, u)
		assert.Same(t, session, sess)
		assert.True(t, entryConfirmed)
		return true
	}

	code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)

	require.NoError(t, err)
	require.NotNil(t, code)
	require.NotNil(t, written)
	assert.Equal(t, now, policyCalledWithNow)
	assert.Equal(t, record.ACRLevel2Optional, written.ACRLevel)
	assert.Equal(t, "pwd remembered_browser", written.AuthMethods)
	assert.Equal(t, *input.AuthenticatedAt, written.AuthenticatedAt)
	assert.Equal(t, client.ID, written.ClientID)
	assert.Equal(t, []string{"begin", "user", "settings", "client", "entry", "session lock", "session read", "insert", "commit"}, order)
	mockDB.AssertNotCalled(t, "RecordRememberedBrowserLastUsedAt", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	mockDB.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
	mockDB.AssertNotCalled(t, "GetClientByIDForShare", mock.Anything, mock.Anything, mock.Anything)
}

func TestIssueAuthCodeTx_MarkedOptionalCodeSamplesClockAfterWaits(t *testing.T) {
	// Entry expires at t0+1s; the clock advances to exact expiry during lock waits.
	t0 := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	input, user, settings, client, entry, session := markedOptionalCodeFixture(t0)
	entry.ExpiresAt = t0.Add(time.Second)

	current := t0
	mockDB := datamocks.NewDatabase(t)
	stub := datamocks.ExpectRunInTransaction(mockDB, issueTx)
	mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
	mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
	mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(client, nil).Once()
	mockDB.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, issueTx, input.RememberedBrowser.PresentedSecret.Digest()).
		Return(entry, nil).Once()
	mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Run(func(mock.Arguments) {
		// Advance clock past wait to exact expiry instant (equality is expired).
		current = entry.ExpiresAt
	}).Return(true, nil).Once()
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, issueTx, issueSid).Return(session, nil).Once()

	code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return current }).IssueAuthCodeTx(context.Background(), input)

	require.ErrorIs(t, err, ErrIssuingRememberedBrowserDenied)
	require.ErrorIs(t, stub.BodyErr, ErrIssuingRememberedBrowserDenied)
	assert.Nil(t, code)
	mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
}

func TestIssueAuthCodeTx_MarkedOptionalCodeRefusals(t *testing.T) {
	now := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)

	t.Run("client deleted under lock returns ErrIssuingClientGone", func(t *testing.T) {
		input, user, settings, client, _, _ := markedOptionalCodeFixture(now)
		mockDB := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
		mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
		mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(nil, nil).Once()

		code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
		require.ErrorIs(t, err, ErrIssuingClientGone)
		assert.Nil(t, code)
		mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("client renamed under lock returns ErrIssuingClientGone", func(t *testing.T) {
		input, user, settings, client, _, _ := markedOptionalCodeFixture(now)
		renamed := *client
		renamed.ClientIdentifier = "renamed-client"
		mockDB := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
		mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
		mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(&renamed, nil).Once()

		code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
		require.ErrorIs(t, err, ErrIssuingClientGone)
		assert.Nil(t, code)
		mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("session gone returns ErrIssuingSessionGone", func(t *testing.T) {
		input, user, settings, client, entry, _ := markedOptionalCodeFixture(now)
		mockDB := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
		mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
		mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(client, nil).Once()
		mockDB.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, issueTx, input.RememberedBrowser.PresentedSecret.Digest()).Return(entry, nil).Once()
		mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(false, nil).Once()

		code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
		require.ErrorIs(t, err, ErrIssuingSessionGone)
		assert.Nil(t, code)
		mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("user disabled under lock returns ErrIssuingUserDisabled", func(t *testing.T) {
		input, user, settings, client, entry, session := markedOptionalCodeFixture(now)
		user.Enabled = false
		mockDB := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
		mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
		mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(client, nil).Once()
		mockDB.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, issueTx, input.RememberedBrowser.PresentedSecret.Digest()).Return(entry, nil).Once()
		mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Once()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, issueTx, issueSid).Return(session, nil).Once()

		code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
		require.ErrorIs(t, err, ErrIssuingUserDisabled)
		assert.Nil(t, code)
		mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("invalid session or moved auth_state_generation returns ErrIssuingSessionInvalid", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*record.User, *record.UserSession)
		}{
			{"foreign session owner", func(_ *record.User, s *record.UserSession) { s.UserID = 999 }},
			{"expired session", func(_ *record.User, s *record.UserSession) { s.LastAccessed = now.Add(-2 * time.Hour) }},
			{"moved auth_state_generation", func(u *record.User, _ *record.UserSession) { u.AuthStateGeneration++ }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				input, user, settings, client, entry, session := markedOptionalCodeFixture(now)
				tc.mutate(user, session)
				mockDB := datamocks.NewDatabase(t)
				datamocks.ExpectRunInTransaction(mockDB, issueTx)
				mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
				mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
				mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(client, nil).Once()
				mockDB.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, issueTx, input.RememberedBrowser.PresentedSecret.Digest()).Return(entry, nil).Once()
				mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Once()
				mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, issueTx, issueSid).Return(session, nil).Once()

				code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
				require.ErrorIs(t, err, ErrIssuingSessionInvalid)
				assert.Nil(t, code)
				mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("ConfirmSkipReuseTx or EvaluatePolicy denial returns ErrIssuingRememberedBrowserDenied", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*CreateCodeInput, *record.User, *record.Settings, *record.Client, **record.RememberedBrowser, *record.UserSession)
		}{
			{"deployment disabled", func(_ *CreateCodeInput, _ *record.User, s *record.Settings, _ *record.Client, _ **record.RememberedBrowser, _ *record.UserSession) {
				s.RememberBrowserEnabled = false
			}},
			{"client disallowed", func(_ *CreateCodeInput, _ *record.User, _ *record.Settings, c *record.Client, _ **record.RememberedBrowser, _ *record.UserSession) {
				c.AllowRememberedBrowser = false
			}},
			{"entry revoked", func(_ *CreateCodeInput, _ *record.User, _ *record.Settings, _ *record.Client, e **record.RememberedBrowser, _ *record.UserSession) {
				*e = nil
			}},
			{"mismatched management ID association", func(_ *CreateCodeInput, _ *record.User, _ *record.Settings, _ *record.Client, _ **record.RememberedBrowser, s *record.UserSession) {
				s.RememberedBrowserManagementID = sql.NullString{String: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Valid: true}
			}},
			{"authenticator locked out", func(_ *CreateCodeInput, u *record.User, _ *record.Settings, _ *record.Client, _ **record.RememberedBrowser, _ *record.UserSession) {
				u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
			}},
			{"OTP config generation moved", func(_ *CreateCodeInput, u *record.User, _ *record.Settings, _ *record.Client, _ **record.RememberedBrowser, _ *record.UserSession) {
				u.Level2Generation++
			}},
			{"EvaluatePolicy denies stale adoption or mismatched bound skip", func(in *CreateCodeInput, _ *record.User, _ *record.Settings, _ *record.Client, _ **record.RememberedBrowser, _ *record.UserSession) {
				in.RememberedBrowser.EvaluatePolicy = func(time.Time, *record.Settings, *record.Client, *record.User, *record.UserSession, bool) bool {
					return false
				}
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				input, user, settings, client, entry, session := markedOptionalCodeFixture(now)
				tc.mutate(input, user, settings, client, &entry, session)
				mockDB := datamocks.NewDatabase(t)
				datamocks.ExpectRunInTransaction(mockDB, issueTx)
				mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
				mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
				mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(client, nil).Once()
				mockDB.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, issueTx, input.RememberedBrowser.PresentedSecret.Digest()).Return(entry, nil).Once()
				mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Once()
				mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, issueTx, issueSid).Return(session, nil).Once()

				code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
				require.ErrorIs(t, err, ErrIssuingRememberedBrowserDenied)
				assert.Nil(t, code)
				mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("non-canonical methods with remembered_browser fail closed without locking", func(t *testing.T) {
		for _, methods := range []string{
			"remembered_browser pwd",
			"pwd remembered_browser remembered_browser",
			"pwd otp remembered_browser",
			"pwd  remembered_browser",
			"pwd\tremembered_browser",
			" pwd remembered_browser",
			"pwd remembered_browser ",
			"remembered_browser",
		} {
			t.Run(methods, func(t *testing.T) {
				input, _, _, _, _, _ := markedOptionalCodeFixture(now)
				input.AuthMethods = methods
				mockDB := datamocks.NewDatabase(t)
				datamocks.ExpectRunInTransaction(mockDB, issueTx)

				code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
				require.ErrorIs(t, err, ErrIssuingRememberedBrowserDenied)
				assert.Nil(t, code)
				mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("level 1 projection with pwd remembered_browser uses ordinary path with no entry check", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		input := issueCodeInput()
		input.ACRLevel = record.ACRLevel1
		input.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser

		datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Once()
		mockDB.On("GetClientByClientIdentifier", mock.Anything, issueTx, "test-client").
			Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
		mockDB.On("GetClientByIDForShare", mock.Anything, issueTx, int64(1)).
			Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
		mockDB.On("CreateCode", mock.Anything, issueTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()

		code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), input)
		require.NoError(t, err)
		require.NotNil(t, code)
		assert.Equal(t, record.ACRLevel1, code.ACRLevel)
		assert.Equal(t, "pwd remembered_browser", code.AuthMethods)
		mockDB.AssertNotCalled(t, "GetRememberedBrowserBySecretHashForUpdate", mock.Anything, mock.Anything, mock.Anything)
		mockDB.AssertNotCalled(t, "GetSettingsByIDForShare", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("deadlock retry resets transient code and returns committing attempt", func(t *testing.T) {
		input, user, settings, client, entry, session := markedOptionalCodeFixture(now)
		mockDB := datamocks.NewDatabase(t)
		attempt := 0
		mockDB.On("RunInTransaction", mock.Anything, mock.Anything).Return(func(ctx context.Context, fn func(*sql.Tx) error) error {
			attempt++
			if err := fn(issueTx); err != nil {
				return err
			}
			// Simulate commit deadlock on attempt 1, then succeed on attempt 2.
			if attempt == 1 {
				attempt++
				return fn(issueTx)
			}
			return nil
		}).Once()
		mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Twice()
		mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Twice()
		mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(client, nil).Twice()
		mockDB.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, issueTx, input.RememberedBrowser.PresentedSecret.Digest()).Return(entry, nil).Twice()
		mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Twice()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, issueTx, issueSid).Return(session, nil).Twice()
		var minted []string
		mockDB.On("CreateCode", mock.Anything, issueTx, mock.AnythingOfType("*record.Code")).Run(func(args mock.Arguments) {
			minted = append(minted, args.Get(2).(*record.Code).Code)
		}).Return(nil).Twice()

		code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
		require.NoError(t, err)
		require.Len(t, minted, 2)
		assert.Equal(t, minted[1], code.Code)
	})

	t.Run("locked settings policy change returns ErrFreshProofDisallowed or ErrUnusablePolicy with zero writes", func(t *testing.T) {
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
		reg, err := signinmethods.NewRegistryWithDefaults(
			signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{signinmethods.IDOTP}},
			pwd, otp, passkey,
		)
		require.NoError(t, err)

		for _, tc := range []struct {
			name    string
			level1  string
			wantErr error
		}{
			{"level 1 switched to passkey returns ErrFreshProofDisallowed", `["passkey"]`, signinmethods.ErrFreshProofDisallowed},
			{"level 1 empty returns ErrUnusablePolicy", `[]`, signinmethods.ErrUnusablePolicy},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input, user, settings, client, _, _ := markedOptionalCodeFixture(now)
				settings.SignInMethodsLevel1 = tc.level1
				input.RememberedBrowser.FreshLevel1Method = signinmethods.IDPassword

				mockDB := datamocks.NewDatabase(t)
				datamocks.ExpectRunInTransaction(mockDB, issueTx)
				mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, user.ID).Return(user, nil).Once()
				mockDB.On("GetSettingsByIDForShare", mock.Anything, issueTx, settings.ID).Return(settings, nil).Once()
				mockDB.On("GetClientByIDForPolicyShare", mock.Anything, issueTx, client.ID).Return(client, nil).Once()

				code, gotErr := NewCodeIssuer(mockDB).WithRegistry(reg).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
				require.ErrorIs(t, gotErr, tc.wantErr)
				assert.Nil(t, code)
				mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("database fault propagates rather than becoming refusal", func(t *testing.T) {
		input, _, _, _, _, _ := markedOptionalCodeFixture(now)
		boom := errors.New("connection lost")
		mockDB := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("GetUserByIDForUpdate", mock.Anything, issueTx, input.UserID).Return(nil, boom).Once()

		code, err := NewCodeIssuer(mockDB).WithNow(func() time.Time { return now }).IssueAuthCodeTx(context.Background(), input)
		require.ErrorIs(t, err, boom)
		assert.Nil(t, code)
	})
}
