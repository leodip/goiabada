package authflow

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type fakeOTPSubmissionBrowser struct {
	rotated        bool
	failureRecords int
}

func (b *fakeOTPSubmissionBrowser) SaveAuthContext(*ceremony.AuthContext) error {
	return nil
}

func (b *fakeOTPSubmissionBrowser) SaveAuthContextIfExpected(ceremony.RememberBrowserExpectation, *ceremony.AuthContext) error {
	return nil
}

func (b *fakeOTPSubmissionBrowser) ClearAuthContext(string) error {
	return nil
}

func (b *fakeOTPSubmissionBrowser) RegenerateSession(string, int64) error {
	b.rotated = true
	return nil
}

func (b *fakeOTPSubmissionBrowser) RecordCredentialFailure() {
	b.failureRecords++
}

type fakeSessionValidity struct {
	valid bool
}

func (s fakeSessionValidity) HasValidUserSession(*record.UserSession, int, int, *int64) bool {
	return s.valid
}

// OTPSubmission.Run checks level 1 proof once before calling readSubmission, so submitted
// credential fields are never read or dispatched when proof fails, the account is disabled, or the
// user lookup fails (#945 decision 1).
func TestOTPSubmission_ChecksProofBeforeReadingSubmission(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	recentPwd := now.Add(-5 * time.Minute)
	expiredPwd := now.Add(-30*time.Minute - time.Second)
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}

	cases := []struct {
		name                string
		level1AuthCompleted bool
		passwordVerifiedAt  *time.Time
		sessionID           string
		sessionValid        bool
		setupDB             func(db *datamocks.Database)
		wantAnswer          OTPAnswer
		wantErr             bool
	}{
		{
			name:                "session-backed, session identifier absent",
			level1AuthCompleted: false,
			sessionID:           "",
			setupDB:             func(*datamocks.Database) {},
			wantAnswer:          OTPRestarted,
		},
		{
			name:                "session-backed, session row gone",
			level1AuthCompleted: false,
			sessionID:           "sid-1",
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").
					Return(nil, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "session-backed, session foreign",
			level1AuthCompleted: false,
			sessionID:           "sid-1",
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").
					Return(&record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: 999}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "session-backed, session expired",
			level1AuthCompleted: false,
			sessionID:           "sid-1",
			sessionValid:        false,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").
					Return(&record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: 7}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, generation moved",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &recentPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: true, AuthStateGeneration: 4}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, password cap expired",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &expiredPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: true, AuthStateGeneration: 3}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, password time missing",
			level1AuthCompleted: true,
			passwordVerifiedAt:  nil,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: true, AuthStateGeneration: 3}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, account disabled",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &recentPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: false, AuthStateGeneration: 3}, nil).Once()
				db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "app-client", Enabled: true}, nil).Once()
			},
			wantAnswer: OTPClientError,
		},
		{
			name:                "password-backed, user missing",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &recentPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(nil, nil).Once()
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			tc.setupDB(db)
			browser := &fakeOTPSubmissionBrowser{}
			auditLogger := &fakeAuditLogger{}
			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: "ceremony-1",
				ClientID:   "app-client",
			})
			ac.AuthState = ceremony.AuthStateLevel2OTP
			ac.UserID = 7
			ac.Level1AuthCompleted = tc.level1AuthCompleted
			ac.Level1VerifiedAt = tc.passwordVerifiedAt
			ac.AuthStateGeneration = 3

			readCalls := 0
			readSubmission := func() OTPFormSubmission {
				readCalls++
				return OTPFormSubmission{Kind: OTPFormCode, Code: "123456"}
			}

			op := NewOTPSubmission(db, &fakePasswordSubmissionDatabase{}, fakeSessionValidity{valid: tc.sessionValid}, auditLogger, nil, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
				WithNow(func() time.Time { return now })
			res, err := op.Run(context.Background(), browser, settings, ac, tc.sessionID, readSubmission)

			assert.Zero(t, readCalls, "readSubmission must not be called when proof does not stand")
			assert.False(t, browser.rotated)
			assert.Zero(t, browser.failureRecords)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.wantAnswer, res.Answer)
			}
			db.AssertExpectations(t)
		})
	}
}

// When proof stands, OTPSubmission.Run calls readSubmission once and dispatches to the selected
// form arm.
func TestOTPSubmission_ReadsSubmissionOnceWhenProofStands(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	recentPwd := now.Add(-5 * time.Minute)
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}

	for _, tc := range []struct {
		name       string
		submission OTPFormSubmission
		wantAnswer OTPAnswer
	}{
		{
			name:       "code form",
			submission: OTPFormSubmission{Kind: OTPFormCode, Code: ""},
			wantAnswer: OTPCodeMissing,
		},
		{
			name:       "recovery-code form",
			submission: OTPFormSubmission{Kind: OTPFormRecoveryCode, Code: ""},
			wantAnswer: OTPRecoveryCodeMissing,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
				Return(&record.User{ID: 7, Enabled: true, OTPEnabled: true, AuthStateGeneration: 3}, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "app-client", Enabled: true}, nil).Once()

			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: "ceremony-1",
				ClientID:   "app-client",
			})
			ac.AuthState = ceremony.AuthStateLevel2OTP
			ac.UserID = 7
			ac.AuthMethods = "pwd"
			ac.Level1AuthCompleted = true
			ac.Level1VerifiedAt = &recentPwd
			ac.AuthStateGeneration = 3

			readCalls := 0
			readSubmission := func() OTPFormSubmission {
				readCalls++
				return tc.submission
			}

			op := NewOTPSubmission(db, &fakePasswordSubmissionDatabase{}, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, nil, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
				WithNow(func() time.Time { return now })
			res, err := op.Run(context.Background(), &fakeOTPSubmissionBrowser{}, settings, ac, "", readSubmission)

			require.NoError(t, err)
			assert.Equal(t, 1, readCalls, "readSubmission must be called exactly once when proof stands")
			assert.Equal(t, tc.wantAnswer, res.Answer)
			db.AssertExpectations(t)
		})
	}
}

// Against a stored authenticator, a code from the next step gets the same answer, the same rate
// charge and the same consecutive-failure count as another wrong code, and differs only in the
// audit record's reason (#950 decision 1). When that refusal reaches the consecutive-failure limit,
// it disables the authenticator, writes otp_authenticator_disabled after auth_failed_otp, and
// reports the lockout notice for the row the disabling write held. During setup (enrolment), the
// clock-ahead answer stays, with nothing charged and nothing counted.
func TestOTPSubmission_NextStepCodeAgainstStoredAuthenticatorMatchesWrongCode(t *testing.T) {
	// Pinned seed and instant (same as otp's verifier table and otpcredential's tests): 20 seconds
	// into a step, where no step within eight either side produces the same code for this seed, so
	// step+1 is guaranteed ClockAhead and step+2 is guaranteed NoMatch.
	const seed = "JBSWY3DPEHPK3PXP"
	now := time.Unix(1700000000, 0).UTC()
	recentPwd := now.Add(-5 * time.Minute)
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}
	cipher, err := encryption.NewDataCipher([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	encryptedSeed, err := cipher.Encrypt(seed)
	require.NoError(t, err)

	nextStepCode := otptest.Code(t, seed, now.Add(otp.StepSeconds*time.Second))
	plainWrongCode := otptest.Code(t, seed, now.Add(2*otp.StepSeconds*time.Second))

	for _, tc := range []struct {
		name      string
		code      string
		wantAudit auditEntry
	}{
		{
			name: "a code from the next step",
			code: nextStepCode,
			wantAudit: auditEntry{
				event: audit.EventAuthFailedOTP,
				details: map[string]interface{}{
					"user_id": int64(7),
					"reason":  audit.AuthFailedOTPClockAhead,
				},
			},
		},
		{
			name: "another wrong code",
			code: plainWrongCode,
			wantAudit: auditEntry{
				event: audit.EventAuthFailedOTP,
				details: map[string]interface{}{
					"user_id": int64(7),
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			countTx := &sql.Tx{}
			db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
				Return(&record.User{
					ID:                  7,
					Enabled:             true,
					OTPEnabled:          true,
					OTPSecretEncrypted:  encryptedSeed,
					Level2Generation:    4,
					AuthStateGeneration: 3,
				}, nil).Once()
			datamocks.ExpectRunInTransaction(db, countTx)
			db.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, int64(7), int64(4)).
				Return(false, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "app-client", Enabled: true}, nil).Once()

			browser := &fakeOTPSubmissionBrowser{}
			auditLogger := &fakeAuditLogger{}
			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: "ceremony-1",
				ClientID:   "app-client",
			})
			ac.AuthState = ceremony.AuthStateLevel2OTP
			ac.UserID = 7
			ac.AuthMethods = "pwd"
			ac.Level1AuthCompleted = true
			ac.Level1VerifiedAt = &recentPwd
			ac.AuthStateGeneration = 3

			op := NewOTPSubmission(db, &fakePasswordSubmissionDatabase{}, fakeSessionValidity{valid: true}, auditLogger, cipher, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
				WithNow(func() time.Time { return now })
			res, err := op.Run(context.Background(), browser, settings, ac, "", func() OTPFormSubmission {
				return OTPFormSubmission{Kind: OTPFormCode, Code: tc.code}
			})

			require.NoError(t, err)
			assert.Equal(t, OTPRefused, res.Answer)
			assert.Equal(t, OTPNoNotice, res.Notice)
			assert.Nil(t, res.NoticeTo)
			assert.Equal(t, 1, browser.failureRecords, "must spend one failure from the otp budget")
			assert.False(t, browser.rotated)
			assert.Equal(t, []auditEntry{tc.wantAudit}, auditLogger.entries)
			db.AssertNotCalled(t, "TryConsumeEnrolledUserOTPStep",
				mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			db.AssertExpectations(t)
		})
	}

	t.Run("a next-step code that reaches the failure limit disables the authenticator and reports the notice", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		countTx := &sql.Tx{}
		lockedUser := &record.User{
			ID:                     7,
			Email:                  "locked@example.com",
			EmailVerified:          true,
			Enabled:                true,
			OTPEnabled:             true,
			Level2Generation:       4,
			OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit,
		}
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
			Return(&record.User{
				ID:                  7,
				Enabled:             true,
				OTPEnabled:          true,
				OTPSecretEncrypted:  encryptedSeed,
				Level2Generation:    4,
				AuthStateGeneration: 3,
			}, nil).Once()
		datamocks.ExpectRunInTransaction(db, countTx)
		db.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, int64(7), int64(4)).
			Return(true, nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, countTx, int64(7)).
			Return(lockedUser, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-client").
			Return(&record.Client{ID: 10, ClientIdentifier: "app-client", Enabled: true}, nil).Once()

		browser := &fakeOTPSubmissionBrowser{}
		auditLogger := &fakeAuditLogger{}
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: "ceremony-1",
			ClientID:   "app-client",
		})
		ac.AuthState = ceremony.AuthStateLevel2OTP
		ac.UserID = 7
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = true
		ac.Level1VerifiedAt = &recentPwd
		ac.AuthStateGeneration = 3

		op := NewOTPSubmission(db, &fakePasswordSubmissionDatabase{}, fakeSessionValidity{valid: true}, auditLogger, cipher, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
			WithNow(func() time.Time { return now })
		res, err := op.Run(context.Background(), browser, settings, ac, "", func() OTPFormSubmission {
			return OTPFormSubmission{Kind: OTPFormCode, Code: nextStepCode}
		})

		require.NoError(t, err)
		assert.Equal(t, OTPRefused, res.Answer)
		assert.Equal(t, OTPNoticeAuthenticatorLockedOut, res.Notice)
		assert.Equal(t, lockedUser, res.NoticeTo)
		assert.Equal(t, 1, browser.failureRecords)
		assert.Equal(t, []auditEntry{
			{
				event: audit.EventAuthFailedOTP,
				details: map[string]interface{}{
					"user_id": int64(7),
					"reason":  audit.AuthFailedOTPClockAhead,
				},
			},
			{
				event: audit.EventOTPAuthenticatorDisabled,
				details: map[string]interface{}{
					"user_id": int64(7),
				},
			},
		}, auditLogger.entries)
		db.AssertExpectations(t)
	})

	t.Run("on the setup form during sign-in, a next-step code keeps the clock answer and spends nothing", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
			Return(&record.User{
				ID:                  7,
				Enabled:             true,
				OTPEnabled:          false,
				Level2Generation:    4,
				AuthStateGeneration: 3,
			}, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-client").
			Return(&record.Client{ID: 10, ClientIdentifier: "app-client", Enabled: true}, nil).Once()

		browser := &fakeOTPSubmissionBrowser{}
		auditLogger := &fakeAuditLogger{}
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: "ceremony-1",
			ClientID:   "app-client",
		})
		ac.AuthState = ceremony.AuthStateLevel2OTP
		ac.UserID = 7
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = true
		ac.Level1VerifiedAt = &recentPwd
		ac.AuthStateGeneration = 3
		ac.OTPKeyURL = "otpauth://totp/Goiabada:user@example.com?secret=" + seed + "&issuer=Goiabada"

		op := NewOTPSubmission(db, &fakePasswordSubmissionDatabase{}, fakeSessionValidity{valid: true}, auditLogger, cipher, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
			WithNow(func() time.Time { return now })
		res, err := op.Run(context.Background(), browser, settings, ac, "", func() OTPFormSubmission {
			return OTPFormSubmission{Kind: OTPFormCode, Code: nextStepCode}
		})

		require.NoError(t, err)
		assert.Equal(t, OTPClockAhead, res.Answer)
		assert.Equal(t, OTPNoNotice, res.Notice)
		assert.Zero(t, browser.failureRecords, "setup must spend no failure budget")
		assert.Equal(t, []auditEntry{
			{
				event: audit.EventAuthFailedOTP,
				details: map[string]interface{}{
					"user_id": int64(7),
					"reason":  audit.AuthFailedOTPClockAhead,
				},
			},
		}, auditLogger.entries)
		db.AssertNotCalled(t, "TryConsumeUserOTPStep", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "IncrementUserOTPConsecutiveFailures",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})
}

func TestOTP_ActivePolicyDisallowedRestartsWithoutReadingOrEnrolling(t *testing.T) {
	reg, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
			Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, Step: signinmethods.Step{State: "level1_password", Path: "/auth/pwd"}},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDOTP, FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"otp"}},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDRecoveryCode, FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"recovery_code"}},
			Flow:     signinmethods.Flow{FallbackOf: signinmethods.IDOTP},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "security_key", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level2,
				Held:          func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
				Step:          signinmethods.Step{State: "level2_key", Path: "/auth/key"},
				SetupStep:     signinmethods.Step{State: "level2_key", Path: "/auth/key"},
			},
		},
	)
	require.NoError(t, err)

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	recentPwd := now.Add(-5 * time.Minute)
	keyOnlySettings := &record.Settings{
		SignInMethodsLevel1: `["pwd"]`,
		SignInMethodsLevel2: `["security_key"]`,
	}

	t.Run("another accepted credential became available before setup", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 7, Enabled: true, PhoneNumberVerified: true}
		db.On("GetUserByID", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(&record.Client{DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "cer-otp-p", ClientID: "app"})
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, recentPwd)
		ac.AuthState = ceremony.AuthStateLevel2OTP
		op := NewOTPPrompt(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, nil,
			rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).WithRegistry(reg).WithNow(func() time.Time { return now })
		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp","security_key"]`}
		res, err := op.Run(t.Context(), &fakeOTPSubmissionBrowser{}, settings, ac, "", false)
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Empty(t, ac.OTPKeyURL)
	})

	t.Run("OTPPrompt restarts when otp is excluded from active level 2 policy", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
			Return(&record.User{ID: 7, Enabled: true, OTPEnabled: false, AuthStateGeneration: 3}, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "cer-otp-p", ClientID: "app"})
		ac.AuthState = ceremony.AuthStateLevel2OTP
		ac.UserID = 7
		ac.AuthMethods = "pwd"
		ac.FreshLevel1Method = signinmethods.IDPassword
		ac.Level1AuthCompleted = true
		ac.Level1VerifiedAt = &recentPwd
		ac.AuthStateGeneration = 3

		browser := &fakeOTPSubmissionBrowser{}
		op := NewOTPPrompt(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, nil,
			rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, keyOnlySettings, ac, "", false)
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Empty(t, ac.OTPKeyURL, "must not generate an enrollment key when otp is disallowed")
		db.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
	})

	for _, kind := range []struct {
		name string
		form OTPFormKind
		key  string
	}{
		{"code submission", OTPFormCode, ""},
		{"setup submission", OTPFormCode, "otpauth://totp/Goiabada:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Goiabada"},
		{"recovery-code submission", OTPFormRecoveryCode, ""},
	} {
		t.Run("OTPSubmission "+kind.name+" restarts before reading submission when otp is disallowed", func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
				Return(&record.User{ID: 7, Enabled: true, OTPEnabled: kind.key == "", AuthStateGeneration: 3}, nil).Once()

			ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "cer-otp-s", ClientID: "app"})
			ac.AuthState = ceremony.AuthStateLevel2OTP
			ac.UserID = 7
			ac.AuthMethods = "pwd"
			ac.FreshLevel1Method = signinmethods.IDPassword
			ac.Level1AuthCompleted = true
			ac.Level1VerifiedAt = &recentPwd
			ac.AuthStateGeneration = 3
			ac.OTPKeyURL = kind.key

			readCalls := 0
			browser := &fakeOTPSubmissionBrowser{}
			op := NewOTPSubmission(db, &fakePasswordSubmissionDatabase{}, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, nil,
				rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
				WithRegistry(reg).WithNow(func() time.Time { return now })

			res, err := op.Run(context.Background(), browser, keyOnlySettings, ac, "", func() OTPFormSubmission {
				readCalls++
				return OTPFormSubmission{Kind: kind.form, Code: "123456"}
			})
			require.NoError(t, err)
			assert.Equal(t, OTPRestarted, res.Answer)
			assert.Equal(t, "/auth/level1", res.NextStep)
			assert.Zero(t, readCalls, "must not read submitted credentials when otp is disallowed")
			assert.Zero(t, browser.failureRecords)
			assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		})
	}
}
