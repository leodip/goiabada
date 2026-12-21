package authflow

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func activePolicyMultiMethodRegistry(t *testing.T) *signinmethods.Registry {
	t.Helper()
	reg, err := signinmethods.NewRegistryWithDefaults(
		signinmethods.LevelPolicy{
			Level1: []string{signinmethods.IDPassword},
			Level2: []string{signinmethods.IDOTP},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDPassword,
				FactorKinds: signinmethods.FactorKnowledge,
				AMRValues:   []string{"pwd"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
				Step:               signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:                    "passkey",
				FactorKinds:           signinmethods.FactorPossession | signinmethods.FactorInherence,
				StandaloneMultiFactor: true,
				AMRValues:             []string{"hwk"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.Username == "has-passkey" },
				Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDOTP,
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"otp"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDRecoveryCode,
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"recovery_code"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				AccountFallback:    true,
				RequiresEnrollment: true,
				Step:               signinmethods.Step{State: "level2_recovery_code", Path: "/auth/recovery-code"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "security_key",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"hwk"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.EmailVerified },
				Step:               signinmethods.Step{State: "level2_key", Path: "/auth/key"},
				SetupStep:          signinmethods.Step{State: "level2_key_setup", Path: "/auth/key/setup"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "email_code",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"otp"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1 | signinmethods.Level2,
				RequiresEnrollment: false,
				Held:               func(u *record.User) bool { return u != nil && u.Email != "" },
				Needs:              signinmethods.Needs{EmailDelivery: true, EmailAddress: true},
				Step:               signinmethods.Step{State: "level_email", Path: "/auth/email"},
			},
		},
	)
	require.NoError(t, err)
	return reg
}

type activePolicyBrowserStub struct {
	saves   []*ceremony.AuthContext
	cleared []string
}

func (b *activePolicyBrowserStub) SaveAuthContext(ac *ceremony.AuthContext) error {
	copyAC := *ac
	b.saves = append(b.saves, &copyAC)
	return nil
}

func (b *activePolicyBrowserStub) SaveAuthContextIfExpected(_ ceremony.RememberBrowserExpectation, ac *ceremony.AuthContext) error {
	return b.SaveAuthContext(ac)
}

func (b *activePolicyBrowserStub) ClearAuthContext(id string) error {
	b.cleared = append(b.cleared, id)
	return nil
}

func (b *activePolicyBrowserStub) AddAuthContext(ac *ceremony.AuthContext) error {
	return b.SaveAuthContext(ac)
}

func (b *activePolicyBrowserStub) ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool) {
	return rememberedbrowser.Secret{}, false
}

type activePolicySilentSessionsStub struct {
	valid       bool
	bumped      int
	reuseCalled int
	reuseErr    error
}

func (s *activePolicySilentSessionsStub) HasValidUserSession(*record.UserSession, int, int, *int64) bool {
	return s.valid
}

func (s *activePolicySilentSessionsStub) BumpUserSession(context.Context, string, int64, string, record.ACRLevel, string) (*record.UserSession, error) {
	s.bumped++
	return &record.UserSession{ID: 1}, nil
}

func (s *activePolicySilentSessionsStub) BindUserSessionWithReuse(context.Context, string, int64, usersession.Authentication, string, *usersession.RememberedBrowserReuse) (*record.UserSession, error) {
	s.reuseCalled++
	if s.reuseErr != nil {
		return nil, s.reuseErr
	}
	return &record.UserSession{ID: 1}, nil
}

type activePolicyCodeIssuerStub struct {
	called int
	err    error
}

func (s *activePolicyCodeIssuerStub) IssueAuthCodeTx(context.Context, *issuance.CreateCodeInput) (*record.Code, error) {
	s.called++
	if s.err != nil {
		return nil, s.err
	}
	return &record.Code{ID: 1, Code: "code-1"}, nil
}

type activePolicyBindErrSessionsStub struct {
	spyCompletionSessions
	bindErr error
}

func (s *activePolicyBindErrSessionsStub) BindUserSession(context.Context, string, int64, usersession.Authentication, bool, *int64, string) (*record.UserSession, error) {
	s.bindCalled = true
	if s.bindErr != nil {
		return nil, s.bindErr
	}
	return s.boundSession, nil
}

type activePolicyImplicitIssuerStub struct {
	called int
}

func (s *activePolicyImplicitIssuerStub) IssueImplicitTx(context.Context, *record.Settings, *issuance.ImplicitGrantInput, bool, bool) (*issuance.ImplicitGrantResponse, error) {
	s.called++
	return &issuance.ImplicitGrantResponse{AccessToken: "at", IDToken: "idt"}, nil
}

type activePolicyTokenMetricsStub struct{}

func (activePolicyTokenMetricsStub) Issued(oidc.GrantType) {}

func TestActivePolicy_Level2SelectionUsesActiveSettingsAndRefusesUnusable(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	reg := activePolicyMultiMethodRegistry(t)
	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

	t.Run("selects active policy level 2 method in settings order rather than registry default", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 7, Enabled: true, OTPEnabled: true, EmailVerified: true, AuthStateGeneration: 1, Level2Generation: 2}
		client := &record.Client{ID: 1, ClientIdentifier: "app", DefaultACRLevel: record.ACRLevel2Mandatory}
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c1", ClientID: "app"})
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-time.Minute))
		ac.AuthState = ceremony.AuthStateRequiresLevel2

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["security_key","otp"]`,
		}
		browser := &activePolicyBrowserStub{}
		op := NewLevel2Selection(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, settings, ac, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/key", res.NextStep)
		assert.Equal(t, ceremony.AuthState("level2_key"), ac.AuthState)
	})

	for _, tc := range []struct {
		name         string
		otp, key     bool
		target       record.ACRLevel
		from         ceremony.AuthState
		choice, want string
	}{
		{"pick before enrollment", false, false, record.ACRLevel2Mandatory, ceremony.AuthStateRequiresLevel2, "", "picker"},
		{"choose setup", false, false, record.ACRLevel2Mandatory, ceremony.AuthStateRequiresLevel2, "security_key", "/auth/key/setup"},
		{"change setup", false, false, record.ACRLevel2Mandatory, ceremony.AuthStateLevel2OTP, "security_key", "/auth/key/setup"},
		{"switch held method", true, true, record.ACRLevel2Optional, ceremony.AuthStateLevel2OTP, "security_key", "/auth/key"},
		{"choose already-active method", true, true, record.ACRLevel2Optional, ceremony.AuthStateLevel2OTP, signinmethods.IDOTP, ""},
		{"no setup when holding another method", true, false, record.ACRLevel2Mandatory, ceremony.AuthStateLevel2OTP, "security_key", ""},
		{"no optional setup", false, false, record.ACRLevel2Optional, ceremony.AuthStateRequiresLevel2, "security_key", ""},
		{"recovery for key alone", false, true, record.ACRLevel2Mandatory, "level2_key", "recovery_code", "/auth/recovery-code"},
		{"no remaining codes", true, false, record.ACRLevel2Optional, ceremony.AuthStateLevel2OTP, "recovery_code", ""},
		{"no recovery during setup", false, false, record.ACRLevel2Mandatory, ceremony.AuthStateLevel2OTP, "recovery_code", ""},
		{"return to key", true, true, record.ACRLevel2Optional, ceremony.AuthStateLevel2RecoveryCode, "security_key", "/auth/key"},
		{"unknown choice", true, true, record.ACRLevel2Mandatory, ceremony.AuthStateLevel2OTP, "unknown", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			user := &record.User{ID: 7, Enabled: true, OTPEnabled: tc.otp, EmailVerified: tc.key}
			client := &record.Client{ID: 1, ClientIdentifier: "app", DefaultACRLevel: tc.target}
			db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
			req := ceremony.Request{CeremonyID: "c1", ClientID: "app"}
			if tc.from == ceremony.AuthStateLevel2OTP {
				req.RememberBrowserMaxDays = 30
			}
			ac := ceremony.NewAuthContext(req)
			ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-time.Minute))
			ac.AuthState = tc.from
			if tc.from == ceremony.AuthStateLevel2OTP {
				ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-1", DisplayedDays: 14}
			}
			if tc.choice == "recovery_code" && (tc.key || tc.otp) {
				count := 0
				if tc.want != "" {
					count = 1
				}
				db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(count, nil).Once()
			}
			if tc.from == ceremony.AuthStateLevel2OTP && !tc.otp {
				ac.OTPKeyURL = "pending"
			}
			settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["security_key","otp"]`}
			browser := &activePolicyBrowserStub{}
			op := NewLevel2Selection(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).WithRegistry(reg).WithNow(func() time.Time { return now })
			var read func() string
			if tc.choice != "" {
				read = func() string { return tc.choice }
			}
			res, err := op.Select(t.Context(), browser, settings, ac, "", read)
			require.NoError(t, err)
			require.NoError(t, res.SaveErr)
			assert.Empty(t, ac.FreshLevel2Method)
			assert.Equal(t, tc.want == "", res.Refused)
			switch tc.want {
			case "", "picker":
				assert.Empty(t, browser.saves)
				assert.Equal(t, tc.from, ac.AuthState)
				assert.Empty(t, res.NextStep)
				if tc.from == ceremony.AuthStateLevel2OTP {
					assert.NotNil(t, ac.RememberBrowserOffer)
				}
				if tc.want == "picker" {
					require.Len(t, res.Choices, 2)
					assert.Equal(t, "security_key", res.Choices[0].Method.ID())
					assert.Equal(t, "otp", res.Choices[1].Method.ID())
				}
			default:
				assert.Len(t, browser.saves, 1)
				assert.Equal(t, tc.want, res.NextStep)
				assert.Empty(t, ac.OTPKeyURL)
				if tc.from == ceremony.AuthStateLevel2OTP {
					assert.Nil(t, ac.RememberBrowserOffer)
				}
			}
		})
	}

	t.Run("explicit otp selection under optional target does not skip with remembered browser cookie", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		secret := rememberedbrowser.MintSecret()
		user := &record.User{
			ID:                  7,
			Enabled:             true,
			PasswordHash:        "hash",
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-secret"),
			EmailVerified:       true,
			AuthStateGeneration: 1,
			Level2Generation:    2,
		}
		client := &record.Client{
			ID:                     1,
			ClientIdentifier:       "app",
			DefaultACRLevel:        record.ACRLevel2Optional,
			AllowRememberedBrowser: true,
		}
		entry := &record.RememberedBrowser{
			ID:                  44,
			UserID:              user.ID,
			ManagementID:        "0123456789abcdef0123456789abcdef",
			CreatedAt:           now.Add(-2 * time.Hour),
			ExpiresAt:           now.Add(20 * 24 * time.Hour),
			AuthStateGeneration: user.AuthStateGeneration,
			Level2Generation:    user.Level2Generation,
		}
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		db.On("GetRememberedBrowserBySecretHash", mock.Anything, (*sql.Tx)(nil), secret.Digest()).Return(entry, nil).Maybe()

		req := ceremony.Request{
			CeremonyID:             "c-rb-explicit",
			ClientID:               "app",
			RememberBrowserMaxDays: 30,
		}
		req.SetTargetACRLevel(record.ACRLevel2Optional)
		ac := ceremony.NewAuthContext(req)
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-time.Minute))
		ac.AuthState = ceremony.AuthState("level2_key")

		settings := &record.Settings{
			RememberBrowserEnabled:      true,
			RememberBrowserLifetimeDays: 30,
			SignInMethodsLevel1:         `["pwd"]`,
			SignInMethodsLevel2:         `["security_key","otp"]`,
		}
		browser := &activePolicyRememberBrowserStub{secret: secret, hasCookie: true}
		trustedRB := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true))
		op := NewLevel2Selection(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, trustedRB).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Select(t.Context(), browser, settings, ac, "", func() string { return signinmethods.IDOTP })
		require.NoError(t, err)
		require.NoError(t, res.SaveErr)
		assert.False(t, res.Refused)
		assert.Equal(t, "/auth/otp", res.NextStep)
		assert.Equal(t, ceremony.AuthStateLevel2OTP, ac.AuthState)
		assert.Nil(t, ac.RememberBrowserSkip)
		assert.Len(t, browser.saves, 1)
		db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unusable level 2 refuses even for optional target", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 7, Enabled: true, OTPEnabled: false, AuthStateGeneration: 1}
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c2", ClientID: "app"})
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-time.Minute))
		ac.AuthState = ceremony.AuthStateRequiresLevel2

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `[]`,
		}
		browser := &activePolicyBrowserStub{}
		op := NewLevel2Selection(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		_, err := op.Run(context.Background(), browser, settings, ac, "")
		require.Error(t, err, "empty level 2 must refuse sign-in even for optional level 2")
		assert.Empty(t, browser.saves)
	})
}

func TestActivePolicy_Level1CompletionEnforcesActivePolicyAndFreshProof(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	reg := activePolicyMultiMethodRegistry(t)
	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

	t.Run("fresh password proof restarts when level 1 switched away from pwd", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 7, Enabled: true, AuthStateGeneration: 1}
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c1", ClientID: "app"})
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-time.Minute))

		settings := &record.Settings{
			SignInMethodsLevel1: `["passkey"]`,
			SignInMethodsLevel2: `["otp"]`,
		}
		browser := &activePolicyBrowserStub{}
		op := NewLevel1Completion(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, settings, ac, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.False(t, ac.Level1AuthCompleted)
		assert.Empty(t, ac.AuthMethods)
	})

	t.Run("mandatory SSO session owes step-up when user only holds method removed from active level 2 policy", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 7, Enabled: true, OTPEnabled: true, EmailVerified: false, AuthStateGeneration: 1, Level2Generation: 2}
		session := &record.UserSession{
			ID: 1, SessionIdentifier: "sid-1", UserID: 7,
			ACRLevel: record.ACRLevel2Mandatory, AuthMethods: "pwd otp",
			AuthTime: now.Add(-time.Minute), AuthStateGeneration: 1, Level2Generation: 2,
		}
		client := &record.Client{ID: 1, ClientIdentifier: "app", DefaultACRLevel: record.ACRLevel2Mandatory}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").Return(session, nil).Once()
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c2", ClientID: "app"})
		ac.AdoptSession(session)
		ac.AuthState = ceremony.AuthStateLevel1ExistingSession

		settings := &record.Settings{
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["security_key"]`,
		}
		browser := &activePolicyBrowserStub{}
		op := NewLevel1Completion(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, settings, ac, "sid-1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level2", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel2, ac.AuthState)
	})
}

func TestActivePolicy_SilentAuthenticationRefusesUnusableWithoutPage(t *testing.T) {
	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	db := datamocks.NewDatabase(t)
	sessions := &activePolicySilentSessionsStub{valid: true}
	browser := &activePolicyBrowserStub{}
	client := &record.Client{ID: 1, ClientIdentifier: "app", DefaultACRLevel: record.ACRLevel2Optional}
	ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c1", ClientID: "app", Prompt: "none"})
	ac.SetScope("openid")

	settings := &record.Settings{
		SignInMethodsLevel1: `["pwd"]`,
		SignInMethodsLevel2: `[]`,
	}

	op := NewSilentAuthentication(db, sessions, passThroughScopes{}, &fakeAuditLogger{}, noLegalDocuments{}, rbPolicy)
	res, err := op.Run(context.Background(), browser, settings, ac, client, "sid-1", "127.0.0.1")
	require.NoError(t, err, "silent refusal must not render a 500 error page")
	require.NotNil(t, res.Refusal)
	assert.Equal(t, "server_error", res.Refusal.Code)
	assert.Zero(t, sessions.bumped)
	assert.Empty(t, browser.saves)
}

func TestActivePolicy_IssuanceRejectsStaleEvidenceUnderActivePolicy(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	reg := activePolicyMultiMethodRegistry(t)
	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

	t.Run("silent prompt=none returns login_required when active level 2 excludes held method", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		client := &record.Client{
			ID: 1, ClientIdentifier: "app", Enabled: true, AuthorizationCodeEnabled: true,
			RedirectURIs: []record.RedirectURI{{URI: "https://app.example/cb"}},
		}
		user := &record.User{ID: 7, Enabled: true, OTPEnabled: true, EmailVerified: false, AuthStateGeneration: 1, Level2Generation: 2}
		session := &record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: 7, AuthTime: now.Add(-time.Minute)}

		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		db.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").Return(session, nil).Once()
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: "c1", ClientID: "app", RedirectURI: "https://app.example/cb",
			ResponseType: "code", Prompt: "none",
		})
		ac.SetScope("openid")
		ac.UserID = 7
		ac.ACRLevel = record.ACRLevel2Optional
		ac.AuthMethods = "pwd otp"
		ac.AuthStateGeneration = 1
		gen := int64(2)
		ac.Level2EvidenceGeneration = &gen
		authTime := now.Add(-time.Minute)
		ac.AuthenticatedAt = &authTime
		ac.AuthState = ceremony.AuthStateReadyToIssueCode

		settings := &record.Settings{
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["security_key"]`,
		}
		codes := &activePolicyCodeIssuerStub{}
		implicit := &activePolicyImplicitIssuerStub{}
		browser := &activePolicyBrowserStub{}
		op := NewIssuance(db, codes, implicit, fakeSessionValidity{valid: true}, passThroughScopes{},
			&fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rbPolicy).WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, settings, ac, "sid-1")
		require.NoError(t, err)
		require.NotNil(t, res.ClientError)
		assert.Equal(t, oidc.ErrorLoginRequired, res.ClientError.Code)
		assert.Zero(t, codes.called)
		assert.Zero(t, implicit.called)
	})

	t.Run("interactive implicit restarts when fresh level 1 proof is disallowed", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		implicitOn := true
		client := &record.Client{
			ID: 1, ClientIdentifier: "app", Enabled: true,
			ImplicitGrantEnabled: &implicitOn,
			RedirectURIs:         []record.RedirectURI{{URI: "https://app.example/cb"}},
		}
		user := &record.User{ID: 7, Enabled: true, AuthStateGeneration: 1}
		session := &record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: 7, AuthTime: now.Add(-time.Minute)}

		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		db.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").Return(session, nil).Once()
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: "c2", ClientID: "app", RedirectURI: "https://app.example/cb",
			ResponseType: "id_token",
		})
		ac.SetScope("openid")
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-time.Minute))
		ac.ACRLevel = record.ACRLevel1
		ac.AuthState = ceremony.AuthStateReadyToIssueCode

		settings := &record.Settings{
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["passkey"]`,
			SignInMethodsLevel2:             `["otp"]`,
		}
		codes := &activePolicyCodeIssuerStub{}
		implicit := &activePolicyImplicitIssuerStub{}
		browser := &activePolicyBrowserStub{}
		op := NewIssuance(db, codes, implicit, fakeSessionValidity{valid: true}, passThroughScopes{},
			&fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rbPolicy).WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, settings, ac, "sid-1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Zero(t, codes.called)
		assert.Zero(t, implicit.called)
	})

	t.Run("unusable policy redirects server_error for prompt=none and returns ErrUnusablePolicy for interactive", func(t *testing.T) {
		for _, silent := range []bool{true, false} {
			name := "interactive"
			if silent {
				name = "silent"
			}
			t.Run(name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				client := &record.Client{
					ID: 1, ClientIdentifier: "app", Enabled: true, AuthorizationCodeEnabled: true,
					RedirectURIs: []record.RedirectURI{{URI: "https://app.example/cb"}},
				}
				db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
				db.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Once()

				req := ceremony.Request{
					CeremonyID: "c-unusable", ClientID: "app", RedirectURI: "https://app.example/cb",
					ResponseType: "code",
				}
				if silent {
					req.Prompt = "none"
				}
				ac := ceremony.NewAuthContext(req)
				ac.SetScope("openid")
				ac.UserID = 7
				ac.AuthState = ceremony.AuthStateReadyToIssueCode

				settings := &record.Settings{
					SignInMethodsLevel1: `["pwd"]`,
					SignInMethodsLevel2: `[]`,
				}
				codes := &activePolicyCodeIssuerStub{}
				implicit := &activePolicyImplicitIssuerStub{}
				browser := &activePolicyBrowserStub{}
				op := NewIssuance(db, codes, implicit, fakeSessionValidity{valid: true}, passThroughScopes{},
					&fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rbPolicy).WithRegistry(reg).WithNow(func() time.Time { return now })

				res, err := op.Run(context.Background(), browser, settings, ac, "sid-1")
				if silent {
					require.NoError(t, err)
					require.NotNil(t, res.ClientError)
					assert.Equal(t, "server_error", res.ClientError.Code)
					assert.Equal(t, "Internal server error", res.ClientError.Description)
				} else {
					require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
				}
				assert.Zero(t, codes.called)
				assert.Zero(t, implicit.called)
				db.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

func TestActivePolicy_StepProofInterruptionsAcrossCeremonySteps(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	reg := activePolicyMultiMethodRegistry(t)
	user := &record.User{
		ID: 7, Enabled: true, OTPEnabled: true, EmailVerified: true,
		AuthStateGeneration: 1, Level2Generation: 2,
	}
	pwdTime := now.Add(-2 * time.Minute)
	otpTime := now.Add(-1 * time.Minute)

	keyOnlySettings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["security_key"]`,
	}
	passkeyOnlySettings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["passkey"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}

	t.Run("RecoveryCodesContinuation restarts when fresh otp proof is disallowed", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c-rc", ClientID: "app"})
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
		ac.RecordLevel2Verified(signinmethods.IDOTP, otpTime, user.Level2Generation, false)
		ac.AuthState = ceremony.AuthStateLevel2RecoveryCodes

		browser := &activePolicyBrowserStub{}
		res, err := NewRecoveryCodesContinuation(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}).
			WithRegistry(reg).WithNow(func() time.Time { return now }).
			Run(context.Background(), browser, keyOnlySettings, ac, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Empty(t, ac.FreshLevel1Method)
		assert.Empty(t, ac.FreshLevel2Method)
	})

	t.Run("KeepSignedInPrompt and Submission restart when fresh pwd proof is disallowed", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Twice()

		ac1 := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c-ksi-1", ClientID: "app"})
		ac1.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
		ac1.AuthState = ceremony.AuthStateRequiresKeepSignedIn

		res1, err := NewKeepSignedInPrompt(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}).
			WithRegistry(reg).WithNow(func() time.Time { return now }).
			Run(context.Background(), &activePolicyBrowserStub{}, passkeyOnlySettings, ac1, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res1.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac1.AuthState)

		ac2 := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c-ksi-2", ClientID: "app"})
		ac2.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
		ac2.AuthState = ceremony.AuthStateRequiresKeepSignedIn

		res2, err := NewKeepSignedInSubmission(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}).
			WithRegistry(reg).WithNow(func() time.Time { return now }).
			Run(context.Background(), &activePolicyBrowserStub{}, passkeyOnlySettings, ac2, "", []string{"yes"})
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res2.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac2.AuthState)
	})

	t.Run("ConsentPrompt restarts when fresh level-2 proof is disallowed after session binding", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		sess := &record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: 7, AuthTime: otpTime}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").Return(sess, nil).Once()
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c-con", ClientID: "app"})
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
		ac.RecordLevel2Verified(signinmethods.IDOTP, otpTime, user.Level2Generation, false)
		ac.AuthState = ceremony.AuthStateRequiresConsent

		res, err := NewConsentPrompt(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}).
			WithRegistry(reg).
			Run(context.Background(), &activePolicyBrowserStub{}, keyOnlySettings, ac, "sid-1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
	})

	t.Run("Completion restarts without creating or binding a session when fresh level-2 proof is disallowed even if user also holds allowed method", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		client := &record.Client{ID: 1, ClientIdentifier: "app", DefaultACRLevel: record.ACRLevel2Mandatory}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		// User holds BOTH otp and security_key (EmailVerified=true), but fresh proof was otp!
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c-comp", ClientID: "app"})
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
		ac.RecordLevel2Verified(signinmethods.IDOTP, otpTime, user.Level2Generation, false)
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted

		sessions := &spyCompletionSessions{}
		browser := &spyCompletionBrowser{}
		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
		op := NewCompletion(db, sessions, &fakeAuditLogger{}, passThroughScopes{}, nil, nil, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, keyOnlySettings, ac, "", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Empty(t, ac.FreshLevel1Method)
		assert.Empty(t, ac.FreshLevel2Method)
		assert.False(t, sessions.startCalled, "must not start a session with a disallowed fresh proof")
		assert.False(t, sessions.bindCalled, "must not bind a session with a disallowed fresh proof")
	})

	t.Run("Completion restarts without creating or binding a session when fresh level-1-only proof is disallowed", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		client := &record.Client{ID: 1, ClientIdentifier: "app", DefaultACRLevel: record.ACRLevel1}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()

		req := ceremony.Request{CeremonyID: "c-comp-l1", ClientID: "app"}
		req.SetTargetACRLevel(record.ACRLevel1)
		ac := ceremony.NewAuthContext(req)
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted

		sessions := &spyCompletionSessions{}
		browser := &spyCompletionBrowser{}
		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
		op := NewCompletion(db, sessions, &fakeAuditLogger{}, passThroughScopes{}, nil, nil, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, passkeyOnlySettings, ac, "", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Empty(t, ac.FreshLevel1Method)
		assert.False(t, sessions.startCalled, "must not start a session with a disallowed fresh level-1 proof")
		assert.False(t, sessions.bindCalled, "must not bind a session with a disallowed fresh level-1 proof")
	})

	t.Run("Completion restarts on locked ErrFreshProofDisallowed from session bind", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		client := &record.Client{ID: 1, ClientIdentifier: "app", DefaultACRLevel: record.ACRLevel1}
		existing := &record.UserSession{
			ID:                  11,
			SessionIdentifier:   "sid-bind-11",
			UserID:              user.ID,
			AuthTime:            now.Add(-10 * time.Minute),
			Level1AuthTime:      now.Add(-10 * time.Minute),
			AuthMethods:         "pwd",
			ACRLevel:            record.ACRLevel1,
			AuthStateGeneration: user.AuthStateGeneration,
		}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, existing.SessionIdentifier).Return(existing, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, existing).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		db.On("GetUserByID", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
		db.On("GetUserPermissionScopes", mock.Anything, mock.Anything, user.ID).Return([]string{}, nil).Once()

		req := ceremony.Request{CeremonyID: "c-comp-locked", ClientID: "app"}
		req.SetTargetACRLevel(record.ACRLevel1)
		ac := ceremony.NewAuthContext(req)
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted

		allowedSettings := &record.Settings{
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
		}
		sessions := &activePolicyBindErrSessionsStub{
			spyCompletionSessions: spyCompletionSessions{valid: true},
			bindErr:               signinmethods.ErrFreshProofDisallowed,
		}
		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
		op := NewCompletion(db, sessions, &fakeAuditLogger{}, passThroughScopes{}, nil, nil, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), &spyCompletionBrowser{}, allowedSettings, ac, existing.SessionIdentifier, "127.0.0.1")
		require.NoError(t, err)
		assert.True(t, sessions.bindCalled)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Empty(t, ac.FreshLevel1Method)
	})

	t.Run("Completion refuses unusable policy without touching session or user", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c-comp-u", ClientID: "app"})
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
		op := NewCompletion(db, &spyCompletionSessions{}, &fakeAuditLogger{}, passThroughScopes{}, nil, nil, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		_, err := op.Run(context.Background(), &spyCompletionBrowser{}, &record.Settings{
			SignInMethodsLevel1: `[]`,
			SignInMethodsLevel2: `["otp"]`,
		}, ac, "", "127.0.0.1")
		require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
	})

	t.Run("Issuance locked settings reread removing TOTP from level 2 vetoes bound skip and restarts without writing a code", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}

		secret := rememberedbrowser.MintSecret()
		const mgmtID = "0123456789abcdef0123456789abcdef"

		rbUser := &record.User{
			ID:                  7,
			Subject:             "sub-7",
			Enabled:             true,
			PasswordHash:        "hash",
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-secret"),
			EmailVerified:       true,
			AuthStateGeneration: 3,
			Level2Generation:    2,
		}
		client := &record.Client{
			ID:                       10,
			ClientIdentifier:         "app",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
			RedirectURIs:             []record.RedirectURI{{URI: "https://app.example/cb"}},
		}
		initialSettings := &record.Settings{
			ID:                              1,
			RememberBrowserEnabled:          true,
			RememberBrowserLifetimeDays:     30,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
		}
		lockedSettings := &record.Settings{
			ID:                              1,
			RememberBrowserEnabled:          true,
			RememberBrowserLifetimeDays:     30,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["security_key"]`,
		}
		sess := &record.UserSession{
			ID:                            91,
			SessionIdentifier:             "sid-rb-91",
			UserID:                        rbUser.ID,
			Started:                       pwdTime,
			LastAccessed:                  now.Add(-1 * time.Minute),
			AuthTime:                      pwdTime,
			Level1AuthTime:                pwdTime,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthMethods:                   ceremony.CanonicalRememberedBrowserMethods,
			AuthStateGeneration:           rbUser.AuthStateGeneration,
			Level2Generation:              rbUser.Level2Generation,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		}
		entry := &record.RememberedBrowser{
			ID:                  44,
			UserID:              rbUser.ID,
			ManagementID:        mgmtID,
			CreatedAt:           now.Add(-2 * time.Hour),
			ExpiresAt:           now.Add(20 * 24 * time.Hour),
			AuthStateGeneration: rbUser.AuthStateGeneration,
			Level2Generation:    rbUser.Level2Generation,
		}

		req := ceremony.Request{
			CeremonyID:             "c-issue-rb",
			ClientID:               client.ClientIdentifier,
			RedirectURI:            "https://app.example/cb",
			ResponseType:           "code",
			ResponseMode:           "query",
			RequestedScope:         "openid",
			RememberBrowserMaxDays: 30,
		}
		req.SetTargetACRLevel(record.ACRLevel2Optional)
		ac := ceremony.NewAuthContext(req)
		ac.SetScope("openid")
		ac.RecordLevel1Verified(signinmethods.IDPassword, rbUser, pwdTime)
		ac.ACRLevel = record.ACRLevel2Optional
		ac.AuthMethods = ceremony.CanonicalRememberedBrowserMethods
		ac.AuthenticatedAt = &pwdTime
		ac.RememberBrowserSpent = true
		bound, ok := ac.NewRememberBrowserBoundSkip(sess)
		require.True(t, ok)
		ac.RememberBrowserBoundSkip = bound
		ac.AuthState = ceremony.AuthStateReadyToIssueCode

		// Pre-transaction reads observe initialSettings (["pwd"]/["otp"]), passing pre-check.
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), rbUser.ID).Return(rbUser, nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), sess.SessionIdentifier).Return(sess, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		db.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()

		// Inside CodeIssuer's locked transaction, GetSettingsByIDForShare observes lockedSettings
		// (["pwd"]/["security_key"]), where both levels remain usable and pwd is still allowed at L1,
		// so only remembered-browser deployment method acceptance vetoes issuance under lock.
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetUserByIDForUpdate", mock.Anything, tx, rbUser.ID).Return(rbUser, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(lockedSettings, nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
		db.On("GetRememberedBrowserBySecretHashForUpdate", mock.Anything, tx, secret.Digest()).Return(entry, nil).Once()
		db.On("AcquireUserSessionRow", mock.Anything, tx, sess.SessionIdentifier).Return(true, nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, sess.SessionIdentifier).Return(sess, nil).Once()

		codeIssuer := issuance.NewCodeIssuer(db).WithRegistry(reg).WithNow(func() time.Time { return now })
		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true))
		op := NewIssuance(db, codeIssuer, nil, fakeSessionValidity{valid: true}, passThroughScopes{},
			&fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		browser := &activePolicyRememberBrowserStub{secret: secret, hasCookie: true}
		res, err := op.Run(context.Background(), browser, initialSettings, ac, sess.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Nil(t, ac.RememberBrowserBoundSkip)
		db.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Issuance handles locked ErrUnusablePolicy and ErrFreshProofDisallowed from code issuer", func(t *testing.T) {
		allowedSettings := &record.Settings{
			ID:                              1,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
		}
		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

		for _, tc := range []struct {
			name      string
			issuerErr error
			silent    bool
		}{
			{"locked ErrUnusablePolicy prompt=none", signinmethods.ErrUnusablePolicy, true},
			{"locked ErrUnusablePolicy interactive", signinmethods.ErrUnusablePolicy, false},
			{"locked ErrFreshProofDisallowed prompt=none", signinmethods.ErrFreshProofDisallowed, true},
			{"locked ErrFreshProofDisallowed interactive", signinmethods.ErrFreshProofDisallowed, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				client := &record.Client{
					ID: 1, ClientIdentifier: "app", Enabled: true, AuthorizationCodeEnabled: true,
					RedirectURIs: []record.RedirectURI{{URI: "https://app.example/cb"}},
				}
				sess := &record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: user.ID, AuthTime: pwdTime}
				db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
				db.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Once()
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").Return(sess, nil).Once()
				db.On("GetUserByID", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()

				req := ceremony.Request{
					CeremonyID: "c-locked-issue", ClientID: "app", RedirectURI: "https://app.example/cb",
					ResponseType: "code",
				}
				if tc.silent {
					req.Prompt = "none"
				}
				ac := ceremony.NewAuthContext(req)
				ac.SetScope("openid")
				ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdTime)
				ac.ACRLevel = record.ACRLevel1
				ac.AuthState = ceremony.AuthStateReadyToIssueCode

				codes := &activePolicyCodeIssuerStub{err: tc.issuerErr}
				op := NewIssuance(db, codes, &activePolicyImplicitIssuerStub{}, fakeSessionValidity{valid: true},
					passThroughScopes{}, &fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rbPolicy).
					WithRegistry(reg).WithNow(func() time.Time { return now })

				res, err := op.Run(context.Background(), &activePolicyBrowserStub{}, allowedSettings, ac, "sid-1")
				assert.Equal(t, 1, codes.called)
				switch {
				case errors.Is(tc.issuerErr, signinmethods.ErrUnusablePolicy) && tc.silent:
					require.NoError(t, err)
					require.NotNil(t, res.ClientError)
					assert.Equal(t, "server_error", res.ClientError.Code)
					assert.Equal(t, "Internal server error", res.ClientError.Description)
				case errors.Is(tc.issuerErr, signinmethods.ErrUnusablePolicy) && !tc.silent:
					require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
				case errors.Is(tc.issuerErr, signinmethods.ErrFreshProofDisallowed) && tc.silent:
					require.NoError(t, err)
					require.NotNil(t, res.ClientError)
					assert.Equal(t, oidc.ErrorLoginRequired, res.ClientError.Code)
				default:
					require.NoError(t, err)
					assert.Equal(t, "/auth/level1", res.NextStep)
					assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
					assert.Empty(t, ac.FreshLevel1Method)
				}
			})
		}
	})

	t.Run("SilentAuthentication redirects server_error on ErrUnusablePolicy from BindUserSessionWithReuse", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		secret := rememberedbrowser.MintSecret()
		const mgmtID = "0123456789abcdef0123456789abcdef"

		rbSettings := &record.Settings{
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
			ClientIdentifier:         "app",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
		}
		rbUser := &record.User{
			ID:                  7,
			Subject:             "sub-7",
			Enabled:             true,
			PasswordHash:        "hash",
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc-secret"),
			EmailVerified:       true,
			AuthStateGeneration: 1,
			Level2Generation:    2,
		}
		sess := &record.UserSession{
			ID:                            92,
			SessionIdentifier:             "sid-silent-rb",
			UserID:                        rbUser.ID,
			User:                          *rbUser,
			Started:                       pwdTime,
			LastAccessed:                  now.Add(-time.Minute),
			AuthTime:                      pwdTime,
			Level1AuthTime:                pwdTime,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthMethods:                   ceremony.CanonicalRememberedBrowserMethods,
			AuthStateGeneration:           rbUser.AuthStateGeneration,
			Level2Generation:              rbUser.Level2Generation,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		}
		entry := &record.RememberedBrowser{
			ID:                  45,
			UserID:              rbUser.ID,
			ManagementID:        mgmtID,
			CreatedAt:           now.Add(-2 * time.Hour),
			ExpiresAt:           now.Add(20 * 24 * time.Hour),
			AuthStateGeneration: rbUser.AuthStateGeneration,
			Level2Generation:    rbUser.Level2Generation,
		}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sess.SessionIdentifier).Return(sess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, sess).Return(nil).Once()
		db.On("GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, secret.Digest()).Return(entry, nil).Once()

		req := ceremony.Request{
			CeremonyID:             "c-silent-rb-unusable",
			ClientID:               client.ClientIdentifier,
			ResponseType:           "code",
			Prompt:                 "none",
			RememberBrowserMaxDays: 30,
		}
		req.SetTargetACRLevel(record.ACRLevel2Optional)
		ac := ceremony.NewAuthContext(req)
		ac.SetScope("openid")

		sessions := &activePolicySilentSessionsStub{valid: true, reuseErr: signinmethods.ErrUnusablePolicy}
		browser := &activePolicyRememberBrowserStub{secret: secret, hasCookie: true}
		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true))
		op := NewSilentAuthentication(db, sessions, passThroughScopes{}, &fakeAuditLogger{}, noLegalDocuments{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, rbSettings, ac, client, sess.SessionIdentifier, "127.0.0.1")
		require.NoError(t, err)
		require.NotNil(t, res.Refusal)
		assert.Equal(t, "server_error", res.Refusal.Code)
		assert.Equal(t, "Internal server error", res.Refusal.Description)
		assert.Equal(t, 1, sessions.reuseCalled)
		assert.Empty(t, browser.saves)
	})
}

type activePolicyRememberBrowserStub struct {
	activePolicyBrowserStub
	secret    rememberedbrowser.Secret
	hasCookie bool
}

func (b *activePolicyRememberBrowserStub) ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool) {
	return b.secret, b.hasCookie
}

func TestActivePolicy_DualLevelFirstMethodCompletesAndRequiresSeparateSecondStep(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	l1Time := now.Add(-2 * time.Minute)
	l2Time := now.Add(-1 * time.Minute)
	reg := activePolicyMultiMethodRegistry(t)
	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

	for _, l2Setting := range []string{`["otp"]`, `["email_code","otp"]`} {
		t.Run("level-1 target binds and issues with dual-level email_code when level2="+l2Setting, func(t *testing.T) {
			settings := &record.Settings{
				ID:                              1,
				SMTPEnabled:                     true,
				UserSessionIdleTimeoutInSeconds: 3600,
				UserSessionMaxLifetimeInSeconds: 86400,
				SignInMethodsLevel1:             `["email_code"]`,
				SignInMethodsLevel2:             l2Setting,
			}
			user := &record.User{
				ID:                  7,
				Subject:             "sub-7",
				Email:               "user@example.com",
				Enabled:             true,
				OTPEnabled:          false,
				AuthStateGeneration: 1,
				Level2Generation:    2,
			}
			client := &record.Client{
				ID:                       10,
				ClientIdentifier:         "app",
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				DefaultACRLevel:          record.ACRLevel1,
				RedirectURIs:             []record.RedirectURI{{URI: "https://app.example/cb"}},
			}

			req := ceremony.Request{
				CeremonyID:     "c-dual-l1",
				ClientID:       "app",
				RedirectURI:    "https://app.example/cb",
				ResponseType:   "code",
				ResponseMode:   "query",
				RequestedScope: "openid",
			}
			req.SetTargetACRLevel(record.ACRLevel1)
			ac := ceremony.NewAuthContext(req)
			ac.SetScope("openid")
			ac.RecordLevel1Verified("email_code", user, l1Time)

			// Step 1: Level1Completion routes straight to /auth/completed for level-1 target.
			dbL1 := datamocks.NewDatabase(t)
			dbL1.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
			dbL1.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
			l1Res, err := NewLevel1Completion(dbL1, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).
				WithRegistry(reg).WithNow(func() time.Time { return now }).
				Run(context.Background(), &activePolicyBrowserStub{}, settings, ac, "")
			require.NoError(t, err)
			assert.Equal(t, "/auth/completed", l1Res.NextStep)
			assert.Equal(t, ceremony.AuthStateAuthenticationCompleted, ac.AuthState)

			// Level-2 evidence must NOT be claimed for a level-1-only dual-level method.
			policy := reg.ParsePolicy(settings).Usable
			ev := level2EvidenceOf(reg, policy, ac)
			assert.False(t, ev.Claimed)
			assert.Empty(t, ev.FreshMethods)
			assert.Equal(t, beforeBindingBind,
				decideBeforeBindingWithRegistry(reg, user, ac.AuthStateGeneration, ev, "", false, false))

			// Step 2: Completion binds a new session and advances to /auth/issue (no restart).
			dbComp := datamocks.NewDatabase(t)
			dbComp.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
			dbComp.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
			dbComp.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
			dbComp.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
			dbComp.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(7)).Return([]string{}, nil).Once()

			started := &record.UserSession{
				ID:                  55,
				SessionIdentifier:   "sid-dual-l1",
				UserID:              user.ID,
				AuthTime:            l1Time,
				Level1AuthTime:      l1Time,
				ACRLevel:            record.ACRLevel1,
				AuthMethods:         "email_code",
				AuthStateGeneration: user.AuthStateGeneration,
				Level2Generation:    user.Level2Generation,
			}
			sessions := &spyCompletionSessions{startedSession: started}
			compRes, err := NewCompletion(dbComp, sessions, &fakeAuditLogger{}, passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rbPolicy).
				WithRegistry(reg).WithNow(func() time.Time { return now }).
				Run(context.Background(), &spyCompletionBrowser{}, settings, ac, "", "127.0.0.1")
			require.NoError(t, err)
			assert.True(t, sessions.startCalled)
			assert.Equal(t, "/auth/issue", compRes.NextStep)
			assert.Equal(t, ceremony.AuthStateReadyToIssueCode, ac.AuthState)

			// Step 3: Issuance mints an authorization code without restarting.
			dbIssue := datamocks.NewDatabase(t)
			dbIssue.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
			dbIssue.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Once()
			dbIssue.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, started.SessionIdentifier).Return(started, nil).Once()
			dbIssue.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
			codeIssuer := &activePolicyCodeIssuerStub{}
			issueRes, err := NewIssuance(dbIssue, codeIssuer, nil, fakeSessionValidity{valid: true}, passThroughScopes{},
				&fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rbPolicy).
				WithRegistry(reg).WithNow(func() time.Time { return now }).
				Run(context.Background(), &activePolicyBrowserStub{}, settings, ac, started.SessionIdentifier)
			require.NoError(t, err)
			require.NotNil(t, issueRes.Code)
			assert.Equal(t, 1, codeIssuer.called)
		})
	}

	t.Run("mandatory level-2 target still requires separate second step after dual-level email_code at level 1", func(t *testing.T) {
		settings := &record.Settings{
			ID:                              1,
			SMTPEnabled:                     true,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["email_code"]`,
			SignInMethodsLevel2:             `["email_code","otp"]`,
		}
		user := &record.User{
			ID:                  7,
			Subject:             "sub-7",
			Email:               "user@example.com",
			Enabled:             true,
			OTPEnabled:          true,
			AuthStateGeneration: 1,
			Level2Generation:    4,
		}
		client := &record.Client{
			ID:                       10,
			ClientIdentifier:         "app",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Mandatory,
			RedirectURIs:             []record.RedirectURI{{URI: "https://app.example/cb"}},
		}

		req := ceremony.Request{
			CeremonyID:     "c-dual-l2",
			ClientID:       "app",
			RedirectURI:    "https://app.example/cb",
			ResponseType:   "code",
			ResponseMode:   "query",
			RequestedScope: "openid",
		}
		req.SetTargetACRLevel(record.ACRLevel2Mandatory)
		ac := ceremony.NewAuthContext(req)
		ac.SetScope("openid")
		ac.RecordLevel1Verified("email_code", user, l1Time)

		// Level1Completion MUST require level 2 (email_code is NOT StandaloneMultiFactor).
		dbL1 := datamocks.NewDatabase(t)
		dbL1.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
		dbL1.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		l1Res, err := NewLevel1Completion(dbL1, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now }).
			Run(context.Background(), &activePolicyBrowserStub{}, settings, ac, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level2", l1Res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel2, ac.AuthState)

		// Completing the separate second step records genuine fresh level-2 evidence while keeping FreshLevel1Method.
		ac.RecordLevel2Verified(signinmethods.IDOTP, l2Time, user.Level2Generation, false)
		assert.Equal(t, "email_code", ac.FreshLevel1Method)
		assert.Equal(t, signinmethods.IDOTP, ac.FreshLevel2Method)

		policy := reg.ParsePolicy(settings).Usable
		ev := level2EvidenceOf(reg, policy, ac)
		assert.True(t, ev.Claimed)
		assert.Equal(t, []string{signinmethods.IDOTP}, ev.FreshMethods)
		require.NotNil(t, ev.Generation)
		assert.Equal(t, int64(4), *ev.Generation)
		assert.Equal(t, beforeBindingBind,
			decideBeforeBindingWithRegistry(reg, user, ac.AuthStateGeneration, ev, "", false, false))

		// Moving level-2 generation still invalidates genuine second-step evidence.
		movedUser := *user
		movedUser.Level2Generation = 5
		assert.Equal(t, beforeBindingLevel2EvidenceStale,
			decideBeforeBindingWithRegistry(reg, &movedUser, ac.AuthStateGeneration, ev, "", false, false))

		// Completion and Issuance succeed when the separate second step stands.
		dbComp := datamocks.NewDatabase(t)
		dbComp.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
		dbComp.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
		dbComp.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		dbComp.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
		dbComp.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(7)).Return([]string{}, nil).Once()

		started := &record.UserSession{
			ID:                  56,
			SessionIdentifier:   "sid-dual-l2",
			UserID:              user.ID,
			AuthTime:            l2Time,
			Level1AuthTime:      l1Time,
			ACRLevel:            record.ACRLevel2Mandatory,
			AuthMethods:         "email_code otp",
			AuthStateGeneration: user.AuthStateGeneration,
			Level2Generation:    user.Level2Generation,
		}
		sessions := &spyCompletionSessions{startedSession: started}
		compRes, err := NewCompletion(dbComp, sessions, &fakeAuditLogger{}, passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now }).
			Run(context.Background(), &spyCompletionBrowser{}, settings, ac, "", "127.0.0.1")
		require.NoError(t, err)
		assert.True(t, sessions.startCalled)
		assert.Equal(t, "/auth/issue", compRes.NextStep)

		dbIssue := datamocks.NewDatabase(t)
		dbIssue.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		dbIssue.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Once()
		dbIssue.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, started.SessionIdentifier).Return(started, nil).Once()
		dbIssue.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
		codeIssuer := &activePolicyCodeIssuerStub{}
		issueRes, err := NewIssuance(dbIssue, codeIssuer, nil, fakeSessionValidity{valid: true}, passThroughScopes{},
			&fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now }).
			Run(context.Background(), &activePolicyBrowserStub{}, settings, ac, started.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, issueRes.Code)
		assert.Equal(t, 1, codeIssuer.called)
	})

	t.Run("standalone multi-factor level-1 method still satisfies level 2 without a second step", func(t *testing.T) {
		settings := &record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `["passkey"]`,
			SignInMethodsLevel2: `["otp"]`,
		}
		user := &record.User{
			ID:                  7,
			Username:            "has-passkey",
			Enabled:             true,
			AuthStateGeneration: 1,
			Level2Generation:    2,
		}
		client := &record.Client{ID: 10, ClientIdentifier: "app", DefaultACRLevel: record.ACRLevel2Mandatory}

		req := ceremony.Request{CeremonyID: "c-passkey", ClientID: "app"}
		req.SetTargetACRLevel(record.ACRLevel2Mandatory)
		ac := ceremony.NewAuthContext(req)
		ac.RecordLevel1Verified("passkey", user, l1Time)

		dbL1 := datamocks.NewDatabase(t)
		dbL1.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(user, nil).Once()
		dbL1.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app").Return(client, nil).Once()
		l1Res, err := NewLevel1Completion(dbL1, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rbPolicy).
			WithRegistry(reg).WithNow(func() time.Time { return now }).
			Run(context.Background(), &activePolicyBrowserStub{}, settings, ac, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/completed", l1Res.NextStep)
		assert.Equal(t, ceremony.AuthStateAuthenticationCompleted, ac.AuthState)

		ev := level2EvidenceOf(reg, reg.ParsePolicy(settings).Usable, ac)
		assert.False(t, ev.Claimed)
	})

	t.Run("adopted session level-2 evidence retains generation check", func(t *testing.T) {
		settings := &record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}
		user := &record.User{ID: 7, Enabled: true, OTPEnabled: true, AuthStateGeneration: 1, Level2Generation: 4}
		sess := &record.UserSession{
			ID:                  57,
			UserID:              7,
			ACRLevel:            record.ACRLevel2Mandatory,
			AuthMethods:         "pwd otp",
			AuthTime:            l1Time,
			AuthStateGeneration: 1,
			Level2Generation:    3,
		}
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c-adopt", ClientID: "app"})
		ac.AdoptSession(sess)

		ev := level2EvidenceOf(reg, reg.ParsePolicy(settings).Usable, ac)
		assert.True(t, ev.Claimed)
		assert.Empty(t, ev.FreshMethods)
		require.NotNil(t, ev.Generation)
		assert.Equal(t, int64(3), *ev.Generation)
		assert.Equal(t, beforeBindingLevel2EvidenceStale,
			decideBeforeBindingWithRegistry(reg, user, ac.AuthStateGeneration, ev, "", false, false))
	})
}
