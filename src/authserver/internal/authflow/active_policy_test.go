package authflow

import (
	"context"
	"database/sql"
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
				FallbackOf: signinmethods.IDOTP,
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
	valid  bool
	bumped int
}

func (s *activePolicySilentSessionsStub) HasValidUserSession(*record.UserSession, int, int, *int64) bool {
	return s.valid
}

func (s *activePolicySilentSessionsStub) BumpUserSession(context.Context, string, int64, string, record.ACRLevel, string) (*record.UserSession, error) {
	s.bumped++
	return &record.UserSession{ID: 1}, nil
}

func (s *activePolicySilentSessionsStub) BindUserSessionWithReuse(context.Context, string, int64, usersession.Authentication, string, *usersession.RememberedBrowserReuse) (*record.UserSession, error) {
	return &record.UserSession{ID: 1}, nil
}

type activePolicyCodeIssuerStub struct {
	called int
}

func (s *activePolicyCodeIssuerStub) IssueAuthCodeTx(context.Context, *issuance.CreateCodeInput) (*record.Code, error) {
	s.called++
	return &record.Code{ID: 1, Code: "code-1"}, nil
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
}

type activePolicyRememberBrowserStub struct {
	activePolicyBrowserStub
	secret    rememberedbrowser.Secret
	hasCookie bool
}

func (b *activePolicyRememberBrowserStub) ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool) {
	return b.secret, b.hasCookie
}
