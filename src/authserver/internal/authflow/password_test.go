package authflow

import (
	"context"
	"database/sql"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sign-in form's password operation, held to one password comparison per submission against
// the hash that branch should compare, so a refusal takes as long whether or not the address has an
// account and whether or not its user has set a password (#681 decision 2). Its handler tests reach
// the operation only through its constructor and cannot see the comparisons.

// passwordComparison is one call to the operation's password verifier.
type passwordComparison struct {
	hashedPassword string
	password       string
}

// passwordVerifierRecorder stands in for the operation's password verifier: it records every
// comparison and answers what the test chose.
type passwordVerifierRecorder struct {
	answer bool
	calls  []passwordComparison
}

func (r *passwordVerifierRecorder) verify(hashedPassword string, password string) bool {
	r.calls = append(r.calls, passwordComparison{hashedPassword: hashedPassword, password: password})
	return r.answer
}

// fakePasswordSubmissionDatabase answers the one lookup with the account it holds, or with none.
type fakePasswordSubmissionDatabase struct {
	client  record.Client
	user    *record.User
	lookups []string
}

func (f *fakePasswordSubmissionDatabase) GetClientByClientIdentifier(context.Context, *sql.Tx, string) (*record.Client, error) {
	return &f.client, nil
}

func (f *fakePasswordSubmissionDatabase) GetUserByEmail(_ context.Context, _ *sql.Tx, email string) (*record.User, error) {
	f.lookups = append(f.lookups, email)
	return f.user, nil
}

// fakePasswordSubmissionBrowser counts the rate-limiter charges and records the browser-session
// writes, which a refusal must not make.
type fakePasswordSubmissionBrowser struct {
	credentialFailures int
	rotations          int
	saves              []*ceremony.AuthContext
}

func (f *fakePasswordSubmissionBrowser) RecordCredentialFailure() {
	f.credentialFailures++
}

func (f *fakePasswordSubmissionBrowser) RegenerateSession(string, int64) error {
	f.rotations++
	return nil
}

func (f *fakePasswordSubmissionBrowser) SaveAuthContext(authContext *ceremony.AuthContext) error {
	f.saves = append(f.saves, authContext)
	return nil
}

// auditEntry is one event the operation audited.
type auditEntry struct {
	event   string
	details map[string]interface{}
}

// fakeAuditLogger records every event it is given.
type fakeAuditLogger struct {
	entries []auditEntry
}

func (f *fakeAuditLogger) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	f.entries = append(f.entries, auditEntry{event: auditEvent, details: details})
}

func TestPasswordSubmission_Refusals(t *testing.T) {
	tests := []struct {
		name string
		// user is the account the address names, nil for none.
		user *record.User
		// email is the submitted sign-in identifier; PasswordSubmission normalizes it through the
		// shared sign-in resolver so lookup and identifier_digest stay aligned even on raw input.
		email      string
		wantLookup string
		password   string
		// verifierAnswer is what the recorder answers. The dummy branches have it answer "match",
		// so only ignoring the dummy comparison's result refuses them.
		verifierAnswer bool
		wantComparison passwordComparison
		wantAudit      auditEntry
	}{
		{
			name:           "missing account",
			user:           nil,
			email:          "test@example.com",
			wantLookup:     "test@example.com",
			password:       "a-guessed-password",
			verifierAnswer: true,
			wantComparison: passwordComparison{hashedPassword: testDummyHash, password: "a-guessed-password"},
			wantAudit: auditEntry{event: audit.EventAuthFailedPwd, details: map[string]interface{}{
				// SHA-256 of "test@example.com", computed outside this code. No account is named,
				// because none matched.
				"identifier_digest": "973dfe463ec85785f5f95af5ba3906eedb2d931c24e69824a89ea65dba4e813b",
			}},
		},
		{
			name:           "unnormalized missing account normalizes lookup and audit digest",
			user:           nil,
			email:          " \tBob@Example.COM\n ",
			wantLookup:     "bob@example.com",
			password:       "a-guessed-password",
			verifierAnswer: true,
			wantComparison: passwordComparison{hashedPassword: testDummyHash, password: "a-guessed-password"},
			wantAudit: auditEntry{event: audit.EventAuthFailedPwd, details: map[string]interface{}{
				// SHA-256 of "bob@example.com", computed outside this code.
				"identifier_digest": "5ff860bf1190596c7188ab851db691f0f3169c453936e9e1eba2f9a47f7a0018",
			}},
		},
		{
			// An account an administrator created with the setup email keeps an empty hash until its
			// user sets a password, and bcrypt refuses an empty hash without doing any work
			// (#681 decision 3).
			name:           "account with no password",
			user:           &record.User{ID: 31, Email: "alice@example.com", PasswordHash: "", Enabled: true},
			email:          "alice@example.com",
			wantLookup:     "alice@example.com",
			password:       "a-guessed-password",
			verifierAnswer: true,
			wantComparison: passwordComparison{hashedPassword: testDummyHash, password: "a-guessed-password"},
			wantAudit: auditEntry{event: audit.EventAuthFailedPwd, details: map[string]interface{}{
				// SHA-256 of "alice@example.com", computed outside this code.
				"identifier_digest": "ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976",
				"user_id":           int64(31),
			}},
		},
		{
			name: "wrong password",
			user: &record.User{ID: 31, Email: "alice@example.com",
				PasswordHash: "$2a$10$abcdefghijklmnopqrstuuVkFBHFf8f6TBkO6PkS5Lg2Y4LZHn8a2", Enabled: true},
			email:          "alice@example.com",
			wantLookup:     "alice@example.com",
			password:       "a-wrong-password",
			verifierAnswer: false,
			wantComparison: passwordComparison{
				hashedPassword: "$2a$10$abcdefghijklmnopqrstuuVkFBHFf8f6TBkO6PkS5Lg2Y4LZHn8a2",
				password:       "a-wrong-password",
			},
			wantAudit: auditEntry{event: audit.EventAuthFailedPwd, details: map[string]interface{}{
				"identifier_digest": "ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976",
				"user_id":           int64(31),
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			database := &fakePasswordSubmissionDatabase{user: tt.user}
			auditLogger := &fakeAuditLogger{}
			browser := &fakePasswordSubmissionBrowser{}
			recorder := &passwordVerifierRecorder{answer: tt.verifierAnswer}

			operation := NewPasswordSubmission(database, database, auditLogger)
			operation.verifyPassword = recorder.verify

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: "ceremony-id",
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateLevel1Password
			settings := &record.Settings{
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
			}

			result, err := operation.Run(context.Background(), browser, settings, authContext, tt.email, tt.password)

			require.NoError(t, err)
			assert.Equal(t, PasswordSubmissionResult{Answer: PasswordRefused}, result)
			assert.Equal(t, []string{tt.wantLookup}, database.lookups)
			require.Len(t, recorder.calls, 1)
			assert.Equal(t, tt.wantComparison.hashedPassword, recorder.calls[0].hashedPassword)
			assert.Equal(t, tt.wantComparison.password, recorder.calls[0].password)
			assert.Equal(t, 1, browser.credentialFailures)
			require.Len(t, auditLogger.entries, 1)
			assert.Equal(t, tt.wantAudit.event, auditLogger.entries[0].event)
			assert.Equal(t, tt.wantAudit.details, auditLogger.entries[0].details)
			assert.Zero(t, browser.rotations)
			assert.Empty(t, browser.saves)
			assert.Equal(t, ceremony.AuthStateLevel1Password, authContext.AuthState)
			assert.Zero(t, authContext.UserID)
		})
	}
}

// TestPasswordSubmission_AcceptedWithTheConstructorsVerifier runs the right password through the
// verifier the constructor sets, which is what shows production compares with the real check.
func TestPasswordSubmission_AcceptedWithTheConstructorsVerifier(t *testing.T) {
	passwordHash, err := passwordhash.Hash("the-right-password")
	require.NoError(t, err)

	database := &fakePasswordSubmissionDatabase{
		user: &record.User{ID: 31, Email: "alice@example.com", PasswordHash: passwordHash, Enabled: true, Locale: "fr", PageLanguage: "pt-BR"},
	}
	auditLogger := &fakeAuditLogger{}
	browser := &fakePasswordSubmissionBrowser{}
	authContext := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: "ceremony-id",
		ClientID:   "test-client",
	})
	authContext.AuthState = ceremony.AuthStateLevel1Password
	settings := &record.Settings{
		SignInMethodsLevel1: `["pwd"]`,
		SignInMethodsLevel2: `["otp"]`,
	}

	result, err := NewPasswordSubmission(database, database, auditLogger).
		Run(context.Background(), browser, settings, authContext, "alice@example.com", "the-right-password")

	require.NoError(t, err)
	assert.Equal(t, PasswordSubmissionResult{
		Answer:           PasswordAccepted,
		UserPageLanguage: "pt-BR",
		NextStep:         "/auth/level1completed",
	}, result)
	assert.Zero(t, browser.credentialFailures)
	require.Len(t, auditLogger.entries, 1)
	assert.Equal(t, audit.EventAuthSuccessPwd, auditLogger.entries[0].event)
	assert.Equal(t, map[string]interface{}{"user_id": int64(31)}, auditLogger.entries[0].details)
	assert.Equal(t, 1, browser.rotations)
	assert.Equal(t, []*ceremony.AuthContext{authContext}, browser.saves)
}

// An accepted password clears any prior KeepSignedIn answer on the ceremony (#1167 decision 1).
func TestPasswordSubmission_ClearsPriorKeepSignedInAnswer(t *testing.T) {
	passwordHash, err := passwordhash.Hash("the-right-password")
	require.NoError(t, err)
	priorTrue, priorFalse := true, false

	for name, prior := range map[string]*bool{"prior true": &priorTrue, "prior false": &priorFalse, "prior nil": nil} {
		t.Run(name, func(t *testing.T) {
			database := &fakePasswordSubmissionDatabase{
				user: &record.User{ID: 31, Email: "alice@example.com", PasswordHash: passwordHash, Enabled: true},
			}
			browser := &fakePasswordSubmissionBrowser{}
			authContext := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-id"})
			authContext.AuthState = ceremony.AuthStateLevel1Password
			authContext.KeepSignedIn = prior
			settings := &record.Settings{
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
			}

			result, err := NewPasswordSubmission(database, database, &fakeAuditLogger{}).
				Run(context.Background(), browser, settings, authContext, "alice@example.com", "the-right-password")

			require.NoError(t, err)
			require.Equal(t, PasswordAccepted, result.Answer)
			require.Len(t, browser.saves, 1)
			assert.Nil(t, browser.saves[0].KeepSignedIn)
		})
	}
}

func TestPasswordPromptAndSubmission_ActivePolicyEnforcement(t *testing.T) {
	reg, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Needs:              signinmethods.Needs{VerifiedPhone: true},
				Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
				Step:               signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "passkey", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level1,
				Step:          signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDOTP, FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"otp"}},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level2,
				Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:     signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
	)
	require.NoError(t, err)

	passkeyOnlySettings := &record.Settings{
		SignInMethodsLevel1: `["passkey"]`,
		SignInMethodsLevel2: `["otp"]`,
	}
	unusableSettings := &record.Settings{
		SignInMethodsLevel1: `[]`,
		SignInMethodsLevel2: `["otp"]`,
	}

	t.Run("PasswordPrompt restarts at level 1 when pwd is disallowed and fails on unusable settings", func(t *testing.T) {
		browser := &spyLevel1StepSaver{}
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "cer-pwd-prompt", ClientID: "app"})
		ac.AuthState = ceremony.AuthStateLevel1Password

		// Disallowed pwd restarts without touching client display DB.
		res, err := NewPasswordPrompt(nil).WithRegistry(reg).Run(context.Background(), browser, passkeyOnlySettings, ac)
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Nil(t, res.Display)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		assert.Len(t, browser.saves, 1)

		// Unusable policy returns ErrUnusablePolicy without saving.
		browser2 := &spyLevel1StepSaver{}
		ac2 := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "cer-pwd-unusable", ClientID: "app"})
		ac2.AuthState = ceremony.AuthStateLevel1Password
		_, err = NewPasswordPrompt(nil).WithRegistry(reg).Run(context.Background(), browser2, unusableSettings, ac2)
		require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
		assert.Empty(t, browser2.saves)
	})

	t.Run("PasswordSubmission restarts without lookup, verify, rate-limit or audit when pwd is disallowed", func(t *testing.T) {
		database := &fakePasswordSubmissionDatabase{
			user: &record.User{ID: 31, Email: "alice@example.com", PasswordHash: "hash", Enabled: true, PhoneNumberVerified: true},
		}
		auditLogger := &fakeAuditLogger{}
		browser := &fakePasswordSubmissionBrowser{}
		recorder := &passwordVerifierRecorder{answer: true}

		op := NewPasswordSubmission(database, database, auditLogger).WithRegistry(reg)
		op.verifyPassword = recorder.verify

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "cer-pwd-sub", ClientID: "app"})
		ac.AuthState = ceremony.AuthStateLevel1Password

		res, err := op.Run(context.Background(), browser, passkeyOnlySettings, ac, "alice@example.com", "secret")
		require.NoError(t, err)
		assert.Equal(t, PasswordRestarted, res.Answer)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Empty(t, database.lookups)
		assert.Empty(t, recorder.calls)
		assert.Zero(t, browser.credentialFailures)
		assert.Empty(t, auditLogger.entries)
		assert.Zero(t, browser.rotations)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
		require.Len(t, browser.saves, 1)
	})

	t.Run("PasswordSubmission applies method account needs with generic dummy-hash refusal", func(t *testing.T) {
		database := &fakePasswordSubmissionDatabase{
			user: &record.User{ID: 31, Email: "alice@example.com", PasswordHash: "real-hash", Enabled: true, PhoneNumberVerified: false},
		}
		auditLogger := &fakeAuditLogger{}
		browser := &fakePasswordSubmissionBrowser{}
		recorder := &passwordVerifierRecorder{answer: true}

		op := NewPasswordSubmission(database, database, auditLogger).WithRegistry(reg)
		op.verifyPassword = recorder.verify

		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "cer-pwd-need", ClientID: "app"})
		ac.AuthState = ceremony.AuthStateLevel1Password

		res, err := op.Run(context.Background(), browser, &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}, ac, "alice@example.com", "secret")
		require.NoError(t, err)
		assert.Equal(t, PasswordRefused, res.Answer)
		require.Len(t, recorder.calls, 1)
		assert.Equal(t, testDummyHash, recorder.calls[0].hashedPassword, "unmet account need runs dummy hash comparison")
		assert.Equal(t, 1, browser.credentialFailures)
		assert.Zero(t, browser.rotations)
		assert.Empty(t, browser.saves)
	})
}

func (f *fakePasswordSubmissionDatabase) GetUserByUsername(ctx context.Context, tx *sql.Tx, username string) (*record.User, error) {
	return f.GetUserByEmail(ctx, tx, "username:"+username)
}

func (*fakePasswordSubmissionDatabase) ClientHasLogo(context.Context, *sql.Tx, int64) (bool, error) {
	return false, nil
}
