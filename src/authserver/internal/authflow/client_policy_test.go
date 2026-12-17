package authflow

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
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type allowRedirect struct{}

func (allowRedirect) RedirectWillBeEmitted(context.Context, *record.Client, string, string, string) bool {
	return true
}

// The deployment prefers password and OTP. Both are held, and the synthetic
// passkey and security key leave a usable alternative at each level (#1111).
func TestClientPolicy(t *testing.T) {
	ctx := context.Background()
	reg := activePolicyMultiMethodRegistry(t)
	rb := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	passwordTime, otpTime := now.Add(-5*time.Minute), now.Add(-10*time.Second)
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd","passkey"]`,
		SignInMethodsLevel2:             `["otp","security_key"]`,
	}
	client := record.Client{
		ID: 1, ClientIdentifier: "app", Enabled: true, AuthorizationCodeEnabled: true,
		RedirectURIs:    []record.RedirectURI{{URI: "https://app.example/cb"}},
		DefaultACRLevel: record.ACRLevel2Mandatory, DisabledSignInMethods: `["otp"]`,
	}
	user := record.User{
		ID: 7, Enabled: true, PasswordHash: "hash", Username: "has-passkey", OTPEnabled: true,
		EmailVerified: true, AuthStateGeneration: 1, Level2Generation: 2,
	}
	session := record.UserSession{
		ID: 1, SessionIdentifier: "sid", UserID: user.ID, User: user,
		Started: passwordTime, LastAccessed: otpTime, Level1AuthTime: passwordTime, AuthTime: otpTime,
		AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
		AuthStateGeneration: user.AuthStateGeneration, Level2Generation: user.Level2Generation,
	}
	req := ceremony.Request{
		CeremonyID: "cer", ClientID: "app", RedirectURI: "https://app.example/cb",
		ResponseType: "code", RequestedScope: "openid",
	}
	req.SetTargetACRLevel(client.DefaultACRLevel)
	silent := req
	silent.Prompt = "none"

	// Only the OTP is within max_age. The same session takes the SSO route
	// for a client following deployment defaults.
	for _, tc := range []struct{ name, disabled, next string }{
		{"default", "", "/auth/level1completed"},
		{"excludes OTP", `["otp"]`, "/auth/level1"},
	} {
		t.Run("authorization/"+tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			app := client
			app.DisabledSignInMethods = tc.disabled
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&app, nil).Once()
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid").Return(&session, nil).Once()
			db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), &session).Return(nil).Maybe()
			validator := acceptingAddressValidator(t)
			validator.On("ValidateUnsupportedRequestParameters", mock.Anything).Return(nil).Once()
			validator.On("ValidateRequest", mock.Anything).Return(nil).Once()
			validator.On("ValidateScopes", mock.Anything, "openid").Return(nil).Once()
			validator.On("ValidatePrompt", "").Return("", nil).Once()
			op := NewAuthorization(db, usersession.NewManager(db).WithNow(clock), validator, nil,
				allowRedirect{}, &fakeAuditLogger{}, nil, rb).WithRegistry(reg)
			params := formPostParams("code", "", req.RedirectURI)
			params.Set("client_id", "app")
			params.Set("max_age", "60")
			res, err := op.Run(ctx, &activePolicyBrowserStub{}, settings, params, AuthorizeArrival{SessionIdentifier: "sid"})
			require.NoError(t, err)
			assert.Equal(t, tc.next, res.NextStep)
		})
	}

	t.Run("silent authentication requires an accepted second proof", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid").Return(&session, nil).Once()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), &session).Return(nil).Once()
		ac := ceremony.NewAuthContext(silent)
		ac.SetScope("openid")
		sessions := &activePolicySilentSessionsStub{valid: true}
		op := NewSilentAuthentication(db, sessions, passThroughScopes{}, &fakeAuditLogger{}, noLegalDocuments{}, rb).
			WithRegistry(reg).WithNow(clock)
		res, err := op.Run(ctx, &activePolicyBrowserStub{}, settings, ac, &client, "sid", "127.0.0.1")
		require.NoError(t, err)
		require.NotNil(t, res.Refusal)
		assert.Equal(t, oidc.ErrorInteractionRequired, res.Refusal.Code)
		assert.Zero(t, sessions.bumped)
	})

	t.Run("issuance rechecks the client after silent SSO", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&client, nil).Once()
		db.EXPECT().ClientLoadRedirectURIs(mock.Anything, (*sql.Tx)(nil), &client).Return(nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid").Return(&session, nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(&user, nil).Once()
		ac := ceremony.NewAuthContext(silent)
		ac.SetScope("openid")
		ac.AdoptSession(&session)
		ac.AuthenticatedAt = &otpTime
		ac.AuthState = ceremony.AuthStateReadyToIssueCode
		codes := &activePolicyCodeIssuerStub{}
		op := NewIssuance(db, codes, &activePolicyImplicitIssuerStub{}, fakeSessionValidity{valid: true},
			passThroughScopes{}, &fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rb).WithRegistry(reg).WithNow(clock)
		res, err := op.Run(ctx, &activePolicyBrowserStub{}, settings, ac, "sid")
		require.NoError(t, err)
		require.NotNil(t, res.ClientError)
		assert.Equal(t, oidc.ErrorInteractionRequired, res.ClientError.Code)
		assert.Zero(t, codes.called)
	})

	for _, tc := range []struct{ name, disabled, next string }{
		{"fresh OTP accepted", "", "/auth/issue"},
		{"fresh OTP excluded", `["otp"]`, "/auth/level1"},
	} {
		t.Run("completion/"+tc.name, func(t *testing.T) {
			app := client
			app.DisabledSignInMethods = tc.disabled
			db := datamocks.NewDatabase(t)
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Once()
			db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&app, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(&user, nil).Once()
			db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(nil, nil).Maybe()
			ac := ceremony.NewAuthContext(req)
			ac.SetScope("openid")
			ac.RecordLevel1Verified(signinmethods.IDPassword, &user, passwordTime)
			ac.RecordLevel2Verified(signinmethods.IDOTP, otpTime, user.Level2Generation, false)
			ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			created := session
			sessions := &spyCompletionSessions{startedSession: &created}
			op := NewCompletion(db, sessions, &fakeAuditLogger{}, passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rb).
				WithRegistry(reg).WithNow(clock)
			res, err := op.Run(ctx, &spyCompletionBrowser{}, settings, ac, "", "127.0.0.1")
			require.NoError(t, err)
			assert.Equal(t, tc.next, res.NextStep)
			assert.Equal(t, tc.disabled == "", sessions.startCalled)
			assert.False(t, sessions.bindCalled)
		})
	}

	for _, tc := range []struct{ name, maxAge, next string }{
		{"second proof excluded", "", "/auth/level2"},
		{"only excluded proof within max_age", "60", "/auth/level1"},
	} {
		t.Run("level 1 completion/"+tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid").Return(&session, nil).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&client, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(&user, nil).Maybe()
			request := req
			request.MaxAge = tc.maxAge
			ac := ceremony.NewAuthContext(request)
			ac.AdoptSession(&session)
			ac.AuthState = ceremony.AuthStateLevel1ExistingSession
			op := NewLevel1Completion(db, usersession.NewManager(db).WithNow(clock), &fakeAuditLogger{}, rb).
				WithRegistry(reg).WithNow(clock)
			res, err := op.Run(ctx, &activePolicyBrowserStub{}, settings, ac, "sid")
			require.NoError(t, err)
			assert.Equal(t, tc.next, res.NextStep)
		})
	}

	afterPassword := func(t *testing.T, state ceremony.AuthState) (*datamocks.Database, *ceremony.AuthContext) {
		t.Helper()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(&user, nil).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&client, nil).Once()
		ac := ceremony.NewAuthContext(req)
		ac.RecordLevel1Verified(signinmethods.IDPassword, &user, passwordTime)
		ac.AuthState = state
		return db, ac
	}

	t.Run("level 2 selection skips the preferred OTP", func(t *testing.T) {
		db, ac := afterPassword(t, ceremony.AuthStateRequiresLevel2)
		op := NewLevel2Selection(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, rb).
			WithRegistry(reg).WithNow(clock)
		res, err := op.Run(ctx, &activePolicyBrowserStub{}, settings, ac, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/key", res.NextStep)
	})

	t.Run("OTP prompt restarts", func(t *testing.T) {
		db, ac := afterPassword(t, ceremony.AuthStateLevel2OTP)
		op := NewOTPPrompt(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, nil, rb).
			WithRegistry(reg).WithNow(clock)
		res, err := op.Run(ctx, &fakeOTPSubmissionBrowser{}, settings, ac, "", false)
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
	})

	t.Run("OTP submission restarts before reading the form", func(t *testing.T) {
		db, ac := afterPassword(t, ceremony.AuthStateLevel2OTP)
		op := NewOTPSubmission(db, db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, nil, rb).
			WithRegistry(reg).WithNow(clock)
		res, err := op.Run(ctx, &fakeOTPSubmissionBrowser{}, settings, ac, "", func() OTPFormSubmission {
			t.Fatal("read an excluded OTP")
			return OTPFormSubmission{}
		})
		require.NoError(t, err)
		assert.Equal(t, OTPRestarted, res.Answer)
		assert.Equal(t, "/auth/level1", res.NextStep)
	})

	t.Run("password prompt restarts", func(t *testing.T) {
		app := client
		app.DisabledSignInMethods = `["pwd"]`
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&app, nil).Once()
		ac := ceremony.NewAuthContext(req)
		ac.AuthState = ceremony.AuthStateLevel1Password
		res, err := NewPasswordPrompt(db).WithRegistry(reg).Run(ctx, &spyLevel1StepSaver{}, settings, ac)
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Nil(t, res.Display)
	})

	t.Run("password submission restarts before lookup", func(t *testing.T) {
		db := &fakePasswordSubmissionDatabase{client: client}
		db.client.DisabledSignInMethods = `["pwd"]`
		ac := ceremony.NewAuthContext(req)
		ac.AuthState = ceremony.AuthStateLevel1Password
		op := NewPasswordSubmission(db, db, &fakeAuditLogger{}).WithRegistry(reg)
		res, err := op.Run(ctx, &fakePasswordSubmissionBrowser{}, settings, ac, "alice@example.com", "secret")
		require.NoError(t, err)
		assert.Equal(t, PasswordRestarted, res.Answer)
		assert.Empty(t, db.lookups)
	})
}
