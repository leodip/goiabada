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

type clientPolicyCompletionSessions struct {
	spyCompletionSessions
	validity sessionValidity
}

func (s *clientPolicyCompletionSessions) HasValidUserSession(sess *record.UserSession, idleTimeout, maxLifetime int, maxAge *int64) bool {
	return s.validity.HasValidUserSession(sess, idleTimeout, maxLifetime, maxAge)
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

	for _, tc := range []struct {
		name   string
		prompt string
	}{
		{"silent SSO", "none"},
		{"interactive SSO", ""},
	} {
		t.Run("issuance rechecks the client after "+tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&client, nil).Once()
			db.EXPECT().ClientLoadRedirectURIs(mock.Anything, (*sql.Tx)(nil), &client).Return(nil).Once()
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid").Return(&session, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(&user, nil).Once()
			issueReq := req
			issueReq.Prompt = tc.prompt
			ac := ceremony.NewAuthContext(issueReq)
			ac.SetScope("openid")
			ac.AdoptSession(&session)
			ac.AuthenticatedAt = &otpTime
			ac.AuthState = ceremony.AuthStateReadyToIssueCode
			codes := &activePolicyCodeIssuerStub{}
			op := NewIssuance(db, codes, &activePolicyImplicitIssuerStub{}, fakeSessionValidity{valid: true},
				passThroughScopes{}, &fakeAuditLogger{}, activePolicyTokenMetricsStub{}, rb).WithRegistry(reg).WithNow(clock)
			res, err := op.Run(ctx, &activePolicyBrowserStub{}, settings, ac, "sid")
			require.NoError(t, err)
			if tc.prompt == "none" {
				require.NotNil(t, res.ClientError)
				assert.Equal(t, oidc.ErrorInteractionRequired, res.ClientError.Code)
			} else {
				assert.Nil(t, res.ClientError)
				assert.Equal(t, "/auth/level1", res.NextStep)
			}
			assert.Zero(t, codes.called)
		})
	}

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

	for _, tc := range []struct {
		name      string
		targetACR record.ACRLevel
		maxAge    string
		readsUser bool
	}{
		{"adopted session mandatory target without max_age", record.ACRLevel2Mandatory, "", true},
		{"adopted session level-1 target with max_age satisfied only by excluded OTP", record.ACRLevel1, "60", false},
	} {
		t.Run("completion/"+tc.name, func(t *testing.T) {
			app := client
			app.DefaultACRLevel = tc.targetACR
			db := datamocks.NewDatabase(t)
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid").Return(&session, nil).Once()
			db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), &session).Return(nil).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&app, nil).Once()
			if tc.readsUser {
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(&user, nil).Once()
			}
			adoptedReq := req
			adoptedReq.MaxAge = tc.maxAge
			adoptedReq.SetTargetACRLevel(tc.targetACR)
			ac := ceremony.NewAuthContext(adoptedReq)
			ac.SetScope("openid")
			ac.AdoptSession(&session)
			ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			sessions := &clientPolicyCompletionSessions{
				validity: usersession.NewManager(db).WithNow(clock),
			}
			op := NewCompletion(db, sessions, &fakeAuditLogger{}, passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rb).
				WithRegistry(reg).WithNow(clock)
			res, err := op.Run(ctx, &spyCompletionBrowser{}, settings, ac, "sid", "127.0.0.1")
			require.NoError(t, err)
			assert.Equal(t, "/auth/level1", res.NextStep)
			assert.False(t, sessions.bindCalled)
			assert.False(t, sessions.startCalled)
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
		res, err := op.Run(ctx, &fakeOTPSubmissionBrowser{}, settings, ac, "")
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

	t.Run("password prompt refuses unusable client policy without lookup or save", func(t *testing.T) {
		app := client
		app.DisabledSignInMethods = `["otp","security_key"]`
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&app, nil).Once()
		saver := &spyLevel1StepSaver{}
		ac := ceremony.NewAuthContext(req)
		ac.AuthState = ceremony.AuthStateLevel1Password
		res, err := NewPasswordPrompt(db).WithRegistry(reg).Run(ctx, saver, settings, ac)
		require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
		assert.Empty(t, res.NextStep)
		assert.Nil(t, res.Display)
		assert.Empty(t, saver.saves)
		assert.Equal(t, ceremony.AuthStateLevel1Password, ac.AuthState)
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

	t.Run("password submission refuses unusable client policy before lookup or save", func(t *testing.T) {
		db := &fakePasswordSubmissionDatabase{client: client}
		db.client.DisabledSignInMethods = `["otp","security_key"]`
		browser := &fakePasswordSubmissionBrowser{}
		ac := ceremony.NewAuthContext(req)
		ac.AuthState = ceremony.AuthStateLevel1Password
		op := NewPasswordSubmission(db, db, &fakeAuditLogger{}).WithRegistry(reg)
		_, err := op.Run(ctx, browser, settings, ac, "alice@example.com", "secret")
		require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
		assert.Empty(t, db.lookups)
		assert.Empty(t, browser.saves)
		assert.Zero(t, browser.rotations)
		assert.Zero(t, browser.credentialFailures)
		assert.Equal(t, ceremony.AuthStateLevel1Password, ac.AuthState)
	})
}
