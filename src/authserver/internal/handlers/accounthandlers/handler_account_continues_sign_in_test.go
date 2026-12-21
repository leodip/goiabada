package accounthandlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/sessionstore"
)

// Registration carries on the sign-in that started it (#622 decision 9). When the browser holds the
// sign-in the password page's Create an account link named, still at the password step, registering
// without verification, or activating from the emailed link, records the password the user chose on
// that sign-in as the password page does: the browser session's identifier rotated, then the
// sign-in saved past the password, and the browser sent on to the sign-in's next step. Anywhere else
// the pages are today's, but for the activation reached from a sign-in the browser does not hold,
// which tells the person to go back to the application.

// signInsHeld is the browser's sign-ins as registration and activation see them: the ones it holds,
// by id, and the writes that carry one on, recorded in the order they were made.
type signInsHeld struct {
	held      map[string]*ceremony.AuthContext
	steps     []string
	rotatedID string
	rotatedTo int64
	saved     *ceremony.AuthContext
	rotateErr error
}

func (s *signInsHeld) HeldAuthContext(_ *http.Request, ceremonyID string) (*ceremony.AuthContext, error) {
	if len(s.held) == 0 {
		return nil, ceremony.ErrNoAuthContext
	}
	authContext, ok := s.held[ceremonyID]
	if !ok {
		return nil, errs.WithStack(ceremony.ErrCeremonyNotHeld)
	}
	held := *authContext
	return &held, nil
}

func (s *signInsHeld) RegenerateSession(_ http.ResponseWriter, _ *http.Request, ceremonyID string, userID int64) error {
	s.steps = append(s.steps, "rotate")
	s.rotatedID, s.rotatedTo = ceremonyID, userID
	return s.rotateErr
}

func (s *signInsHeld) SaveAuthContext(_ http.ResponseWriter, _ *http.Request, authContext *ceremony.AuthContext) error {
	s.steps = append(s.steps, "save")
	saved := *authContext
	s.saved = &saved
	return nil
}

// atThePasswordStep is a sign-in for an app, at the step whose page has the Create an account link.
func atThePasswordStep() *ceremony.AuthContext {
	ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: aCeremonyID, ClientID: "shop"})
	ac.AuthState = ceremony.AuthStateLevel1Password
	return ac
}

// continuedSignIn is where a carried-on sign-in is sent: its next step after the password, naming it.
const continuedSignIn = testBaseURL + "/auth/level1completed?ceremony=" + aCeremonyID

const (
	newAccountEmail    = "newcomer@example.com"
	newAccountPassword = "Str0ngP4ss!"
	newAccountID       = int64(57)
)

// assertCarriedOn holds the sign-in to having been carried on for the new account: rotated, then
// saved past the password for it.
func assertCarriedOn(t *testing.T, signIns *signInsHeld) {
	t.Helper()
	assert.Equal(t, []string{"rotate", "save"}, signIns.steps, "the identifier is rotated before the save")
	assert.Equal(t, aCeremonyID, signIns.rotatedID)
	assert.Equal(t, newAccountID, signIns.rotatedTo)
	require.NotNil(t, signIns.saved)
	assert.Equal(t, ceremony.AuthStateLevel1Completed, signIns.saved.AuthState)
	assert.Equal(t, newAccountID, signIns.saved.UserID)
	assert.True(t, signIns.saved.Level1AuthCompleted)
	assert.Equal(t, "shop", signIns.saved.Request().ClientID)
}

// registerWithoutVerification is the register form submitted with a password, at the URL the
// Create an account link led to, query included.
func registerWithoutVerification(query string) *http.Request {
	form := url.Values{"email": {newAccountEmail}, "password": {newAccountPassword},
		"passwordConfirmation": {newAccountPassword}}
	req := httptest.NewRequest(http.MethodPost, "/account/register"+query, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req.WithContext(reqctx.WithSettings(req.Context(),
		&record.Settings{
			AppName:                 "TestApp",
			SelfRegistrationEnabled: true,
			SignInMethodsLevel1:     `["pwd"]`,
			SignInMethodsLevel2:     `["otp"]`,
		}))
}

// registration is HandleRegisterPost with the mocks a submission that creates an account calls.
type registration struct {
	pageRenderer *handlersmocks.PageRenderer
	auditLogger  *handlersmocks.AuditLogger
	audited      []string
	handler      http.HandlerFunc
}

func newRegistration(t *testing.T, signIns *signInsHeld) *registration {
	database := datamocks.NewDatabase(t)
	database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "shop").Return(&record.Client{ClientIdentifier: "shop"}, nil).Maybe()
	userCreator := accounthandlersmocks.NewUserCreator(t)
	emailValidator := accounthandlersmocks.NewEmailValidator(t)
	passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
	r := &registration{pageRenderer: handlersmocks.NewPageRenderer(t), auditLogger: handlersmocks.NewAuditLogger(t)}

	emailValidator.On("ValidateEmailAddress", newAccountEmail).Return(nil).Once()
	database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), newAccountEmail).Return(nil, nil).Once()
	database.On("GetPreRegistrationByEmail", mock.Anything, (*sql.Tx)(nil), newAccountEmail).Return(nil, nil).Once()
	passwordValidator.On("ValidatePassword", mock.Anything, newAccountPassword, mock.Anything).Return(nil).Once()
	userCreator.On("CreateUser", mock.Anything, mock.MatchedBy(func(input *usercreation.Input) bool {
		return input.Email == newAccountEmail
	})).Return(&usercreation.Result{User: &record.User{ID: newAccountID, Email: newAccountEmail, Enabled: true}}, nil).Once()
	r.auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		r.audited = append(r.audited, args.String(1))
	}).Return()

	r.handler = HandleRegisterPost(r.pageRenderer, signIns, legalDocumentsInEffect{}, database, userCreator,
		emailValidator, passwordValidator, accounthandlersmocks.NewEmailSender(t), r.auditLogger, &heldJobs{},
		testDataCipher, testBaseURL)
	return r
}

func TestHandleRegisterPost_CarriesOnTheSignInTheCreateAnAccountLinkNamed(t *testing.T) {
	for _, state := range []ceremony.AuthState{
		ceremony.AuthStateLevel1Password,
		ceremony.AuthStateLevel1Choice,
	} {
		t.Run(string(state), func(t *testing.T) {
			ac := atThePasswordStep()
			ac.AuthState = state
			signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: ac}}
			r := newRegistration(t, signIns)

			rr := httptest.NewRecorder()
			r.handler.ServeHTTP(rr, registerWithoutVerification("?ceremony="+aCeremonyID))

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, continuedSignIn, rr.Header().Get("Location"))
			assertCarriedOn(t, signIns)
			assert.Equal(t, []string{audit.EventCreatedUser, audit.EventAuthSuccessPwd}, r.audited)
			r.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestCarryOnSignIn_ClientExcludesPassword(t *testing.T) {
	user := &record.User{ID: newAccountID, Enabled: true, Email: newAccountEmail, PasswordHash: "hash"}

	t.Run("non-internal ceremony excludes password", func(t *testing.T) {
		// A stored exclusion can outlive the alternative that made it valid.
		// Registration still succeeds, but its password cannot carry on this sign-in.
		db := datamocks.NewDatabase(t)
		client := &record.Client{ClientIdentifier: "shop", DisabledSignInMethods: `["pwd"]`}
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "shop").Return(client, nil).Once()
		signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()}}
		proof := authflow.NewPasswordProof(handlersmocks.NewAuditLogger(t))
		req := registerWithoutVerification("?ceremony=" + aCeremonyID)
		rr := httptest.NewRecorder()

		continued := carryOnSignIn(rr, req, signIns, db, proof, testBaseURL, aCeremonyID, user)

		assert.False(t, continued)
		assert.Empty(t, signIns.steps)
		assert.Empty(t, rr.Header().Get("Location"))
	})

	t.Run("client-launched internal account ceremony excludes password", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		client := &record.Client{ClientIdentifier: "shop", DisabledSignInMethods: `["pwd"]`}
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "shop").Return(client, nil).Once()
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:        aCeremonyID,
			AccountReturnPath: "/account/profile",
			ClientID:          "shop",
		})
		ac.AuthState = ceremony.AuthStateLevel1Password
		signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: ac}}
		proof := authflow.NewPasswordProof(handlersmocks.NewAuditLogger(t))
		req := registerWithoutVerification("?ceremony=" + aCeremonyID)
		rr := httptest.NewRecorder()

		continued := carryOnSignIn(rr, req, signIns, db, proof, testBaseURL, aCeremonyID, user)

		assert.False(t, continued)
		assert.Empty(t, signIns.steps)
		assert.Empty(t, rr.Header().Get("Location"))
	})

	for _, tc := range []struct {
		name     string
		clientID string
		client   *record.Client
		readErr  error
	}{
		{"client not found", "shop", nil, nil},
		{"client lookup error", "shop", nil, errors.New("database unavailable")},
		{"empty client id on non-internal ceremony", "", nil, nil},
	} {
		t.Run("non-internal ceremony fails closed/"+tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), tc.clientID).
				Return(tc.client, tc.readErr).Once()
			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: aCeremonyID,
				ClientID:   tc.clientID,
			})
			ac.AuthState = ceremony.AuthStateLevel1Password
			signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: ac}}
			proof := authflow.NewPasswordProof(handlersmocks.NewAuditLogger(t))
			req := registerWithoutVerification("?ceremony=" + aCeremonyID)
			rr := httptest.NewRecorder()

			continued := carryOnSignIn(rr, req, signIns, db, proof, testBaseURL, aCeremonyID, user)

			assert.False(t, continued)
			assert.Empty(t, signIns.steps)
			assert.Empty(t, rr.Header().Get("Location"))
		})
	}
}

// Anywhere else registration answers today's "Account created" page, and writes nothing to the
// browser's sign-ins.
func TestHandleRegisterPost_KeepsTodaysPageWhenNoSignInIsCarriedOn(t *testing.T) {
	pastThePassword := atThePasswordStep()
	pastThePassword.AuthState = ceremony.AuthStateRequiresConsent

	tests := []struct {
		name      string
		query     string
		held      map[string]*ceremony.AuthContext
		rotateErr error
		wantSteps []string
	}{
		{"registration that did not start from a sign-in", "",
			map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()}, nil, nil},
		{"a sign-in the browser does not hold", "?ceremony=" + aCeremonyID,
			map[string]*ceremony.AuthContext{"another-sign-in-0123456789abcdef": atThePasswordStep()}, nil, nil},
		{"a browser holding no sign-in", "?ceremony=" + aCeremonyID, nil, nil, nil},
		{"a sign-in that has moved past the password step", "?ceremony=" + aCeremonyID,
			map[string]*ceremony.AuthContext{aCeremonyID: pastThePassword}, nil, nil},
		{"a sign-in the browser lost meanwhile", "?ceremony=" + aCeremonyID,
			map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()},
			errs.WithStack(ceremony.ErrCeremonyReplaced), []string{"rotate"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			signIns := &signInsHeld{held: tc.held, rotateErr: tc.rotateErr}
			r := newRegistration(t, signIns)
			r.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
				"/account_register_success.html", mock.MatchedBy(func(data map[string]interface{}) bool {
					return data["email"] == newAccountEmail && data["accountHubUrl"] == ""
				})).Return(nil).Once()

			rr := httptest.NewRecorder()
			r.handler.ServeHTTP(rr, registerWithoutVerification(tc.query))

			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, tc.wantSteps, signIns.steps)
			assert.Nil(t, signIns.saved, "the sign-in is not saved")
		})
	}
}

// With verification on, the emailed link carries the sign-in's id, so the activation can carry it
// on. The "check your email" page is bound with the address alone, as for every address.
func TestHandleRegisterPost_WithVerificationTheLinkCarriesTheSignIn(t *testing.T) {
	tests := []struct {
		name     string
		query    string
		wantLink func(code string) string
	}{
		{"the sign-in the Create an account link named", "?ceremony=" + aCeremonyID, func(code string) string {
			return testBaseURL + "/account/activate?ceremony=" + aCeremonyID + "&code=" + code
		}},
		{"no sign-in", "", func(code string) string {
			return testBaseURL + "/account/activate?code=" + code
		}},
		{"a value that is not a sign-in's id", "?ceremony=" + url.QueryEscape("https://evil.example/"), func(code string) string {
			return testBaseURL + "/account/activate?code=" + code
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newRegisterHarness(t)
			req := registrationRequest(registerSomeoneEmail)
			req.URL.RawQuery = strings.TrimPrefix(tc.query, "?")
			rr := httptest.NewRecorder()

			h.expectLookups(registerSomeoneEmail, nil, nil)
			page := h.expectCheckEmailPage(rr, req)
			var created *record.PreRegistration
			h.database.On("CreatePreRegistration", mock.Anything, h.expectRegistrationPolicy(), mock.AnythingOfType("*record.PreRegistration")).
				Run(func(args mock.Arguments) { created = args.Get(2).(*record.PreRegistration) }).Return(nil).Once()
			h.auditLogger.On("Log", mock.Anything, audit.EventRequestedRegistration, mock.Anything).Return().Once()
			var mailValues emailtemplate.Values
			h.pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.ActivationLink, mock.Anything).
				Run(func(args mock.Arguments) { mailValues = args.Get(2).(emailtemplate.Values) }).
				Return(emailtemplate.Message{Subject: "Activate your account", HTML: "activation mail"}, nil).Once()
			h.emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).
				Return(emaildelivery.SendResult{}, nil).Once()

			h.handler.ServeHTTP(rr, req)
			assert.Equal(t, map[string]interface{}{"email": registerSomeoneEmail}, *page,
				"the page says nothing of the sign-in, the same for every address")
			h.jobs.runAll(t, afterresponse.ClassRegistration)

			require.NotNil(t, created)
			code, err := testDataCipher.Decrypt(created.VerificationCodeEncrypted)
			require.NoError(t, err)
			assert.Equal(t, tc.wantLink(code), mailValues.Link)
		})
	}
}

// The link's first hop keeps the sign-in's id on the clean URL it redirects to, where the form posts,
// and drops the code; a value that is not an id is not carried.
func TestHandleActivateGet_TheLinkFollowedKeepsTheSignIn(t *testing.T) {
	const code = "the-emitted-code"
	tests := []struct {
		name         string
		ceremony     string
		wantLocation string
	}{
		{"a sign-in's id", aCeremonyID, emaillinks.AccountActivatePath + "?ceremony=" + aCeremonyID},
		{"a value that is not one", "not-an-id", emaillinks.AccountActivatePath},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			preReg, codeHash := preRegistrationWithCode(t, 7, activateTestEmail, code, time.Now().UTC().Add(-time.Minute))
			database.On("GetPreRegistrationByVerificationCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(preReg, nil).Once()

			handler := HandleActivateGet(handlersmocks.NewPageRenderer(t), newMarkerTestStore(), database,
				handlersmocks.NewAuditLogger(t), testDataCipher)
			target := emaillinks.AccountActivatePath + "?" + url.Values{"code": {code}, "ceremony": {tc.ceremony}}.Encode()
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, withSelfRegistration(httptest.NewRequest(http.MethodGet, target, nil), true))

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, tc.wantLocation, rr.Header().Get("Location"))
		})
	}
}

// postActivationTo is the choose-password form submitted with the marker the first hop left, to the
// clean URL it redirected to, query included.
func postActivationTo(t *testing.T, store *sessionstore.ConditionalStore, query string, id int64,
	codeHash string) *http.Request {
	t.Helper()
	marked := postActivationWithMarker(t, store, newAccountPassword, newAccountPassword, id, codeHash)
	if err := marked.ParseForm(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, emaillinks.AccountActivatePath+query,
		strings.NewReader(marked.PostForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range marked.Cookies() {
		req.AddCookie(c)
	}
	return req.WithContext(reqctx.WithSettings(req.Context(), activationSettings))
}

// activation is HandleActivatePost with the mocks a submission that creates the account calls.
type activation struct {
	pageRenderer *handlersmocks.PageRenderer
	store        *sessionstore.ConditionalStore
	codeHash     string
	audited      []string
	handler      http.HandlerFunc
}

func newActivation(t *testing.T, signIns *signInsHeld) *activation {
	const code = "the-emitted-code"
	database := datamocks.NewDatabase(t)
	database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "shop").Return(&record.Client{ClientIdentifier: "shop"}, nil).Maybe()
	userCreator := accounthandlersmocks.NewTransactionalUserCreator(t)
	passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	a := &activation{pageRenderer: handlersmocks.NewPageRenderer(t), store: newMarkerTestStore()}

	preReg, codeHash := preRegistrationWithCode(t, 7, activateTestEmail, code, time.Now().UTC())
	a.codeHash = codeHash
	database.On("GetPreRegistrationByVerificationCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(preReg, nil).Once()
	database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), activateTestEmail).Return(nil, nil).Once()
	passwordValidator.On("ValidatePassword", mock.Anything, newAccountPassword, mock.Anything).Return(nil).Once()
	datamocks.ExpectRunInTransaction(database, activationTx, func(string) {})
	database.On("DeletePreRegistrationHoldingCode", mock.Anything, activationTx, int64(7), codeHash).Return(true, nil).Once()
	userCreator.On("CreateUserInTransaction", mock.Anything, activationTx, mock.Anything).
		Return(&usercreation.Result{User: &record.User{ID: newAccountID, Email: activateTestEmail, Enabled: true, EmailVerified: true}}, nil).Once()
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		a.audited = append(a.audited, args.String(1))
	}).Return()

	a.handler = HandleActivatePost(a.pageRenderer, a.store, signIns, database, userCreator, passwordValidator,
		auditLogger, testBaseURL)
	return a
}

func TestHandleActivatePost_CarriesOnTheSignInTheLinkNamed(t *testing.T) {
	signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()}}
	a := newActivation(t, signIns)

	rr := httptest.NewRecorder()
	sent := postActivationTo(t, a.store, "?ceremony="+aCeremonyID, 7, a.codeHash)
	a.handler.ServeHTTP(rr, sent)

	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, continuedSignIn, rr.Header().Get("Location"))
	assertCarriedOn(t, signIns)
	assert.Equal(t, []string{audit.EventCreatedUser, audit.EventActivatedAccount, audit.EventAuthSuccessPwd}, a.audited)
	a.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)

	_, rejection, err := emaillinks.GetLinkMarker(a.store, nextBrowserRequest(t, sent, rr, activationCleanGetRequest),
		emaillinks.LinkMarkerFlowAccountActivate)
	require.NoError(t, err)
	assert.Equal(t, emaillinks.LinkMarkerMissing, rejection, "the link's marker is cleared all the same")
}

// The account is activated whatever becomes of the sign-in. Reached from one the browser does not
// hold, the page tells the person to go back to the application; reached from none, it is today's.
func TestHandleActivatePost_ActivatesWhereTheSignInIsNotHeld(t *testing.T) {
	pastThePassword := atThePasswordStep()
	pastThePassword.AuthState = ceremony.AuthStateRequiresConsent

	tests := []struct {
		name            string
		query           string
		held            map[string]*ceremony.AuthContext
		rotateErr       error
		wantReturnToApp bool
	}{
		{"a link opened in another browser", "?ceremony=" + aCeremonyID, nil, nil, true},
		{"a sign-in this browser no longer holds", "?ceremony=" + aCeremonyID,
			map[string]*ceremony.AuthContext{"another-sign-in-0123456789abcdef": atThePasswordStep()}, nil, true},
		{"a sign-in that has moved past the password step", "?ceremony=" + aCeremonyID,
			map[string]*ceremony.AuthContext{aCeremonyID: pastThePassword}, nil, true},
		{"a sign-in the browser lost meanwhile", "?ceremony=" + aCeremonyID,
			map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()},
			errs.WithStack(ceremony.ErrCeremonyReplaced), true},
		{"registration that did not start from a sign-in", "",
			map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()}, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			signIns := &signInsHeld{held: tc.held, rotateErr: tc.rotateErr}
			a := newActivation(t, signIns)
			var bound map[string]interface{}
			a.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
				"/account_register_activation_result.html", mock.Anything).
				Run(func(args mock.Arguments) { bound = args.Get(4).(map[string]interface{}) }).Return(nil).Once()

			rr := httptest.NewRecorder()
			a.handler.ServeHTTP(rr, postActivationTo(t, a.store, tc.query, 7, a.codeHash))

			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, map[string]interface{}{
				"email":         activateTestEmail,
				"accountHubUrl": "",
				"returnToApp":   tc.wantReturnToApp,
			}, bound)
			assert.Contains(t, a.audited, audit.EventActivatedAccount, "the account is activated")
			assert.Nil(t, signIns.saved, "the sign-in is not saved")
		})
	}
}

// A completed password reset carries on the sign-in the link named with the new authentication
// generation the revocation sweep produced (#812 decision 10), and refuses to carry on when the
// locked account read is disabled.
func TestHandleResetPasswordPost_CarriesOnTheSignInTheLinkNamed(t *testing.T) {
	const code = "the-reset-code"
	codeHash := hashutil.HashString(code)

	postResetTo := func(t *testing.T, store *sessionstore.ConditionalStore, query string) *http.Request {
		t.Helper()
		marked := postWithMarker(t, store, newAccountPassword, newAccountPassword,
			emaillinks.LinkMarkerFlowResetPassword, newAccountID, codeHash)
		require.NoError(t, marked.ParseForm())
		req := newResetPost(emaillinks.ResetPasswordPath+query, strings.NewReader(marked.PostForm.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range marked.Cookies() {
			req.AddCookie(c)
		}
		return req
	}

	setupReset := func(t *testing.T, signIns *signInsHeld, lockedEnabled bool) (*handlersmocks.PageRenderer, *sessionstore.ConditionalStore, *[]string, http.HandlerFunc) {
		t.Helper()
		pageRenderer := handlersmocks.NewPageRenderer(t)
		store := newMarkerTestStore()
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "shop").Return(&record.Client{ClientIdentifier: "shop"}, nil).Maybe()
		passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		preUser := &record.User{
			ID:                     newAccountID,
			Email:                  activateTestEmail,
			Enabled:                true,
			EmailVerified:          true,
			AuthStateGeneration:    4,
			Level2Generation:       2,
			PasswordHash:           "old-password-hash",
			ForgotPasswordCodeHash: codeHash,
			ForgotPasswordCodeIssuedAt: sql.NullTime{
				Time:  time.Now().UTC().Add(-time.Minute),
				Valid: true,
			},
		}
		lockedUser := *preUser
		lockedUser.Enabled = lockedEnabled

		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(preUser, nil).Once()
		passwordValidator.On("ValidatePassword", mock.Anything, newAccountPassword, mock.Anything).Return(nil).Once()
		stubRevocationSweepTx(database, newAccountID, 5)
		database.On("AcquireUserRow", mock.Anything, revokeTx, newAccountID).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, revokeTx, newAccountID).Return(&lockedUser, nil).Once()
		database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, newAccountID, codeHash, mock.AnythingOfType("string")).
			Return(true, nil).Once()

		audited := &[]string{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			*audited = append(*audited, args.String(1))
		}).Return()

		handler := HandleResetPasswordPost(pageRenderer, store, signIns, database, passwordValidator, auditLogger,
			testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
		return pageRenderer, store, audited, handler
	}

	t.Run("carries on the sign-in with the new auth state generation", func(t *testing.T) {
		signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()}}
		pageRenderer, store, audited, handler := setupReset(t, signIns, true)

		rr := httptest.NewRecorder()
		sent := postResetTo(t, store, "?ceremony="+aCeremonyID)
		handler.ServeHTTP(rr, sent)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, continuedSignIn, rr.Header().Get("Location"))
		assertCarriedOn(t, signIns)
		assert.Equal(t, int64(5), signIns.saved.AuthStateGeneration,
			"the carried-on sign-in must record the post-revocation generation")
		require.NotNil(t, signIns.saved.Level2Generation)
		assert.Equal(t, int64(2), *signIns.saved.Level2Generation)
		assert.Contains(t, *audited, audit.EventAuthSuccessPwd)
		pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		_, rejection, err := emaillinks.GetLinkMarker(store, nextBrowserRequest(t, sent, rr, resetCleanGetRequest),
			emaillinks.LinkMarkerFlowResetPassword)
		require.NoError(t, err)
		assert.Equal(t, emaillinks.LinkMarkerMissing, rejection, "the link's marker is cleared all the same")
	})

	t.Run("a concurrently disabled account does not carry on the sign-in", func(t *testing.T) {
		signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()}}
		pageRenderer, store, audited, handler := setupReset(t, signIns, false)
		var bound map[string]interface{}
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/reset_password.html", mock.Anything).
			Run(func(args mock.Arguments) { bound = args.Get(4).(map[string]interface{}) }).Return(nil).Once()

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, postResetTo(t, store, "?ceremony="+aCeremonyID))

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, map[string]interface{}{
			"passwordReset": true,
			"email":         activateTestEmail,
			"accountHubUrl": "",
			"returnToApp":   true,
		}, bound)
		assert.Empty(t, signIns.steps, "a disabled account must not rotate or save the sign-in")
		assert.Nil(t, signIns.saved)
		assert.NotContains(t, *audited, audit.EventAuthSuccessPwd)
	})

	t.Run("does not carry on the sign-in when active settings are unusable", func(t *testing.T) {
		signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: atThePasswordStep()}}
		reg := newRegistration(t, signIns)
		reg.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/account_register_success.html", mock.Anything).Return(nil).Once()

		req := registerWithoutVerification("?ceremony=" + aCeremonyID)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
			AppName:                 "TestApp",
			SelfRegistrationEnabled: true,
			SignInMethodsLevel1:     `[]`,
			SignInMethodsLevel2:     `["otp"]`,
		}))
		rr := httptest.NewRecorder()
		reg.handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, signIns.steps, "unusable sign-in methods must not continue password sign-in")
		assert.Nil(t, signIns.saved)
		assert.NotContains(t, reg.audited, audit.EventAuthSuccessPwd)
	})

	t.Run("carries on a direct Account Hub ceremony with no client identifier", func(t *testing.T) {
		hubStep := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:        aCeremonyID,
			AccountReturnPath: "/account?signed_in_again=1",
		})
		hubStep.AuthState = ceremony.AuthStateLevel1Password
		signIns := &signInsHeld{held: map[string]*ceremony.AuthContext{aCeremonyID: hubStep}}
		reg := newRegistration(t, signIns)

		rr := httptest.NewRecorder()
		reg.handler.ServeHTTP(rr, registerWithoutVerification("?ceremony="+aCeremonyID))

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, continuedSignIn, rr.Header().Get("Location"))
		assert.Equal(t, []string{"rotate", "save"}, signIns.steps)
		require.NotNil(t, signIns.saved)
		assert.Equal(t, ceremony.AuthStateLevel1Completed, signIns.saved.AuthState)
		assert.Equal(t, newAccountID, signIns.saved.UserID)
		assert.Equal(t, "/account?signed_in_again=1", signIns.saved.Request().AccountReturnPath)
		assert.Contains(t, reg.audited, audit.EventAuthSuccessPwd)
	})
}
