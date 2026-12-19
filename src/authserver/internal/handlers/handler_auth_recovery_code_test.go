package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	// recoveryCodeTyped is a code as a person might type it: upper case, a space for a hyphen.
	recoveryCodeTyped = "7KQ2 M9XH-4trw-b3np-j6vd-egac"
	// recoveryCodeNormalized is its 24 characters, lowered, with the space and the hyphens taken out;
	// the set stores their SHA-256 (decision 2).
	recoveryCodeNormalized = "7kq2m9xh4trwb3npj6vdegac"

	incorrectRecoveryCodeMessage = "That recovery code isn't right, or it was already used."
	recoveryCodeRequiredMessage  = "Enter one of your recovery codes."
)

func recoveryCodeHashForTest(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func recoveryCodePostRequest(code string) *http.Request {
	form := url.Values{}
	form.Add(ceremony.IDField, testCeremonyID)
	form.Add("recoveryCode", code)
	req := httptest.NewRequest(http.MethodPost, "/auth/recovery-code", strings.NewReader(form.Encode()))
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	return req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
}

// enrolledUserForRecovery is a user with an authenticator at generation 3.
func enrolledUserForRecovery(t *testing.T) *record.User {
	return &record.User{
		ID:                 1,
		Enabled:            true,
		OTPEnabled:         true,
		OTPSecretEncrypted: encryptOTPForTest(t, otpTestMintedSecret(t)),
		Level2Generation:   3,
	}
}

func (m otpStepMocks) recoveryPost() http.HandlerFunc {
	return buildAuthRecoveryCodePost(authOTPPostDeps{pageRenderer: m.pageRenderer, ceremonyStore: m.ceremonyStore, userSessionManager: m.userSessionManager, database: m.database, auditLogger: m.auditLogger})
}

func (m otpStepMocks) armRecoveryCeremony() *ceremony.AuthContext {
	ac := m.armOTPCeremony("")
	ac.AuthState = ceremony.AuthStateLevel2RecoveryCode
	m.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
	return ac
}

func TestHandleAuthRecoveryCodeGet(t *testing.T) {
	m := newOTPStepMocks(t)
	m.armRecoveryCeremony()
	m.armUser(&record.User{ID: 1, Enabled: true, OTPEnabled: true})

	req := httptest.NewRequest(http.MethodGet, "/auth/recovery-code?ceremony="+testCeremonyID, nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, AppName: "TestApp"}))
	rr := httptest.NewRecorder()

	m.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_recovery_code.html",
		mock.MatchedBy(func(bind map[string]interface{}) bool {
			return bind["ceremonyId"] == testCeremonyID && bind["error"] == nil
		})).Return(nil).Once()

	buildAuthRecoveryCodeGet(authOTPGetDeps{pageRenderer: m.pageRenderer, ceremonyStore: m.ceremonyStore, database: m.database, auditLogger: m.auditLogger}).ServeHTTP(rr, req)

	m.pageRenderer.AssertExpectations(t)
}

// A user with no authenticator has no codes, so the parameter changes nothing for them: they get
// the setup form, which links to no recovery-code form (decision 7).
func TestHandleAuthOTPGet_TheRecoveryCodeFormIsNeverTheSetupForm(t *testing.T) {
	m := newOTPStepMocks(t)
	m.armOTPCeremony(otpTestKeyURL(otpTestMintedSecret(t)))
	m.armUser(&record.User{ID: 1, Enabled: true, Email: "user@example.com"})
	m.armClient()

	m.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	req := httptest.NewRequest(http.MethodGet, "/auth/otp?ceremony="+testCeremonyID+"&form=recovery-code", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, AppName: "TestApp"}))
	rr := httptest.NewRecorder()

	m.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp_enrollment.html",
		mock.Anything).Return(nil).Once()

	m.get().ServeHTTP(rr, req)

	m.pageRenderer.AssertExpectations(t)
}

// An accepted recovery code claims the code by its hash, once, and the ceremony records
// recovery_code beside the password, tied to the generation of the authenticator the user was read
// with (decision 4), rotates the browser session's identifier before the save, and goes on to
// /auth/completed with no extra page (decision 7). The audit record says how many unused codes are
// left, never the code (decision 10). The mocks carry no step claim and no consecutive-failure
// write, so touching the authenticator fails the case.
func TestHandleAuthRecoveryCodePost_AnAcceptedRecoveryCodeSignsIn(t *testing.T) {
	logged := logtest.CaptureSlog(t)
	m := newOTPStepMocks(t)
	authContext := m.armRecoveryCeremony()
	authContext.Level1AuthCompleted = false
	authContext.AuthMethods = "pwd"
	sess := &record.UserSession{ID: 7, SessionIdentifier: otpProofSessionID, UserID: 1}
	m.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
		Return(sess, nil).Once()
	m.userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, mock.Anything).
		Return(true).Once()
	m.armUser(enrolledUserForRecovery(t))

	expectOTPWriteTransactions(m.database)
	expectUserRowLocked(m.database, enrolledUserForRecovery(t))
	m.database.On("TryUseUserRecoveryCode", mock.Anything, mock.Anything, int64(1),
		recoveryCodeHashForTest(recoveryCodeNormalized)).Return(true, nil).Once()
	m.database.On("CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, int64(1)).Return(9, nil).Once()
	m.auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessRecoveryCode, map[string]interface{}{
		"user_id":   int64(1),
		"remaining": 9,
	}).Return().Once()

	req := recoveryCodePostRequest(recoveryCodeTyped)
	req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), otpProofSessionID))
	rr := httptest.NewRecorder()

	saved := false
	m.ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once().
		Run(func(mock.Arguments) {
			assert.False(t, saved, "rotation must run before the auth context recording the code is saved")
		})
	m.ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
		return ac.AuthState == ceremony.AuthStateAuthenticationCompleted &&
			ac.AuthMethods == "pwd recovery_code" &&
			ac.Level2EvidenceGeneration != nil && *ac.Level2EvidenceGeneration == 3 &&
			ac.AuthenticatedAt != nil && !ac.AuthenticatedAt.IsZero() &&
			!ac.Level1AuthCompleted
	})).Return(nil).Once().Run(func(mock.Arguments) { saved = true })

	m.recoveryPost().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	assert.True(t, saved)
	assert.True(t, authContext.ClaimsLevel2())
	assertNoRecoveryCodeLogged(t, logged)
	m.database.AssertExpectations(t)
	m.auditLogger.AssertExpectations(t)
}

// An authenticator disabled after 100 wrong codes still lets a recovery code in, which is the
// self-service way out of the disable, and the count stays where it is: neither a correct
// recovery code nor a wrong one moves it (decision 6). The strict mocks hold both: neither
// IncrementUserOTPConsecutiveFailures nor any clear is armed.
func TestHandleAuthRecoveryCodePost_ARecoveryCodeWorksWhileTheAuthenticatorIsDisabled(t *testing.T) {
	t.Run("a correct code signs in", func(t *testing.T) {
		m := newOTPStepMocks(t)
		m.armRecoveryCeremony()
		user := enrolledUserForRecovery(t)
		user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
		m.armUser(user)

		expectOTPWriteTransactions(m.database)
		expectUserRowLocked(m.database, enrolledUserForRecovery(t))
		m.database.On("TryUseUserRecoveryCode", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(true, nil).Once()
		m.database.On("CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, int64(1)).Return(4, nil).Once()
		m.auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessRecoveryCode, mock.Anything).Return().Once()
		m.ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
		m.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		m.recoveryPost().ServeHTTP(rr, recoveryCodePostRequest(recoveryCodeTyped))

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.EqualValues(t, record.OTPConsecutiveFailureLimit, user.OTPConsecutiveFailures)
	})

	t.Run("a wrong code is refused and counts nothing against the authenticator", func(t *testing.T) {
		m := newOTPStepMocks(t)
		m.armRecoveryCeremony()
		user := enrolledUserForRecovery(t)
		user.OTPConsecutiveFailures = 7
		m.armUser(user)

		expectOTPWriteTransactions(m.database)
		held := enrolledUserForRecovery(t)
		held.RecoveryCodeConsecutiveFailures = 99
		expectUserRowLocked(m.database, held)
		m.database.On("TryUseUserRecoveryCode", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(false, nil).Once()
		m.database.On("IncrementUserRecoveryCodeConsecutiveFailures", mock.Anything, otpWriteTx, int64(1)).Return(true, nil).Once()
		m.auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesDisabled, map[string]interface{}{"user_id": int64(1)}).Return().Once()
		m.database.On("UserRecoveryCodeExists", mock.Anything, otpWriteTx, int64(1), mock.Anything).
			Return(false, nil).Once()
		m.auditLogger.On("Log", mock.Anything, audit.EventAuthFailedRecoveryCode, mock.Anything).Return().Once()

		req := recoveryCodePostRequest(recoveryCodeTyped)
		rr := httptest.NewRecorder()
		m.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_recovery_code.html",
			mock.Anything).Return(nil).Once()

		m.recoveryPost().ServeHTTP(rr, req)

		m.database.AssertNotCalled(t, "IncrementUserOTPConsecutiveFailures",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		m.pageRenderer.AssertExpectations(t)
	})
}

// A refused recovery code draws the recovery-code form again with its own message, the same for a
// code that was never in the set, one of a replaced set and one already used, so the submitter
// cannot tell which it was (decision 6). Only a used code of the current set is audited as a
// replay, beside the failure, and before it (decision 10). Nothing is saved.
func TestHandleAuthRecoveryCodePost_ARefusedRecoveryCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		// exists is whether the user's current set holds the code, used: false for a wrong code
		// and for one of a replaced set, whose rows are gone.
		exists bool
	}{
		{name: "a wrong code, or one of a replaced set", exists: false},
		{name: "a used code of the current set", exists: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := logtest.CaptureSlog(t)
			m := newOTPStepMocks(t)
			m.armRecoveryCeremony()
			m.armUser(enrolledUserForRecovery(t))

			hash := recoveryCodeHashForTest(recoveryCodeNormalized)
			expectOTPWriteTransactions(m.database)
			expectUserRowLocked(m.database, enrolledUserForRecovery(t))
			m.database.On("TryUseUserRecoveryCode", mock.Anything, mock.Anything, int64(1), hash).
				Return(false, nil).Once()
			m.database.On("IncrementUserRecoveryCodeConsecutiveFailures", mock.Anything, otpWriteTx, int64(1)).Return(false, nil).Once()
			m.database.On("UserRecoveryCodeExists", mock.Anything, otpWriteTx, int64(1), hash).
				Return(tc.exists, nil).Once()

			var events []string
			note := func(args mock.Arguments) { events = append(events, args.String(1)) }
			if tc.exists {
				m.auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodeReplayDetected, map[string]interface{}{
					"user_id": int64(1),
				}).Return().Once().Run(note)
			}
			m.auditLogger.On("Log", mock.Anything, audit.EventAuthFailedRecoveryCode, map[string]interface{}{
				"user_id": int64(1),
			}).Return().Once().Run(note)

			req := recoveryCodePostRequest(recoveryCodeTyped)
			rr := httptest.NewRecorder()
			m.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_recovery_code.html",
				mock.MatchedBy(func(bind map[string]interface{}) bool {
					return bind["error"] == incorrectRecoveryCodeMessage && bind["ceremonyId"] == testCeremonyID
				})).Return(nil).Once()

			m.recoveryPost().ServeHTTP(rr, req)

			if tc.exists {
				assert.Equal(t, []string{audit.EventRecoveryCodeReplayDetected, audit.EventAuthFailedRecoveryCode}, events)
			} else {
				assert.Equal(t, []string{audit.EventAuthFailedRecoveryCode}, events)
			}
			m.assertRefusalSavedNothing(t)
			assertNoRecoveryCodeLogged(t, logged)
			m.pageRenderer.AssertExpectations(t)
			m.auditLogger.AssertExpectations(t)
		})
	}
}

// A blank recovery-code form is asked for a code, on the recovery-code form, and nothing is looked
// up, charged or audited.
func TestHandleAuthRecoveryCodePost_ABlankRecoveryCodeIsAskedForOne(t *testing.T) {
	for _, blank := range []string{"", "  - -  "} {
		m := newOTPStepMocks(t)
		m.armRecoveryCeremony()
		m.armUser(enrolledUserForRecovery(t))

		req := recoveryCodePostRequest(blank)
		req.URL.RawQuery = "recoveryCode=ignored"
		rr := httptest.NewRecorder()
		m.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_recovery_code.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["error"] == recoveryCodeRequiredMessage
			})).Return(nil).Once()

		m.recoveryPost().ServeHTTP(rr, req)

		m.pageRenderer.AssertExpectations(t)
		m.assertRefusalSavedNothing(t)
	}
}

// Losing the last primary before submission restarts sign-in without spending the code.
func TestHandleAuthRecoveryCodePost_NoPrimary(t *testing.T) {
	m := newOTPStepMocks(t)
	ac := m.armRecoveryCeremony()
	m.armUser(&record.User{ID: 1, Enabled: true})
	m.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, ac).Return(nil).Once()
	rr := httptest.NewRecorder()
	m.recoveryPost().ServeHTTP(rr, recoveryCodePostRequest(recoveryCodeTyped))
	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Contains(t, rr.Header().Get("Location"), "/auth/level1")
}

// Wrong and used recovery codes charge the recovery_code tier. A correct one spends nothing.
// Driven through a real limiter for the reason TestHandleAuthRecoveryCodePost_SpendsTheLimiterBudgetOnFailuresOnly
// gives.
func TestHandleAuthRecoveryCodePost_RecoveryCodesSpendTheirBudgetOnFailuresOnly(t *testing.T) {
	const budget = 5

	newHandler := func(t *testing.T, used bool, exists bool) (http.Handler, *ceremony.AuthContext) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel2RecoveryCode
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(enrolledUserForRecovery(t), nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Maybe()
		expectOTPWriteTransactions(database)
		expectUserRowLocked(database, enrolledUserForRecovery(t))
		database.On("TryUseUserRecoveryCode", mock.Anything, mock.Anything, int64(1), mock.Anything).Return(used, nil)
		database.On("IncrementUserRecoveryCodeConsecutiveFailures", mock.Anything, otpWriteTx, int64(1)).Return(false, nil).Maybe()
		database.On("UserRecoveryCodeExists", mock.Anything, otpWriteTx, int64(1), mock.Anything).
			Return(exists, nil).Maybe()
		database.On("CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, int64(1)).Return(5, nil).Maybe()
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/auth_recovery_code.html", mock.Anything).Return(nil).Maybe()

		rateLimiter := newTestRateLimiter(ceremonyStore)
		handler := buildAuthRecoveryCodePost(authOTPPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			auditLogger:        auditLogger,
			credentialFailures: rateLimiter,
		})
		return rateLimiter.LimitMethod(signinmethods.IDRecoveryCode)(handler), authContext
	}

	post := func(handler http.Handler) int {
		req := recoveryCodePostRequest(recoveryCodeTyped)
		req.RemoteAddr = "203.0.113.7:5000"
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	for _, tc := range []struct {
		name   string
		exists bool
	}{
		{name: "wrong recovery codes fill the budget", exists: false},
		{name: "used recovery codes fill the budget", exists: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, _ := newHandler(t, false, tc.exists)
			for i := 0; i < budget; i++ {
				require.Equal(t, http.StatusOK, post(handler), "attempt %d should reach the handler", i+1)
			}
			assert.Equal(t, http.StatusTooManyRequests, post(handler),
				"attempt %d should be refused by the limiter", budget+1)
		})
	}

	t.Run("a correct recovery code spends nothing", func(t *testing.T) {
		handler, authContext := newHandler(t, true, true)
		for i := 0; i < budget*2; i++ {
			authContext.AuthState = ceremony.AuthStateLevel2RecoveryCode
			assert.Equal(t, http.StatusSeeOther, post(handler), "sign-in %d should succeed", i+1)
		}
	})
}

// assertRefusalSavedNothing is what a refused submission leaves: no rotation, no save.
func (m otpStepMocks) assertRefusalSavedNothing(t *testing.T) {
	t.Helper()
	m.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
	m.ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// assertNoRecoveryCodeLogged holds that no log record carries the code, as typed or as compared, or
// its hash (#257 decision 10).
func assertNoRecoveryCodeLogged(t *testing.T, logged *logtest.SlogCapture) {
	t.Helper()
	text := strings.ToLower(logged.Text())
	for _, secret := range []string{strings.ToLower(recoveryCodeTyped), recoveryCodeNormalized,
		recoveryCodeHashForTest(recoveryCodeNormalized), "egac"} {
		assert.NotContains(t, text, secret)
	}
}

// The former recovery field and query must never select another credential at /auth/otp.
func TestHandleAuthOTPPost_IgnoresRecoveryCode(t *testing.T) {
	m := newOTPStepMocks(t)
	m.armOTPCeremony("")
	m.armUser(enrolledUserForRecovery(t))
	m.armClient()
	req := recoveryCodePostRequest(recoveryCodeTyped)
	req.URL.Path = "/auth/otp"
	req.URL.RawQuery = "form=recovery-code"
	rr := httptest.NewRecorder()
	m.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp.html", mock.MatchedBy(func(bind map[string]any) bool { return bind["error"] != nil })).Return(nil).Once()
	m.post().ServeHTTP(rr, req)
	m.assertRefusalSavedNothing(t)
}
