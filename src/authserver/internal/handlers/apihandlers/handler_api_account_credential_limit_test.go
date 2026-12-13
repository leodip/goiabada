package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	accounthandlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// unlimitedCredentials stands in for the limiter wherever a case invokes one of these
// handlers directly instead of through its middleware. Marking a failure means converting a
// reservation the middleware placed on the request, and a bare httptest request carries
// none, so the real middleware would be a no-op at those call sites too. Naming it says so
// rather than leaving a reader to work it out; the wiring itself is what this file pins.
type unlimitedCredentials struct{}

func (unlimitedCredentials) RecordCredentialFailure(*http.Request) {}

// credentialEnv is the three handlers that verify the account password, each behind the one
// LimitAccountPassword middleware that routes.go wraps them all in. One middleware instance
// is what makes the budget shared, and driving the handlers through it is the point of this
// seam: the reservation lives in the request context, so a handler called directly has
// nothing to convert and every assertion below would pass while proving nothing (#219).
type credentialEnv struct {
	password http.Handler
	otp      http.Handler
	email    http.Handler
	// recoveryCodes is POST /api/v1/account/otp/recovery-codes, a new set behind the same
	// password (#257 decision 8).
	recoveryCodes http.Handler
	database      *datamocks.Database
}

const (
	credentialSubject  = "66666666-6666-6666-6666-666666666666"
	credentialPassword = "C0rrect!Pass"
	credentialEmail    = "credential@example.com"
)

func newCredentialEnv(t *testing.T) *credentialEnv {
	t.Helper()

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	hash, err := passwordhash.Hash(credentialPassword)
	require.NoError(t, err)
	// OTPEnabled false, so the OTP route's enable branch is the one reached past the password
	// check, and part way through an enrolment, so a wrong code there is refused for being wrong
	// rather than for there being nothing to enrol. Without the pending pair every OTP attempt
	// below would stop at OTP_ENROLLMENT_NOT_PENDING, which is not the branch this seam is about
	// (#247). Nothing here gets as far as a write.
	ciphertext, issuedAt := pendingEnrollment(t, otpTestKeyURL, time.Now().UTC())
	user := &record.User{
		ID: 91, Enabled: true, PasswordHash: hash, OTPEnabled: false, Email: credentialEmail,
		OTPEnrollmentSecretEncrypted: ciphertext,
		OTPEnrollmentIssuedAt:        issuedAt,
	}

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), credentialSubject).Return(user, nil).Maybe()
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()

	rateLimiter := middleware.NewRateLimiter(nil, unusedRenderer{t}, nil, nil, true, nil, metrics.NewRegistry())

	return &credentialEnv{
		password: rateLimiter.LimitAccountPassword(
			HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, rateLimiter,
				heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{})),
		otp: rateLimiter.LimitAccountPassword(
			HandleAccountOTPPut(database, auditLogger, rateLimiter, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient)),
		email: rateLimiter.LimitAccountPassword(
			HandleAccountEmailPut(handlersmocks.NewPageRenderer(t), database, accountvalidation.NewEmailValidator(database),
				accounthandlersmocks.NewEmailSender(t), auditLogger, rateLimiter, testDataCipher, testAdminConsoleBaseURL)),
		recoveryCodes: rateLimiter.LimitAccountPassword(
			HandleAccountRecoveryCodesPost(database, auditLogger, rateLimiter, heldNotifier(t, &heldJobs{}))),
		database: database,
	}
}

// putPassword submits one password change and reports the response.
func (e *credentialEnv) putPassword(t *testing.T, current, next string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"currentPassword": current, "newPassword": next})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/password", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:5000"
	// The password validator reads the policy straight off the context and panics on the type
	// assertion without it, and middleware.Settings puts it there in production.
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{PasswordPolicy: record.PasswordPolicyLow})
	req = setTokenContextWithClaims(req.WithContext(ctx),
		map[string]interface{}{"sub": credentialSubject})

	rr := httptest.NewRecorder()
	e.password.ServeHTTP(rr, req)
	return rr
}

// putOTP submits one OTP enable attempt and reports the response. The code is what the enable
// branch checks after the password, and it is deliberately outside the budget.
func (e *credentialEnv) putOTP(t *testing.T, password, code string) *httptest.ResponseRecorder {
	t.Helper()
	// No secretKey. Since #247 the endpoint refuses a request carrying one before it looks at the
	// password, so sending it here would take every attempt below out of the budget entirely and
	// this case would be measuring nothing.
	body, err := json.Marshal(map[string]interface{}{
		"enabled":  true,
		"password": password,
		"otpCode":  code,
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/otp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:5000"
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": credentialSubject})

	rr := httptest.NewRecorder()
	e.otp.ServeHTTP(rr, req)
	return rr
}

// putEmail submits one email change and reports the response. Nothing here gets as far as the
// address: a wrong or empty password stops before it, and a right one is only ever sent with the
// account's own address, which is answered without a write (#404 decision 10).
func (e *credentialEnv) putEmail(t *testing.T, password, email string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"email": email, "currentPassword": password})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/email", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:5000"
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"})
	req = setTokenContextWithClaims(req.WithContext(ctx), map[string]interface{}{"sub": credentialSubject})

	rr := httptest.NewRecorder()
	e.email.ServeHTTP(rr, req)
	return rr
}

// postRecoveryCodes asks for one new set of recovery codes and reports the response. The env's user
// has no authenticator, so a right password is answered OTP_NOT_ENABLED with nothing written.
func (e *credentialEnv) postRecoveryCodes(t *testing.T, password string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"password": password})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/otp/recovery-codes", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:5000"
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": credentialSubject})

	rr := httptest.NewRecorder()
	e.recoveryCodes.ServeHTTP(rr, req)
	return rr
}

// TestAccountCredentialBudget_TheNewSetOfRecoveryCodesSpendsTheSameBudget is #257 decision 8: a
// new set verifies the account password, so it spends the budget the password, two-factor and
// email changes share, and only a wrong password spends it.
func TestAccountCredentialBudget_TheNewSetOfRecoveryCodesSpendsTheSameBudget(t *testing.T) {
	const budget = 5 // password failures per 15 minutes per token subject

	t.Run("five failures at the new set refuse the password change", func(t *testing.T) {
		env := newCredentialEnv(t)

		for i := 0; i < budget; i++ {
			rr := env.postRecoveryCodes(t, "wrong-password")
			require.Equal(t, http.StatusBadRequest, rr.Code, "failure %d should reach the handler", i+1)
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
		}

		rr := env.postRecoveryCodes(t, "wrong-password")
		assert.Equal(t, http.StatusTooManyRequests, rr.Code, "attempt %d should be refused", budget+1)
		assert.Equal(t, http.StatusTooManyRequests,
			env.putPassword(t, "wrong-password", "N3wP4ss!word").Code,
			"the password route should be refused by the bucket the new set helped exhaust")
	})

	t.Run("failures elsewhere refuse the new set", func(t *testing.T) {
		env := newCredentialEnv(t)

		for i := 0; i < budget; i++ {
			require.Equal(t, http.StatusBadRequest,
				env.putPassword(t, "wrong-password", "N3wP4ss!word").Code, "failure %d", i+1)
		}

		assert.Equal(t, http.StatusTooManyRequests, env.postRecoveryCodes(t, credentialPassword).Code)
	})

	t.Run("a right password spends nothing", func(t *testing.T) {
		env := newCredentialEnv(t)

		for i := 0; i < budget*2; i++ {
			rr := env.postRecoveryCodes(t, credentialPassword)
			require.Equal(t, http.StatusBadRequest, rr.Code, "attempt %d", i+1)
			assert.Equal(t, "OTP_NOT_ENABLED", errorCodeOf(t, rr))
		}
	})
}

// TestAccountCredentialBudget_SharedAcrossPasswordAndOTP is seam 2 for decision 10's one
// bucket. The budget itself is pinned at seam 1 in authserver/internal/middleware; what is new here is that
// both handlers reach that one bucket, and that only the password check does.
func TestAccountCredentialBudget_SharedAcrossPasswordAndOTP(t *testing.T) {
	const budget = 5 // password failures per 15 minutes per token subject

	t.Run("five failures split across the two routes refuse the sixth", func(t *testing.T) {
		env := newCredentialEnv(t)

		// Alternating deliberately. Two buckets would give each route its own five, so this
		// run would never be refused at all: that is the ten guesses by alternation the one
		// bucket exists to deny.
		for i := 0; i < budget; i++ {
			var rr *httptest.ResponseRecorder
			if i%2 == 0 {
				rr = env.putPassword(t, "wrong-password", "N3wP4ss!word")
			} else {
				rr = env.putOTP(t, "wrong-password", wrongButWellFormedCode(t))
			}
			require.Equal(t, http.StatusBadRequest, rr.Code, "failure %d should reach the handler", i+1)
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
		}

		rr := env.putOTP(t, "wrong-password", wrongButWellFormedCode(t))
		assert.Equal(t, http.StatusTooManyRequests, rr.Code,
			"attempt %d, at the OTP route, should be refused", budget+1)
		assert.Equal(t, "TOO_MANY_REQUESTS", errorCodeOf(t, rr))

		// And the password route is refused by the same exhausted bucket.
		rr = env.putPassword(t, "wrong-password", "N3wP4ss!word")
		assert.Equal(t, http.StatusTooManyRequests, rr.Code,
			"the password route should be refused by the bucket the OTP route helped exhaust")

		// The two refused requests never reached a handler, so they never looked the account
		// up: 5 lookups for 7 attempts.
		env.database.AssertNumberOfCalls(t, "GetUserBySubject", budget)
	})

	t.Run("a correct password spends nothing, on either route", func(t *testing.T) {
		env := newCredentialEnv(t)

		// Well past the budget, and every one of them refused for a reason that is not the
		// password: a wrong OTP code at the enable branch, which decision 10 leaves unbounded
		// because only the admin console's own client reaches the enable, and its token is the
		// one handed the seed that code is checked against, at GET /api/v1/account/otp/enrollment
		// (#943 decision 2; this env admits every client in the guard's place), and a new
		// password the policy rejects. A tier that counted every request, or a handler
		// that charged either of these branches, would refuse the sixth.
		for i := 0; i < budget*2; i++ {
			rr := env.putOTP(t, credentialPassword, wrongButWellFormedCode(t))
			require.Equal(t, http.StatusBadRequest, rr.Code, "OTP attempt %d", i+1)
			assert.Equal(t, "INVALID_OTP_CODE", errorCodeOf(t, rr))
		}
		for i := 0; i < budget*2; i++ {
			rr := env.putPassword(t, credentialPassword, "short")
			require.Equal(t, http.StatusBadRequest, rr.Code, "password attempt %d", i+1)
			assert.NotEqual(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr),
				"the current password was correct, so this must be the new password being refused")
		}

		// And the whole budget is still there.
		for i := 0; i < budget; i++ {
			require.Equal(t, http.StatusBadRequest,
				env.putPassword(t, "wrong-password", "N3wP4ss!word").Code,
				"failure %d should still reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests,
			env.putPassword(t, "wrong-password", "N3wP4ss!word").Code)
	})
}

// TestAccountCredentialBudget_TheEmailChangeSpendsTheSameBudget is #404 decision 3: the email
// change verifies the same password as the two routes above, so it spends their one budget. A
// separate bucket would hand an attacker five more guesses at the password; no bucket at all
// would hand them unbounded ones.
func TestAccountCredentialBudget_TheEmailChangeSpendsTheSameBudget(t *testing.T) {
	const budget = 5 // password failures per 15 minutes per token subject

	t.Run("five failures split across the three routes refuse the sixth", func(t *testing.T) {
		env := newCredentialEnv(t)

		for i := 0; i < budget; i++ {
			var rr *httptest.ResponseRecorder
			switch i % 3 {
			case 0:
				rr = env.putEmail(t, "wrong-password", "attacker@example.com")
			case 1:
				rr = env.putPassword(t, "wrong-password", "N3wP4ss!word")
			default:
				rr = env.putOTP(t, "wrong-password", wrongButWellFormedCode(t))
			}
			require.Equal(t, http.StatusBadRequest, rr.Code, "failure %d should reach the handler", i+1)
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
		}

		rr := env.putEmail(t, "wrong-password", "attacker@example.com")
		assert.Equal(t, http.StatusTooManyRequests, rr.Code,
			"attempt %d, at the email route, should be refused", budget+1)
		assert.Equal(t, "TOO_MANY_REQUESTS", errorCodeOf(t, rr))
		assert.Equal(t, http.StatusTooManyRequests,
			env.putPassword(t, "wrong-password", "N3wP4ss!word").Code,
			"the password route should be refused by the bucket the email route helped exhaust")
	})

	t.Run("five failures at the email route alone refuse the other two", func(t *testing.T) {
		env := newCredentialEnv(t)

		for i := 0; i < budget; i++ {
			rr := env.putEmail(t, "wrong-password", "attacker@example.com")
			require.Equal(t, http.StatusBadRequest, rr.Code, "failure %d should reach the handler", i+1)
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
		}

		assert.Equal(t, http.StatusTooManyRequests,
			env.putOTP(t, "wrong-password", wrongButWellFormedCode(t)).Code)
		assert.Equal(t, http.StatusTooManyRequests,
			env.putPassword(t, "wrong-password", "N3wP4ss!word").Code)
	})

	t.Run("an empty password and a right one spend nothing", func(t *testing.T) {
		env := newCredentialEnv(t)

		// Well past the budget. An empty password compares nothing (#219, #719), and the right one
		// is not a failure; the right one is sent with the account's own address, which is
		// answered without a write, so the case reaches no database method it did not stub.
		for i := 0; i < budget*2; i++ {
			rr := env.putEmail(t, "", "attacker@example.com")
			require.Equal(t, http.StatusBadRequest, rr.Code, "empty attempt %d", i+1)
			assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
		}
		for i := 0; i < budget*2; i++ {
			rr := env.putEmail(t, credentialPassword, credentialEmail)
			require.Equal(t, http.StatusOK, rr.Code, "right-password attempt %d: %s", i+1, rr.Body.String())
		}

		// And the whole budget is still there.
		for i := 0; i < budget; i++ {
			require.Equal(t, http.StatusBadRequest,
				env.putEmail(t, "wrong-password", "attacker@example.com").Code,
				"failure %d should still reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests,
			env.putEmail(t, "wrong-password", "attacker@example.com").Code)
	})
}

// admitEveryClient stands in for the console-client guard on HandleAccountOTPPut in the cases that
// are not about which client sent the request: it lets every request through. The cases that are,
// in handler_api_account_otp_client_test.go, hand the handler the production guard.
func admitEveryClient(next http.Handler) http.Handler { return next }
