package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Turning two-factor authentication on through PUT /api/v1/account/otp is the admin console's alone
// (#943 decision 2). Another client's enable is answered as the console-client route guard answers
// it, 403 CLIENT_NOT_ALLOWED with the insufficient_scope challenge, ahead of every other check on a
// body that parses: nothing is read from the database, no password is verified, no failure is
// recorded and no code is looked at. Its disable still goes through with the password.
//
// The guard handed to the handler is the production one, so these cases hold the handler to the
// guard's own answer and not to a copy of it.

const (
	otpClientNotAllowedDescription = "This endpoint accepts only access tokens issued to the admin console's own client."
	otpClientNotAllowedChallenge   = `Bearer realm="goiabada", error="insufficient_scope", error_description="` +
		otpClientNotAllowedDescription + `"`
	otpClientNotAllowedBody = `{"error_code":"CLIENT_NOT_ALLOWED","error_description":"` +
		otpClientNotAllowedDescription + `"}`
)

// consoleClientGuard is the route guard routes.go hands the handler.
func consoleClientGuard() func(http.Handler) http.Handler {
	return middleware.NewBearerTokenForAPI(nil, middleware.ResourceProofs{}).RequireAdminConsoleClient()
}

// noRememberedBrowserGuard is the step-up AMR guard routes.go hands the handler (#1171 decision 3).
func noRememberedBrowserGuard() func(http.Handler) http.Handler {
	return middleware.NewBearerTokenForAPI(nil, middleware.ResourceProofs{}).RequireNoRememberedBrowser()
}

// accountOTPRequestFromClient builds a PUT whose access token was issued to clientID, carried as the
// bearer middleware and the scope guard leave it on the context.
func accountOTPRequestFromClient(t *testing.T, clientID, subject string, fields map[string]interface{}) *http.Request {
	t.Helper()
	body, err := json.Marshal(fields)
	require.NoError(t, err)
	return accountOTPRequestBodyFromClient(clientID, subject, body)
}

func accountOTPRequestBodyFromClient(clientID, subject string, body []byte) *http.Request {
	return accountOTPRequestBodyWithAMR(clientID, subject, nil, false, body)
}

func accountOTPRequestBodyWithAMR(clientID, subject string, amr any, includeAMR bool, body []byte) *http.Request {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/otp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	claims := map[string]interface{}{
		"sub": subject, "client_id": clientID, "auth_time": float64(1),
		"scope": "openid authserver:manage-account",
	}
	if includeAMR {
		claims["amr"] = amr
	}
	token := oauth.JWTToken{Claims: claims}
	ctx := reqctx.WithBearerToken(req.Context(), token)
	ctx = reqctx.WithValidatedToken(ctx, token)
	return req.WithContext(ctx)
}

func assertClientNotAllowed(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.Equal(t, otpClientNotAllowedChallenge, rr.Header().Get("WWW-Authenticate"))
	assert.JSONEq(t, otpClientNotAllowedBody, rr.Body.String())
}

func TestHandleAccountOTPPut_AnotherClientsEnableIsRefusedBeforeAnythingIsRead(t *testing.T) {
	const password = "P4ss!word"
	for _, tc := range []struct {
		name   string
		fields map[string]interface{}
	}{
		{"with the right password and a right code", map[string]interface{}{
			"enabled": true, "password": password, "otpCode": currentOTPCode(t),
		}},
		// The refusal comes ahead of the secretKey one, so an application learns that the call is
		// not its to make, not how to shape it.
		{"carrying a secretKey", map[string]interface{}{
			"enabled": true, "password": password, "otpCode": currentOTPCode(t), "secretKey": otpTestSecret,
		}},
		{"with a wrong password", map[string]interface{}{
			"enabled": true, "password": "wrong", "otpCode": "000000",
		}},
		{"with no password", map[string]interface{}{"enabled": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			// Expectation-free: any read, claim or audit event fails the case.
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			failures := &countingCredentials{}

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, failures, testDataCipher, heldNotifier(t, &heldJobs{}),
				consoleClientGuard(), noRememberedBrowserGuard()).
				ServeHTTP(rr, accountOTPRequestFromClient(t, "my-app", "the-subject", tc.fields))

			assertClientNotAllowed(t, rr)
			assert.Zero(t, failures.failures, "a refused enable spends none of the password budget")
			records := logs.Records()
			require.Len(t, records, 1, "the guard's one Warn record")
			assert.Equal(t, "rejecting bearer token: issued to a client other than the admin console's", records[0].Message)
		})
	}
}

// A body that does not parse says nothing of what it asked for, so it is still the body refusal.
func TestHandleAccountOTPPut_AnotherClientsUnparsedBodyIsStillInvalid(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"not JSON", `{"enabled": true,`},
		{"enabled not a boolean", `{"enabled": "true", "password": "P4ss!word"}`},
		// The decoder sets enabled before it meets the password it cannot read, so this one
		// says enabled true and still does not parse.
		{"an enable whose password is not a string", `{"enabled": true, "password": 5}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, &countingCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}),
				consoleClientGuard(), noRememberedBrowserGuard()).
				ServeHTTP(rr, accountOTPRequestBodyFromClient("my-app", "the-subject", []byte(tc.body)))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))
		})
	}
}

// The disable is left open to any client that sends the password: another client's wrong password
// reaches the password check and spends the budget, as the console's does.
func TestHandleAccountOTPPut_AnotherClientsDisableReachesThePasswordCheck(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	failures := &countingCredentials{}

	user := otpTestUser(t, "P4ss!word")
	user.OTPEnabled = true
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").Return(user, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": "the-subject",
	}).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, failures, testDataCipher, heldNotifier(t, &heldJobs{}),
		consoleClientGuard(), noRememberedBrowserGuard()).
		ServeHTTP(rr, accountOTPRequestFromClient(t, "my-app", "the-subject", map[string]interface{}{
			"enabled": false, "password": "wrong",
		}))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
	assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
	assert.Equal(t, 1, failures.failures)
}

// The console's enable passes the guard and is answered as before: here the secretKey refusal,
// which comes before the account is read.
func TestHandleAccountOTPPut_TheConsolesEnableReachesTheChecksBehindTheGuard(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, &countingCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}),
		consoleClientGuard(), noRememberedBrowserGuard()).
		ServeHTTP(rr, accountOTPRequestFromClient(t, builtin.AdminConsoleClientIdentifier, "the-subject",
			map[string]interface{}{
				"enabled": true, "password": "P4ss!word", "otpCode": "123456", "secretKey": otpTestSecret,
			}))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "SECRET_KEY_NOT_ACCEPTED", errorCodeOf(t, rr))
	assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
}

// The console's enable with the right password reaches the account read and the password check.
func TestHandleAccountOTPPut_TheConsolesEnableReadsTheAccount(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	failures := &countingCredentials{}

	user := otpTestUser(t, "P4ss!word")
	user.OTPEnabled = true
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").Return(user, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, failures, testDataCipher, heldNotifier(t, &heldJobs{}),
		consoleClientGuard(), noRememberedBrowserGuard()).
		ServeHTTP(rr, accountOTPRequestFromClient(t, builtin.AdminConsoleClientIdentifier, "the-subject",
			map[string]interface{}{"enabled": true, "password": "P4ss!word", "otpCode": "123456"}))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "OTP_ALREADY_ENABLED", errorCodeOf(t, rr))
	assert.Zero(t, failures.failures)
}

// Guard ordering on PUT /api/v1/account/otp (#1171 decision 3): body parsing comes first, then the
// console-only enable check, then RequireNoRememberedBrowser for both enable and disable, ahead of
// secretKey, user lookup, password verification and credential failure charges.
func TestHandleAccountOTPPut_StepUpGuardOrdering(t *testing.T) {
	const (
		wantStepUpDesc = "This endpoint requires a more recent sign-in, or a stronger one."
		wantStepUpBody = `{"error_code":"INSUFFICIENT_USER_AUTHENTICATION","error_description":"` + wantStepUpDesc + `"}`
	)

	t.Run("unparseable body stays 400 before step-up", func(t *testing.T) {
		for _, body := range []string{`{"enabled": true,`, `{"enabled": "true", "password": "x"}`} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, &countingCredentials{}, testDataCipher,
				heldNotifier(t, &heldJobs{}), consoleClientGuard(), noRememberedBrowserGuard()).
				ServeHTTP(rr, accountOTPRequestBodyWithAMR(builtin.AdminConsoleClientIdentifier, "the-subject",
					[]any{"pwd", "remembered_browser"}, true, []byte(body)))
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))
		}
	})

	t.Run("another client enable carrying remembered_browser stays 403 CLIENT_NOT_ALLOWED first", func(t *testing.T) {
		logtest.CaptureSlog(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		failures := &countingCredentials{}
		body, err := json.Marshal(map[string]any{"enabled": true, "password": "wrong", "otpCode": "000000"})
		require.NoError(t, err)

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, failures, testDataCipher,
			heldNotifier(t, &heldJobs{}), consoleClientGuard(), noRememberedBrowserGuard()).
			ServeHTTP(rr, accountOTPRequestBodyWithAMR("my-app", "the-subject",
				[]any{"pwd", "remembered_browser"}, true, body))

		assertClientNotAllowed(t, rr)
		assert.Zero(t, failures.failures)
	})

	for _, tc := range []struct {
		name     string
		clientID string
		amr      any
		fields   map[string]any
	}{
		{
			name:     "console enable with remembered_browser",
			clientID: builtin.AdminConsoleClientIdentifier,
			amr:      []any{"pwd", "remembered_browser"},
			fields:   map[string]any{"enabled": true, "password": "wrong", "otpCode": "123456"},
		},
		{
			name:     "console enable carrying secretKey with remembered_browser challenges before secretKey",
			clientID: builtin.AdminConsoleClientIdentifier,
			amr:      []any{"pwd", "remembered_browser"},
			fields:   map[string]any{"enabled": true, "password": "wrong", "otpCode": "123456", "secretKey": otpTestSecret},
		},
		{
			name:     "console disable with remembered_browser",
			clientID: builtin.AdminConsoleClientIdentifier,
			amr:      []any{"pwd", "remembered_browser"},
			fields:   map[string]any{"enabled": false, "password": "wrong"},
		},
		{
			name:     "another client disable with remembered_browser",
			clientID: "my-app",
			amr:      []any{"pwd", "remembered_browser"},
			fields:   map[string]any{"enabled": false, "password": "wrong"},
		},
		{
			name:     "disable with malformed amr",
			clientID: "my-app",
			amr:      "pwd",
			fields:   map[string]any{"enabled": false, "password": "wrong"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logtest.CaptureSlog(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			failures := &countingCredentials{}
			body, err := json.Marshal(tc.fields)
			require.NoError(t, err)

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, failures, testDataCipher,
				heldNotifier(t, &heldJobs{}), consoleClientGuard(), noRememberedBrowserGuard()).
				ServeHTTP(rr, accountOTPRequestBodyWithAMR(tc.clientID, "the-subject", tc.amr, true, body))

			assert.Equal(t, http.StatusUnauthorized, rr.Code)
			assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="insufficient_user_authentication"`)
			assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `acr_values="urn:goiabada:level2_optional"`)
			assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `max_age="300"`)
			assert.JSONEq(t, wantStepUpBody, rr.Body.String())
			assert.Zero(t, failures.failures, "challenged request spends no password failure budget")
		})
	}
}
