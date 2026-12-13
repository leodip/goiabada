package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// This file did not exist before #106 stage 5. Its absence was a finding of the test-landscape
// sweep rather than an oversight to be fixed silently: the self-service password change endpoint
// had no unit coverage at all, which is why the plan says it "must be created".

// apiRevokeTx is an opaque non-nil transaction, the counterpart of the handlers package's
// revokeTx. revocation.RevokeUserAuthState rejects a nil one, so a test that let BeginTransaction return
// nil would exercise a shape production never runs.
var apiRevokeTx = &sql.Tx{}

// stubSweep registers the sweep calls for a user with no sessions and no refresh tokens. Thin on
// purpose: the sweep table is owned exhaustively by revocation_test.go in internal/revocation,
// and restating it here would mean two places to update.
func stubSweep(database *datamocks.Database, userID int64, newGeneration int64) {
	datamocks.ExpectRunInTransaction(database, apiRevokeTx)
	database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).
		Return(newGeneration, nil).Once()
	database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).
		Return(int64(0), nil).Once()
	database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, userID).
		Return([]*record.RefreshToken{}, nil).Once()
	database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, newGeneration).
		Return(nil).Once()
	database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, userID).
		Return([]record.UserSession{}, nil).Once()
	// A user-wide end of a user with a subject reads the apps holding the user's grants; none do.
	database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, apiRevokeTx, userID, mock.Anything).
		Return([]int64(nil), nil).Maybe()
}

func accountPasswordRequest(t *testing.T, claims map[string]interface{}, current, next string) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"currentPassword": current,
		"newPassword":     next,
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/password", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	// The handler reads the password policy off the request's settings and passes it to the
	// validator, so settings must be there or it panics on the type assertion.
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Goiabada", PasswordPolicy: record.PasswordPolicyLow})
	return setTokenContextWithClaims(req.WithContext(ctx), claims)
}

// The new password is held to the request's policy: the handler passes settings.PasswordPolicy,
// and a refusal answers the validator's localized message with nothing written (#433). The words
// it is held to beside it are the caller's email and username and the request's app name (#550
// decision 6).
func TestHandleAccountPasswordPut_ValidatesAgainstTheRequestsPolicy(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	passwordValidator := accounthandlersmocks.NewPasswordValidator(t)

	const currentPassword = "0ldP4ss!word"
	currentHash, err := passwordhash.Hash(currentPassword)
	require.NoError(t, err)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").
		Return(&record.User{ID: 42, Email: "jane.doe@example.com", Username: "janedoe", Enabled: true, PasswordHash: currentHash}, nil).Once()

	// accountPasswordRequest carries PasswordPolicyLow and the app name Goiabada; matching those
	// values, not any, is the assertion.
	passwordValidator.On("ValidatePassword", record.PasswordPolicyLow, "next",
		accountvalidation.AccountWords{Email: "jane.doe@example.com", Username: "janedoe", AppName: "Goiabada"}).
		Return(i18n.NewLocalizedError(i18n.ErrCodePasswordTooShort, map[string]any{"min": 6})).Once()

	rr := httptest.NewRecorder()
	HandleAccountPasswordPut(database, passwordValidator, auditLogger, unlimitedCredentials{}, heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
		ServeHTTP(rr, accountPasswordRequest(t, map[string]interface{}{"sub": "the-subject"}, currentPassword, "next"))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), "Use at least 6 characters for the password.")
	database.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountPasswordPut_PreservesTheCallersSession is the wiring test for the one site
// that passes a non-empty exceptSid (#106 decision 4), and it doubles as the field-by-field
// assertion on the new audit payload (decision 7), because this is the only site where
// preservedSessionIdentifier is non-empty.
func TestHandleAccountPasswordPut_PreservesTheCallersSession(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	passwordValidator := accountvalidation.NewPasswordValidator()

	const currentPassword = "0ldP4ss!word"
	const newPassword = "N3wP4ss!word"
	const subject = "the-subject"
	const callerSid = "sid-caller"

	currentHash, err := passwordhash.Hash(currentPassword)
	require.NoError(t, err)
	user := &record.User{ID: 42, Enabled: true, PasswordHash: currentHash}

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	var savedHash string
	database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: int64(42)}, nil).Once()
	database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).
		Run(func(args mock.Arguments) {
			savedHash = args.Get(3).(string)
		}).Return(nil).Once()

	// The sweep, with the caller's session preserved. Registering the sid-scoped query is what
	// proves exceptSid was threaded through: with an empty exceptSid the helper never calls it,
	// and the strict mock would report the expectation unmet.
	datamocks.ExpectRunInTransaction(database, apiRevokeTx)
	database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, int64(42)).
		Return(int64(8), nil).Once()
	database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, int64(42)).
		Return(int64(0), nil).Once()
	database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, int64(42)).
		Return([]*record.RefreshToken{
			{ID: 1, RefreshTokenJTI: "rt-keep", SessionIdentifier: callerSid},
			{ID: 2, RefreshTokenJTI: "rt-other", SessionIdentifier: "sid-other"},
		}, nil).Once()
	database.On("GetRefreshTokensBySessionIdentifier", mock.Anything, apiRevokeTx, callerSid).
		Return([]*record.RefreshToken{{ID: 1, RefreshTokenJTI: "rt-keep", SessionIdentifier: callerSid}}, nil).Once()
	database.On("UpdateRefreshToken", mock.Anything, apiRevokeTx, mock.MatchedBy(func(rt *record.RefreshToken) bool {
		return rt.ID == 2
	})).Return(nil).Once()
	database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{1}, int64(8)).Return(nil).Once()
	database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, int64(42)).
		Return([]record.UserSession{
			{ID: 100, SessionIdentifier: callerSid},
			{ID: 200, SessionIdentifier: "sid-other"},
		}, nil).Once()
	database.On("PromoteUserSessionGeneration", mock.Anything, apiRevokeTx, int64(100), int64(8)).Return(nil).Once()
	database.On("DeleteUserSession", mock.Anything, apiRevokeTx, int64(200)).Return(nil).Once()

	auditLogger.On("Log", mock.Anything, audit.EventChangedPassword, mock.Anything).Return().Once()
	var payload map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).
		Run(func(args mock.Arguments) {
			payload = args.Get(2).(map[string]interface{})
		}).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleAccountPasswordPut(database, passwordValidator, auditLogger, unlimitedCredentials{}, heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{})
	handler.ServeHTTP(rr, accountPasswordRequest(t,
		map[string]interface{}{"sub": subject, "sid": callerSid, "auth_time": float64(1)},
		currentPassword, newPassword))

	assert.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)

	assert.True(t, passwordhash.Verify(savedHash, newPassword))
	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)

	// The audit payload, field by field. Asserted here rather than trusted because the event is
	// the only durable record of what a revocation did, and a missing or renamed field is
	// invisible to every other test.
	require.NotNil(t, payload)
	assert.Equal(t, int64(42), payload["user_id"])
	assert.Equal(t, "password_change", payload["reason"])
	assert.Equal(t, subject, payload["logged_in_user"])
	assert.Equal(t, []string{"sid-other"}, payload["terminated_session_identifiers"])
	assert.Equal(t, []string{"rt-other"}, payload["revoked_refresh_token_jtis"])
	assert.Equal(t, callerSid, payload["preserved_session_identifier"])
	assert.Equal(t, int64(7), payload["old_generation"])
	assert.Equal(t, int64(8), payload["new_generation"])
	// Exactly these eight keys. A ninth would go unnoticed, and more importantly this pins that
	// none of the eight was dropped, which an individual assertion on a nil map value cannot do.
	assert.Len(t, payload, 8)
}

// TestHandleAccountPasswordPut_SidlessBearerRevokesEverything covers the case that looks like
// a bug and is not. After #106 decision 9 an offline or ROPC access token carries no sid, so
// exceptSid is empty and the change revokes everything including the caller's own grant.
//
// That is the conservative direction and it is deliberate: such a bearer proves no live session
// to preserve. Keep this case. Someone "fixing" it by falling back to another source for the sid
// would let a caller preserve a session they did not authenticate with.
func TestHandleAccountPasswordPut_SidlessBearerRevokesEverything(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	passwordValidator := accountvalidation.NewPasswordValidator()

	const currentPassword = "0ldP4ss!word"
	const newPassword = "N3wP4ss!word"
	const subject = "the-subject"

	currentHash, err := passwordhash.Hash(currentPassword)
	require.NoError(t, err)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).
		Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()
	database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: int64(42)}, nil).Once()
	database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).Return(nil).Once()
	stubSweep(database, 42, 8)

	auditLogger.On("Log", mock.Anything, audit.EventChangedPassword, mock.Anything).Return().Once()
	var payload map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).
		Run(func(args mock.Arguments) {
			payload = args.Get(2).(map[string]interface{})
		}).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleAccountPasswordPut(database, passwordValidator, auditLogger, unlimitedCredentials{}, heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{})
	handler.ServeHTTP(rr, accountPasswordRequest(t,
		map[string]interface{}{"sub": subject, "auth_time": float64(1)},
		currentPassword, newPassword))

	assert.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)

	// No sid-scoped query, which is what an empty exceptSid means. The strict mock enforces it:
	// no such expectation is registered, so a call would fail the test.
	database.AssertNotCalled(t, "GetRefreshTokensBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "PromoteUserSessionGeneration", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

	// Present and "", never absent and never JSON null (finding 8). Asserting the key exists
	// separately from its value is the only way to tell those apart in a map[string]interface{}.
	value, present := payload["preserved_session_identifier"]
	assert.True(t, present, "the key must be present even when nothing was preserved")
	assert.Empty(t, value)
}

// TestHandleAccountPasswordPut_RevocationFailureIsA500 keeps this site's failure coverage
// thin: the reset handler owns the three-variant rollback matrix. What this adds is that a
// SECOND site does not emit its pre-existing event either when the revocation fails, since the
// two events are adjacent in the code and it would be easy to leave the first one outside the
// error check.
func TestHandleAccountPasswordPut_RevocationFailureIsA500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	passwordValidator := accountvalidation.NewPasswordValidator()

	const currentPassword = "0ldP4ss!word"
	currentHash, err := passwordhash.Hash(currentPassword)
	require.NoError(t, err)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").
		Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
	database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: int64(42)}, nil).Once()
	database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).Return(nil).Once()
	database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, int64(42)).
		Return(int64(0), errors.New("increment failed")).Once()

	rr := httptest.NewRecorder()
	handler := HandleAccountPasswordPut(database, passwordValidator, auditLogger, unlimitedCredentials{}, heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{})
	handler.ServeHTTP(rr, accountPasswordRequest(t,
		map[string]interface{}{"sub": "the-subject", "sid": "sid-caller", "auth_time": float64(1)},
		currentPassword, "N3wP4ss!word"))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	database.AssertExpectations(t)
	require.EqualError(t, stub.BodyErr, "increment failed", "the body hands its error to the helper, which rolls back")
	// NEITHER event. changed_password would otherwise claim a password change that rolled back.
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

func accountPasswordRequestWithSettings(t *testing.T, settings *record.Settings, body any) *http.Request {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/password", bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")
	ctx := reqctx.WithSettings(req.Context(), settings)
	return setTokenContextWithClaims(req.WithContext(ctx), map[string]interface{}{"sub": "the-subject"})
}

// Only an empty or omitted password is refused as required, before the user is loaded and without
// recording a credential failure (#719).
func TestHandleAccountPasswordPut_EmptyPasswordsAreRefusedUncharged(t *testing.T) {
	for _, tc := range []struct {
		name string
		body map[string]string
		want string
	}{
		{"absent currentPassword", map[string]string{"newPassword": "N3wP4ss!word123"}, "Current password is required."},
		{"empty currentPassword", map[string]string{"currentPassword": "", "newPassword": "N3wP4ss!word123"}, "Current password is required."},
		{"absent newPassword", map[string]string{"currentPassword": "0ldP4ss!word"}, "New password is required."},
		{"empty newPassword", map[string]string{"currentPassword": "0ldP4ss!word", "newPassword": ""}, "New password is required."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			credentials := &countingCredentials{}
			settings := &record.Settings{AppName: "Goiabada", PasswordPolicy: record.PasswordPolicyNist}

			rr := httptest.NewRecorder()
			HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, credentials,
				heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
				ServeHTTP(rr, accountPasswordRequestWithSettings(t, settings, tc.body))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
			assert.Equal(t, tc.want, descriptionOf(t, rr))
			assert.Zero(t, credentials.failures, "an empty password compares nothing and spends nothing")
			database.AssertNotCalled(t, "GetUserBySubject", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A wrong current password is answered AUTHENTICATION_FAILED, recorded as one credential failure,
// and audited once as auth_failed_pwd with exactly user_id and logged_in_user (#719).
func TestHandleAccountPasswordPut_WrongPasswordIsAudited(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	credentials := &countingCredentials{}
	settings := &record.Settings{AppName: "Goiabada", PasswordPolicy: record.PasswordPolicyNist}

	storedHash, err := passwordhash.Hash("0ldP4ss!word")
	require.NoError(t, err)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").
		Return(&record.User{ID: 42, Email: "jane.doe@example.com", Enabled: true, PasswordHash: storedHash}, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
		"user_id":        int64(42),
		"logged_in_user": "the-subject",
	}).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, credentials,
		heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
		ServeHTTP(rr, accountPasswordRequestWithSettings(t, settings, map[string]string{
			"currentPassword": "Wr0ng!pass",
			"newPassword":     "A-new-passphrase-2026",
		}))

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
	assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
	assert.Equal(t, 1, credentials.failures)
	database.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// A whitespace-only current password is compared against the stored hash: the right one is
// accepted and spends nothing; a wrong one is answered AUTHENTICATION_FAILED, recorded as one
// credential failure, and audited once as auth_failed_pwd with user_id and logged_in_user (#719).
func TestHandleAccountPasswordPut_WhitespaceCurrentPasswordIsCompared(t *testing.T) {
	const fifteenSpaces = "               "
	const fourteenSpaces = "              "
	settings := &record.Settings{AppName: "Goiabada", PasswordPolicy: record.PasswordPolicyNist}

	t.Run("right whitespace-only current password is accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			password string
		}{
			{"15 spaces", fifteenSpaces},
			{"tab", "\t"},
			{"carriage return and line feed", "\r\n"},
			{"mixed whitespace", " \t\r\n\u00a0"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}

				currentHash, err := passwordhash.Hash(tc.password)
				require.NoError(t, err)
				user := &record.User{ID: 42, Enabled: true, PasswordHash: currentHash}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").Return(user, nil).Once()

				var savedHash string
				database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
				database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).
					Run(func(args mock.Arguments) { savedHash = args.Get(3).(string) }).Return(nil).Once()
				stubSweep(database, 42, 8)
				auditLogger.On("Log", mock.Anything, audit.EventChangedPassword, mock.Anything).Return().Once()
				auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()

				const nextPassword = "A-new-passphrase-2026"
				rr := httptest.NewRecorder()
				HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, credentials,
					heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
					ServeHTTP(rr, accountPasswordRequestWithSettings(t, settings, map[string]string{
						"currentPassword": tc.password,
						"newPassword":     nextPassword,
					}))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Zero(t, credentials.failures)
				assert.True(t, passwordhash.Verify(savedHash, nextPassword))
			})
		}
	})

	t.Run("wrong whitespace-only current password is refused and charged", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			stored    string
			submitted string
		}{
			{"spaces against a non-whitespace password", "0ldP4ss!word", "   "},
			{"14 spaces against 15 spaces", fifteenSpaces, fourteenSpaces},
			{"tab against 15 spaces", fifteenSpaces, "\t"},
			{"CRLF against 15 spaces", fifteenSpaces, "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}

				storedHash, err := passwordhash.Hash(tc.stored)
				require.NoError(t, err)
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").
					Return(&record.User{ID: 42, Email: "jane.doe@example.com", Enabled: true, PasswordHash: storedHash}, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
					"user_id":        int64(42),
					"logged_in_user": "the-subject",
				}).Return().Once()

				rr := httptest.NewRecorder()
				HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, credentials,
					heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
					ServeHTTP(rr, accountPasswordRequestWithSettings(t, settings, map[string]string{
						"currentPassword": tc.submitted,
						"newPassword":     "A-new-passphrase-2026",
					}))

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
				assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
				assert.Equal(t, 1, credentials.failures, "a wrong whitespace-only password is charged once")
				database.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

// A whitespace-only new password is judged by the configured password policy rather than refused as
// required (#719).
func TestHandleAccountPasswordPut_WhitespaceNewPasswordIsJudgedByPolicy(t *testing.T) {
	const currentPassword = "0ldP4ss!word"
	const fifteenSpaces = "               "
	const fourteenSpaces = "              "

	t.Run("accepted when the policy allows it", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			policy      record.PasswordPolicy
			newPassword string
		}{
			{"15 spaces under nist", record.PasswordPolicyNist, fifteenSpaces},
			{"15 whitespace characters with CRLF and tab under nist", record.PasswordPolicyNist, "      \t\r\n      "},
			{"6 spaces under low", record.PasswordPolicyLow, "      "},
			{"single tab under none", record.PasswordPolicyNone, "\t"},
			{"CRLF under none", record.PasswordPolicyNone, "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}

				currentHash, err := passwordhash.Hash(currentPassword)
				require.NoError(t, err)
				user := &record.User{ID: 42, Enabled: true, PasswordHash: currentHash}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").Return(user, nil).Once()

				var savedHash string
				database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
				database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).
					Run(func(args mock.Arguments) { savedHash = args.Get(3).(string) }).Return(nil).Once()
				stubSweep(database, 42, 8)
				auditLogger.On("Log", mock.Anything, audit.EventChangedPassword, mock.Anything).Return().Once()
				auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()

				settings := &record.Settings{AppName: "Goiabada", PasswordPolicy: tc.policy}
				rr := httptest.NewRecorder()
				HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, credentials,
					heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
					ServeHTTP(rr, accountPasswordRequestWithSettings(t, settings, map[string]string{
						"currentPassword": currentPassword,
						"newPassword":     tc.newPassword,
					}))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Zero(t, credentials.failures)
				assert.True(t, passwordhash.Verify(savedHash, tc.newPassword), "the stored hash matches the whitespace password verbatim")
			})
		}
	})

	t.Run("refused with the policy's own message when the policy rejects it", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			policy      record.PasswordPolicy
			newPassword string
			wantCode    string
			wantDesc    string
		}{
			{"14 spaces under nist", record.PasswordPolicyNist, fourteenSpaces,
				i18n.ErrCodePasswordTooShort, "Use at least 15 characters for the password."},
			{"single tab under nist", record.PasswordPolicyNist, "\t",
				i18n.ErrCodePasswordTooShort, "Use at least 15 characters for the password."},
			{"3 spaces under low", record.PasswordPolicyLow, "   ",
				i18n.ErrCodePasswordTooShort, "Use at least 6 characters for the password."},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}

				currentHash, err := passwordhash.Hash(currentPassword)
				require.NoError(t, err)
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "the-subject").
					Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()

				settings := &record.Settings{AppName: "Goiabada", PasswordPolicy: tc.policy}
				rr := httptest.NewRecorder()
				HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, credentials,
					heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
					ServeHTTP(rr, accountPasswordRequestWithSettings(t, settings, map[string]string{
						"currentPassword": currentPassword,
						"newPassword":     tc.newPassword,
					}))

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, tc.wantCode, errorCodeOf(t, rr))
				assert.Equal(t, tc.wantDesc, descriptionOf(t, rr))
				assert.Zero(t, credentials.failures, "a policy refusal after a right password spends nothing")
				database.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

func TestHandleAccountPasswordPut_RememberedBrowserPurgeAndAudit(t *testing.T) {
	const currentPassword = "0ldP4ss!word"
	const newPassword = "N3wP4ss!word"
	const subject = "the-subject"
	const callerSid = "sid-caller"

	t.Run("positive purged count emits one self password_change summary while preserving caller session", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		currentHash, err := passwordhash.Hash(currentPassword)
		require.NoError(t, err)

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).
			Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()
		datamocks.ExpectRunInTransaction(database, apiRevokeTx)
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, int64(42)).Return(int64(8), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, int64(42)).Return(int64(2), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, int64(42)).
			Return([]record.UserSession{{ID: 100, SessionIdentifier: callerSid}}, nil).Once()
		database.On("PromoteUserSessionGeneration", mock.Anything, apiRevokeTx, int64(100), int64(8)).Return(nil).Once()
		database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, int64(42)).Return([]*record.RefreshToken{}, nil).Once()
		database.On("GetRefreshTokensBySessionIdentifier", mock.Anything, apiRevokeTx, callerSid).Return([]*record.RefreshToken{}, nil).Once()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(8)).Return(nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventChangedPassword, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
		var forgottenDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
			Run(func(args mock.Arguments) { forgottenDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

		rr := httptest.NewRecorder()
		HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, unlimitedCredentials{},
			heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
			ServeHTTP(rr, accountPasswordRequest(t, map[string]interface{}{"sub": subject, "sid": callerSid, "auth_time": float64(1)}, currentPassword, newPassword))

		require.Equal(t, http.StatusOK, rr.Code)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		assert.Equal(t, map[string]interface{}{
			"user_id":        int64(42),
			"reason":         audit.RememberedBrowserReasonPasswordChange,
			"affected_count": int64(2),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": subject,
		}, forgottenDetails)
	})

	t.Run("zero purged rows emits no remembered_browser_forgotten event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		currentHash, err := passwordhash.Hash(currentPassword)
		require.NoError(t, err)

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).
			Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()
		datamocks.ExpectRunInTransaction(database, apiRevokeTx)
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, int64(42)).Return(int64(8), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, int64(42)).Return(int64(0), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, int64(42)).Return([]record.UserSession{}, nil).Once()
		database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, int64(42)).Return([]*record.RefreshToken{}, nil).Once()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(8)).Return(nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventChangedPassword, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, unlimitedCredentials{},
			heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
			ServeHTTP(rr, accountPasswordRequest(t, map[string]interface{}{"sub": subject, "auth_time": float64(1)}, currentPassword, newPassword))

		require.Equal(t, http.StatusOK, rr.Code)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("purge failure rolls back and emits no audit events", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		currentHash, err := passwordhash.Hash(currentPassword)
		require.NoError(t, err)
		purgeErr := errors.New("purge failed")

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).
			Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, int64(42)).Return(int64(8), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, int64(42)).Return(int64(0), purgeErr).Once()

		rr := httptest.NewRecorder()
		HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, unlimitedCredentials{},
			heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
			ServeHTTP(rr, accountPasswordRequest(t, map[string]interface{}{"sub": subject, "auth_time": float64(1)}, currentPassword, newPassword))

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		require.ErrorIs(t, stub.BodyErr, purgeErr)
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("commit failure emits no remembered_browser_forgotten event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		currentHash, err := passwordhash.Hash(currentPassword)
		require.NoError(t, err)

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).
			Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()
		datamocks.ExpectRunInTransactionThenFail(database, apiRevokeTx, errors.New("commit lost"))
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, int64(42)).Return(int64(8), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, int64(42)).Return(int64(2), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, int64(42)).Return([]record.UserSession{}, nil).Once()
		database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, int64(42)).Return([]*record.RefreshToken{}, nil).Once()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(8)).Return(nil).Once()

		rr := httptest.NewRecorder()
		HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, unlimitedCredentials{},
			heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
			ServeHTTP(rr, accountPasswordRequest(t, map[string]interface{}{"sub": subject, "auth_time": float64(1)}, currentPassword, newPassword))

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("deadlock retry reports only the committing attempt count", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		currentHash, err := passwordhash.Hash(currentPassword)
		require.NoError(t, err)

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).
			Return(&record.User{ID: 42, Enabled: true, PasswordHash: currentHash}, nil).Once()
		datamocks.ExpectRunInTransactionRerun(database, apiRevokeTx)
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, int64(42)).Return(&record.User{ID: 42}, nil).Twice()
		database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, int64(42), mock.Anything).Return(nil).Twice()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, int64(42)).Return(int64(8), nil).Twice()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, int64(42)).Return(int64(3), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, int64(42)).Return(int64(1), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, int64(42)).Return([]record.UserSession{}, nil).Twice()
		database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, int64(42)).Return([]*record.RefreshToken{}, nil).Twice()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(8)).Return(nil).Twice()

		auditLogger.On("Log", mock.Anything, audit.EventChangedPassword, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
		var forgottenDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
			Run(func(args mock.Arguments) { forgottenDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

		rr := httptest.NewRecorder()
		HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, unlimitedCredentials{},
			heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).
			ServeHTTP(rr, accountPasswordRequest(t, map[string]interface{}{"sub": subject, "auth_time": float64(1)}, currentPassword, newPassword))

		require.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, int64(1), forgottenDetails["affected_count"])
	})
}
