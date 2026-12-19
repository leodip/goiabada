package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// GET reports set status. POST returns fresh codes once and DELETE removes the set.
// Neither mutation ends sessions or advances the second-factor generation. The strict
// mocks reject any such write (#1262).

const recoveryCodesSubject = "the-subject"
const recoveryCodesPassword = "P4ss!word"

// recoveryCodesTx is the transaction the stubbed RunInTransaction hands its body, so a write made
// outside it arrives with a nil tx and fails as an unexpected call.
var recoveryCodesTx = &sql.Tx{}

// recoveryCodesUser is a user with an authenticator, whose password is recoveryCodesPassword.
func recoveryCodesUser(t *testing.T) *record.User {
	t.Helper()
	hash := hashTestPassword(t, recoveryCodesPassword)
	return &record.User{ID: 81, Enabled: true, PasswordHash: hash, OTPEnabled: true, Level2Generation: 4}
}

func recoveryCodesGetRequest(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/account/recovery-codes", nil)
	req = req.WithContext(reqctx.WithActingUserID(req.Context(), 81))
	return setTokenContextWithClaims(req, map[string]interface{}{"sub": recoveryCodesSubject})
}

func recoveryCodesPostRequest(t *testing.T, password string) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]string{"password": password})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/recovery-codes", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return setTokenContextWithClaims(req, map[string]interface{}{"sub": recoveryCodesSubject})
}

func TestHandleAccountRecoveryCodesGet_Status(t *testing.T) {
	for _, tc := range []struct {
		name             string
		eligible         bool
		total, remaining int
		failures         int64
		want             string
	}{
		{"no primary", false, 0, 0, 0, `{"eligible":false,"total":0,"remaining":0,"lockedOut":false}`},
		{"absent", true, 0, 0, 0, `{"eligible":true,"total":0,"remaining":0,"lockedOut":false}`},
		{"exhausted", true, 10, 0, 0, `{"eligible":true,"total":10,"remaining":0,"lockedOut":false}`},
		{"disabled", true, 10, 7, 100, `{"eligible":true,"total":10,"remaining":7,"lockedOut":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			user := &record.User{ID: 81, OTPEnabled: tc.eligible, RecoveryCodeConsecutiveFailures: tc.failures}
			datamocks.ExpectRunInTransaction(db, recoveryCodesTx)
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, recoveryCodesTx, user.ID).Return(user, nil).Once()
			db.EXPECT().CountUserRecoveryCodes(mock.Anything, recoveryCodesTx, user.ID).Return(tc.total, nil).Once()
			if tc.total > 0 {
				db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, recoveryCodesTx, user.ID).Return(tc.remaining, nil).Once()
			}
			rr := httptest.NewRecorder()
			HandleAccountRecoveryCodesGet(db).ServeHTTP(rr, recoveryCodesGetRequest(t))
			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.JSONEq(t, tc.want, rr.Body.String())
		})
	}
}

func TestHandleAccountRecoveryCodesGet_UnknownUserIs404(t *testing.T) {
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(db, recoveryCodesTx)
	db.EXPECT().GetUserByIDForUpdate(mock.Anything, recoveryCodesTx, int64(81)).Return(nil, nil).Once()
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesGet(db).ServeHTTP(rr, recoveryCodesGetRequest(t))
	assert.Equal(t, http.StatusNotFound, rr.Code)
}

// The password was correct when verified, but another request changed it
// before this request locked the row. Neither mutation may use that proof.
func TestHandleAccountRecoveryCodes_PasswordChangedBeforeLock(t *testing.T) {
	user := recoveryCodesUser(t)
	changed := *user
	changed.PasswordHash = hashTestPassword(t, "a different password")
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.EXPECT().GetUserBySubject(mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()
			datamocks.ExpectRunInTransaction(db, recoveryCodesTx)
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, recoveryCodesTx, user.ID).Return(&changed, nil).Once()
			notifier := &recordingAccountNotifier{}
			credentials := &countingCredentials{}
			handler := HandleAccountRecoveryCodesPost
			if method == http.MethodDelete {
				handler = HandleAccountRecoveryCodesDelete
			}
			req := recoveryCodesPostRequest(t, recoveryCodesPassword)
			req.Method = method
			rr := httptest.NewRecorder()
			handler(db, handlersmocks.NewAuditLogger(t), credentials, notifier).ServeHTTP(rr, req)
			require.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
			assert.Empty(t, notifier.sent)
			assert.Zero(t, credentials.failures)
		})
	}
}

func TestHandleAccountRecoveryCodesDelete_AbsentSetLeavesFailuresAlone(t *testing.T) {
	db := datamocks.NewDatabase(t)
	user := recoveryCodesUser(t)
	user.RecoveryCodeConsecutiveFailures = 42
	db.EXPECT().GetUserBySubject(mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()
	datamocks.ExpectRunInTransaction(db, recoveryCodesTx)
	db.EXPECT().GetUserByIDForUpdate(mock.Anything, recoveryCodesTx, user.ID).Return(user, nil).Once()
	db.EXPECT().DeleteUserRecoveryCodes(mock.Anything, recoveryCodesTx, user.ID).Return(false, nil).Once()
	rr := httptest.NewRecorder()
	req := recoveryCodesPostRequest(t, recoveryCodesPassword)
	req.Method = http.MethodDelete
	notifier := &recordingAccountNotifier{}
	credentials := &countingCredentials{}
	HandleAccountRecoveryCodesDelete(db, handlersmocks.NewAuditLogger(t), credentials, notifier).ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "RECOVERY_CODES_NOT_FOUND", errorCodeOf(t, rr))
	assert.Empty(t, notifier.sent)
	assert.Zero(t, credentials.failures)
}

// The new set replaces the old one under the user's row, answered once and audited after the
// commit, naming the user and the caller and nothing of the codes (#257 decisions 8 and 10). No
// generation moves and no session is lowered: the mocks hold no expectation for either.
func TestHandleAccountRecoveryCodesPost_ReplacesTheSetAndAnswersItOnce(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := recoveryCodesUser(t)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()

	var calls []string
	datamocks.ExpectRunInTransaction(database, recoveryCodesTx, func(edge string) { calls = append(calls, edge) })
	database.On("GetUserByIDForUpdate", mock.Anything, recoveryCodesTx, user.ID).Return(user, nil).
		Run(func(mock.Arguments) { calls = append(calls, "lock") }).Once()
	var stored []string
	database.On("CountUserRecoveryCodes", mock.Anything, recoveryCodesTx, user.ID).Return(10, nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, recoveryCodesTx, user.ID).Return(nil).Once()
	database.On("ReplaceUserRecoveryCodes", mock.Anything, recoveryCodesTx, user.ID, mock.Anything).Return(nil).
		Run(func(args mock.Arguments) {
			stored = args.Get(3).([]string)
			calls = append(calls, "replace")
		}).Once()
	auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": recoveryCodesSubject,
	}).Return().Run(func(mock.Arguments) { calls = append(calls, "audit") }).Once()

	credentials := &countingCredentials{}
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, credentials, heldNotifier(t, &heldJobs{})).
		ServeHTTP(rr, recoveryCodesPostRequest(t, recoveryCodesPassword))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var body api.CreateAccountRecoveryCodesResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Len(t, body.RecoveryCodes, 10, "a set is ten codes")
	require.Len(t, stored, 10)
	for i, code := range body.RecoveryCodes {
		assert.Regexp(t, `^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){5}$`, code)
		assert.Equal(t, hashutil.HashString(strings.ReplaceAll(code, "-", "")), stored[i],
			"the codes answered are the ones stored")
	}
	assert.Equal(t, []string{"begin", "lock", "replace", "commit", "audit"}, calls,
		"the set is replaced under the user's row, and audited after the commit")
	assert.Zero(t, credentials.failures, "a right password spends nothing")
}

// A wrong password is AUTHENTICATION_FAILED, spends the budget shared with the account's other
// password checks, writes nothing, and audits auth_failed_pwd once with exactly user_id and
// logged_in_user (#719).
func TestHandleAccountRecoveryCodesPost_WrongPasswordIsRefusedAndCharged(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := recoveryCodesUser(t)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": recoveryCodesSubject,
	}).Return().Once()

	credentials := &countingCredentials{}
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, credentials, heldNotifier(t, &heldJobs{})).
		ServeHTTP(rr, recoveryCodesPostRequest(t, "Wr0ng!pass"))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
	assert.Equal(t, 1, credentials.failures, "a wrong password is a guess at it")
}

// An empty or omitted password compares nothing, so it is refused as wrong without spending the
// budget (#219, #719).
func TestHandleAccountRecoveryCodesPost_EmptyPasswordIsRefusedUncharged(t *testing.T) {
	for _, tc := range []struct {
		name string
		body map[string]string
	}{
		{"absent", map[string]string{}},
		{"empty", map[string]string{"password": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			user := recoveryCodesUser(t)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()

			encoded, err := json.Marshal(tc.body)
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/account/recovery-codes", bytes.NewReader(encoded))
			req.Header.Set("Content-Type", "application/json")
			req = setTokenContextWithClaims(req, map[string]interface{}{"sub": recoveryCodesSubject})

			credentials := &countingCredentials{}
			rr := httptest.NewRecorder()
			HandleAccountRecoveryCodesPost(database, auditLogger, credentials, heldNotifier(t, &heldJobs{})).
				ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
			assert.Zero(t, credentials.failures)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A whitespace-only password is compared against the stored hash: the right one replaces the
// recovery codes and spends nothing; a wrong one is answered AUTHENTICATION_FAILED, recorded as
// one credential failure, and audited once as auth_failed_pwd with user_id and logged_in_user (#719).
func TestHandleAccountRecoveryCodesPost_WhitespacePasswordIsCompared(t *testing.T) {
	const fifteenSpaces = "               "
	const fourteenSpaces = "              "

	t.Run("right whitespace-only password is accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			password string
		}{
			{"15 spaces", fifteenSpaces},
			{"tab", "\t"},
			{"carriage return and line feed", "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				hash := hashTestPassword(t, tc.password)
				user := &record.User{ID: 81, Enabled: true, PasswordHash: hash, OTPEnabled: true, Level2Generation: 4}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()

				datamocks.ExpectRunInTransaction(database, recoveryCodesTx)
				database.On("GetUserByIDForUpdate", mock.Anything, recoveryCodesTx, user.ID).Return(user, nil).Once()
				database.On("CountUserRecoveryCodes", mock.Anything, recoveryCodesTx, user.ID).Return(10, nil).Once()
				database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, recoveryCodesTx, user.ID).Return(nil).Once()
				database.On("ReplaceUserRecoveryCodes", mock.Anything, recoveryCodesTx, user.ID, mock.Anything).Return(nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, map[string]interface{}{
					"user_id":        user.ID,
					"logged_in_user": recoveryCodesSubject,
				}).Return().Once()

				credentials := &countingCredentials{}
				rr := httptest.NewRecorder()
				HandleAccountRecoveryCodesPost(database, auditLogger, credentials, heldNotifier(t, &heldJobs{})).
					ServeHTTP(rr, recoveryCodesPostRequest(t, tc.password))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				var body api.CreateAccountRecoveryCodesResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Len(t, body.RecoveryCodes, 10)
				assert.Zero(t, credentials.failures)
			})
		}
	})

	t.Run("wrong whitespace-only password is refused and charged", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			stored    string
			submitted string
		}{
			{"spaces against a non-whitespace password", recoveryCodesPassword, "  "},
			{"14 spaces against 15 spaces", fifteenSpaces, fourteenSpaces},
			{"tab against 15 spaces", fifteenSpaces, "\t"},
			{"CRLF against 15 spaces", fifteenSpaces, "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				hash := hashTestPassword(t, tc.stored)
				user := &record.User{ID: 81, Enabled: true, PasswordHash: hash, OTPEnabled: true, Level2Generation: 4}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
					"user_id":        user.ID,
					"logged_in_user": recoveryCodesSubject,
				}).Return().Once()

				credentials := &countingCredentials{}
				rr := httptest.NewRecorder()
				HandleAccountRecoveryCodesPost(database, auditLogger, credentials, heldNotifier(t, &heldJobs{})).
					ServeHTTP(rr, recoveryCodesPostRequest(t, tc.submitted))

				assert.Equal(t, http.StatusBadRequest, rr.Code)
				assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
				assert.Equal(t, 1, credentials.failures, "a wrong whitespace-only password is charged once")
			})
		}
	})
}

// A user without an authenticator has no set to replace: TWO_FACTOR_NOT_ENABLED, nothing written.
func TestHandleAccountRecoveryCodesPost_NoAuthenticatorIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := recoveryCodesUser(t)
	user.OTPEnabled = false
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()

	credentials := &countingCredentials{}
	notifier := &recordingAccountNotifier{}
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, credentials, notifier).
		ServeHTTP(rr, recoveryCodesPostRequest(t, recoveryCodesPassword))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "TWO_FACTOR_NOT_ENABLED", errorCodeOf(t, rr))
	assert.Empty(t, notifier.sent)
	assert.Zero(t, credentials.failures)
}

// An authenticator removed between the request's read and its write: the row, read again under its
// lock, has none, so no set is stored for a user whose codes the removal just deleted.
func TestHandleAccountRecoveryCodesPost_AnAuthenticatorRemovedMeanwhileStoresNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := recoveryCodesUser(t)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()

	datamocks.ExpectRunInTransaction(database, recoveryCodesTx)
	removed := *user
	removed.OTPEnabled = false
	database.On("GetUserByIDForUpdate", mock.Anything, recoveryCodesTx, user.ID).Return(&removed, nil).Once()

	notifier := &recordingAccountNotifier{}
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, &countingCredentials{}, notifier).
		ServeHTTP(rr, recoveryCodesPostRequest(t, recoveryCodesPassword))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "TWO_FACTOR_NOT_ENABLED", errorCodeOf(t, rr))
	assert.Empty(t, notifier.sent)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleAccountRecoveryCodesPost_InvalidBodyIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/recovery-codes", strings.NewReader("{"))
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": recoveryCodesSubject})
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, &countingCredentials{}, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))
}
