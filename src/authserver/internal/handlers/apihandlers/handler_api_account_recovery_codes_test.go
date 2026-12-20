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

func recoveryCodesPostRequest(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/recovery-codes", nil)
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

// Another request changed the password between the initial read and locking the row.
// Under #1278 this surfaces as 409 CONCURRENT_UPDATE rather than AUTHENTICATION_FAILED.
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
			handler := HandleAccountRecoveryCodesPost
			if method == http.MethodDelete {
				handler = HandleAccountRecoveryCodesDelete
			}
			req := recoveryCodesPostRequest(t)
			req.Method = method
			rr := httptest.NewRecorder()
			handler(db, handlersmocks.NewAuditLogger(t), notifier).ServeHTTP(rr, req)
			require.Equal(t, http.StatusConflict, rr.Code)
			assert.Equal(t, "CONCURRENT_UPDATE", errorCodeOf(t, rr))
			assert.Empty(t, notifier.sent)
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
	req := recoveryCodesPostRequest(t)
	req.Method = http.MethodDelete
	notifier := &recordingAccountNotifier{}
	HandleAccountRecoveryCodesDelete(db, handlersmocks.NewAuditLogger(t), notifier).ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "RECOVERY_CODES_NOT_FOUND", errorCodeOf(t, rr))
	assert.Empty(t, notifier.sent)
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

	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, heldNotifier(t, &heldJobs{})).
		ServeHTTP(rr, recoveryCodesPostRequest(t))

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
}

// Both an empty body and `{}` are accepted on POST and DELETE (#1278).
func TestHandleAccountRecoveryCodesPost_AcceptsEmptyJSONObject(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := recoveryCodesUser(t)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()
	datamocks.ExpectRunInTransaction(database, recoveryCodesTx)
	database.On("GetUserByIDForUpdate", mock.Anything, recoveryCodesTx, user.ID).Return(user, nil).Once()
	database.On("CountUserRecoveryCodes", mock.Anything, recoveryCodesTx, user.ID).Return(10, nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, recoveryCodesTx, user.ID).Return(nil).Once()
	database.On("ReplaceUserRecoveryCodes", mock.Anything, recoveryCodesTx, user.ID, mock.Anything).Return(nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, mock.Anything).Return().Once()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/recovery-codes", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": recoveryCodesSubject})
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
}

// A user without an authenticator has no set to replace: TWO_FACTOR_NOT_ENABLED, nothing written.
func TestHandleAccountRecoveryCodesPost_NoAuthenticatorIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := recoveryCodesUser(t)
	user.OTPEnabled = false
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), recoveryCodesSubject).Return(user, nil).Once()

	notifier := &recordingAccountNotifier{}
	rr := httptest.NewRecorder()
	HandleAccountRecoveryCodesPost(database, auditLogger, notifier).
		ServeHTTP(rr, recoveryCodesPostRequest(t))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "TWO_FACTOR_NOT_ENABLED", errorCodeOf(t, rr))
	assert.Empty(t, notifier.sent)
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
	HandleAccountRecoveryCodesPost(database, auditLogger, notifier).
		ServeHTTP(rr, recoveryCodesPostRequest(t))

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
	HandleAccountRecoveryCodesPost(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))
}
