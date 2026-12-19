package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// This file did not exist before #106 stage 5, which the test-landscape sweep recorded as a
// finding: the admin user CRUD endpoints had no unit coverage.

const adminSubject = "the-admin"

func enabledRequest(t *testing.T, userID string, enabled bool) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]bool{"enabled": enabled})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+userID+"/enabled",
		bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("id", userID)
	return setTokenContextWithClaims(withSessionSettings(req), map[string]interface{}{
		"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1),
	})
}

// withSessionSettings puts settings on r's context, which a removal of a user reads its issuer and
// the sessions' lifetimes from.
func withSessionSettings(r *http.Request) *http.Request {
	return r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{Issuer: "https://issuer.example",
		UserSessionIdleTimeoutInSeconds: 3600, UserSessionMaxLifetimeInSeconds: 86400}))
}

// TestHandleUserEnabledPut_RevocationConditionality is the four-row matrix from #106 findings 4
// and 21. The endpoint serves BOTH directions through one handler, so which requests revoke is a
// real branch rather than a formality.
//
// The rule under test: only a genuine enabled-to-disabled transition sweeps. Enabling never does,
// because no credential changed, and re-disabling an already-disabled account never does either,
// because it would advance the generation and evict sessions a previous disable already handled,
// making a repeated request non-idempotent.
//
// Every row asserts EventUpdatedUserDetails still fires. That event is pre-existing and decision 7
// requires it to be untouched, so a row where it stopped firing would be a regression this change
// caused rather than a behaviour it intended.
func TestHandleUserEnabledPut_RevocationConditionality(t *testing.T) {
	const userID = int64(42)

	for _, tc := range []struct {
		label string
		// requestedEnabled is the body's enabled field.
		requestedEnabled bool
		// transitioned is what TrySetUserEnabled reports, standing in for the row's starting
		// state: false means the row was already in the requested state.
		transitioned bool
		wantSweep    bool
	}{
		{
			label:            "disabling a live account sweeps and audits",
			requestedEnabled: false, transitioned: true, wantSweep: true,
		},
		{
			// The idempotence row. A second disable must be a no-op beyond the generic event.
			label:            "disabling an already-disabled account does neither",
			requestedEnabled: false, transitioned: false, wantSweep: false,
		},
		{
			label:            "enabling a disabled account does neither",
			requestedEnabled: true, transitioned: true, wantSweep: false,
		},
		{
			label:            "enabling an already-enabled account does neither",
			requestedEnabled: true, transitioned: false, wantSweep: false,
		},
	} {
		t.Run(tc.label, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).
				Return(&record.User{ID: userID}, nil).Once()

			stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
			if tc.requestedEnabled {
				// Enabling: the compare-and-set runs under the user's row, which tells a user
				// already enabled from one who is gone (#796 decision 3), with no sweep after it.
				// Both directions go through it, so neither stays on the full-row UpdateUser that
				// decision 14 rules out.
				expectUserRowTaken(database, apiRevokeTx, &record.User{ID: userID, Email: "user@example.org", Enabled: !tc.transitioned})
				database.On("GetSettingsByIDForShare", mock.Anything, apiRevokeTx, int64(1)).Return(&record.Settings{}, nil).Once()
				database.On("TrySetUserEnabled", mock.Anything, apiRevokeTx, userID, false, true).
					Return(tc.transitioned, nil).Once()
			} else {
				expectGuardOfOrdinaryUser(database, apiRevokeTx, userID)
				expectUserRowTaken(database, apiRevokeTx, &record.User{ID: userID, Enabled: tc.transitioned})
				database.On("TrySetUserEnabled", mock.Anything, apiRevokeTx, userID, true, false).
					Return(tc.transitioned, nil).Once()
				if tc.transitioned {
					database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).
						Return(int64(4), nil).Once()
					database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).
						Return(int64(0), nil).Once()
					database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, userID).
						Return([]*record.RefreshToken{}, nil).Once()
					database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(4)).
						Return(nil).Once()
					database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, userID).
						Return([]record.UserSession{}, nil).Once()
				}
			}

			// The pre-existing event, on every row.
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserDetails, mock.Anything).Return().Once()
			var revocationPayload map[string]interface{}
			if tc.wantSweep {
				auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).
					Run(func(args mock.Arguments) {
						revocationPayload = args.Get(2).(map[string]interface{})
					}).Return().Once()
			}

			// The response re-reads the user.
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).
				Return(&record.User{ID: userID, Enabled: tc.requestedEnabled}, nil).Once()

			rr := httptest.NewRecorder()
			handler := HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{})
			handler.ServeHTTP(rr, enabledRequest(t, "42", tc.requestedEnabled))

			assert.Equal(t, http.StatusOK, rr.Code)
			if !tc.requestedEnabled && !tc.transitioned {
				// Already disabled: the body leaves the helper on the sentinel, so the empty
				// transaction rolls back rather than commits, and the caller still answers 200.
				require.ErrorIs(t, stub.BodyErr, errUserAlreadyDisabled)
			} else {
				require.NoError(t, stub.BodyErr)
			}
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)

			if tc.wantSweep {
				require.NotNil(t, revocationPayload)
				assert.Equal(t, "account_disabled", revocationPayload["reason"])
				assert.Equal(t, adminSubject, revocationPayload["logged_in_user"])
				// Nothing preserved on this site, reported as "" rather than omitted.
				value, present := revocationPayload["preserved_session_identifier"]
				assert.True(t, present)
				assert.Empty(t, value)
			} else {
				// No generation advance and no revocation event. Both matter: the first is the
				// state change, the second is the claim about it.
				database.AssertNotCalled(t, "IncrementUserAuthStateGeneration",
					mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRevokedUserAuthState,
					mock.Anything)
			}

			// Never the full-row write, in either direction (decision 14).
			database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// TestHandleUserEnabledPut_SweepFailureRollsBack: the disable transition succeeded and the
// sweep then failed. The compare-and-set must not survive, so the user stays enabled and no event
// claims otherwise.
func TestHandleUserEnabledPut_SweepFailureRollsBack(t *testing.T) {
	const userID = int64(42)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID}, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
	expectGuardOfOrdinaryUser(database, apiRevokeTx, userID)
	expectUserRowTaken(database, apiRevokeTx, &record.User{ID: userID, Enabled: true})
	database.On("TrySetUserEnabled", mock.Anything, apiRevokeTx, userID, true, false).Return(true, nil).Once()
	database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).
		Return(int64(0), assert.AnError).Once()

	rr := httptest.NewRecorder()
	handler := HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{})
	handler.ServeHTTP(rr, enabledRequest(t, "42", false))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	database.AssertExpectations(t)
	require.ErrorIs(t, stub.BodyErr, assert.AnError, "the body hands its error to the helper, which rolls back")
	// Not even the pre-existing event: the disable did not happen, so recording it as a user
	// detail update would be false.
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// expectUserRowTaken registers the enabled endpoint's read of the user under its lock on tx, which
// answers user, or nil for a user deleted before the write.
func expectUserRowTaken(database *datamocks.Database, tx *sql.Tx, user *record.User) {
	database.On("GetUserByIDForUpdate", mock.Anything, tx, int64(42)).Return(user, nil).Once()
}

// TestHandleUserEnabledPut_AUserDeletedMeanwhile: another administrator deletes the user after
// the endpoint first read them (#796 decision 3). Deleted before the write, the request answers
// 404 and writes nothing, logs no audit event and sends no logout token. Deleted after the write
// committed, it answers 404 too, and what the committed write did stands: its audit events, and a
// disable's logout tokens. A request that changes nothing on a user who is there keeps its 200 and
// its event: TestHandleUserEnabledPut_RevocationConditionality's rows for an account already in
// the requested state.
func TestHandleUserEnabledPut_AUserDeletedMeanwhile(t *testing.T) {
	const userID = int64(42)
	app := record.Client{ID: 7, ClientIdentifier: "app-holding-a-grant",
		BackchannelLogoutURI: "https://app.example/backchannel"}

	for _, enabled := range []bool{false, true} {
		direction := "disabling"
		if enabled {
			direction = "enabling"
		}
		// The user as the endpoint first reads them: in the state the request changes.
		user := &record.User{ID: userID, Subject: "sub-42", Email: "user@example.org", Enabled: !enabled}

		t.Run(direction+" a user deleted before the write", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}

			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
			stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
			if !enabled {
				expectAdministratorsLock(database, apiRevokeTx)
			}
			expectUserRowTaken(database, apiRevokeTx, nil)

			rr := httptest.NewRecorder()
			HandleUserEnabledPut(database, auditLogger, logoutTokens).ServeHTTP(rr, enabledRequest(t, "42", enabled))

			require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "NOT_FOUND", code)
			assert.Equal(t, "User not found", description)
			require.ErrorIs(t, stub.BodyErr, errAccountGone, "the body finds no row, so the helper rolls back")
			database.AssertExpectations(t)
			database.AssertNotCalled(t, "TrySetUserEnabled", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			assert.Empty(t, logoutTokens.sent, "no logout token")
		})

		t.Run(direction+" a user deleted after the write committed", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}

			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
			stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
			if enabled {
				expectUserRowTaken(database, apiRevokeTx, user)
				database.On("GetSettingsByIDForShare", mock.Anything, apiRevokeTx, int64(1)).Return(&record.Settings{}, nil).Once()
				database.On("TrySetUserEnabled", mock.Anything, apiRevokeTx, userID, false, true).Return(true, nil).Once()
			} else {
				expectGuardOfOrdinaryUser(database, apiRevokeTx, userID)
				expectUserRowTaken(database, apiRevokeTx, user)
				database.On("TrySetUserEnabled", mock.Anything, apiRevokeTx, userID, true, false).Return(true, nil).Once()
				database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).Return(int64(4), nil).Once()
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).Return(int64(0), nil).Once()
				database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, userID).Return([]record.UserSession{}, nil).Once()
				// An app on none of the user's sessions holds a grant, so the disable owes it a
				// logout token naming the user alone (#784 decision 3).
				database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, apiRevokeTx, userID, mock.Anything).
					Return([]int64{app.ID}, nil).Once()
				database.On("GetClientsByIDs", mock.Anything, apiRevokeTx, []int64{app.ID}).Return([]record.Client{app}, nil).Once()
				database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, userID).Return([]*record.RefreshToken{}, nil).Once()
				database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(4)).Return(nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
			}
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserDetails, mock.Anything).Return().Once()
			// The response's read of the user finds them gone.
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return((*record.User)(nil), nil).Once()

			rr := httptest.NewRecorder()
			HandleUserEnabledPut(database, auditLogger, logoutTokens).ServeHTTP(rr, enabledRequest(t, "42", enabled))

			require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "NOT_FOUND", code)
			assert.Equal(t, "User not found", description)
			require.NoError(t, stub.BodyErr, "the write committed")
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			if enabled {
				assert.Empty(t, logoutTokens.sent, "an enable tells no app")
			} else {
				assert.Equal(t, [][]backchannel.Delivery{{{
					ClientID: 7, ClientIdentifier: "app-holding-a-grant", URI: "https://app.example/backchannel",
					UserID: userID, Subject: "sub-42",
				}}}, logoutTokens.sent, "the committed disable's logout token stands")
			}
		})
	}
}

// TestHandleUserPasswordPut_RevokesEverything covers the fourth site, the one the issue never
// mentioned (#106 decision 2). An admin setting another user's password revokes all of that
// user's state with no exceptSid: the admin's own session belongs to a different user and is
// unaffected.
func TestHandleUserPasswordPut_RevokesEverything(t *testing.T) {
	const userID = int64(42)
	const newPassword = "N3wP4ss!word"

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	passwordValidator := accountvalidation.NewPasswordValidator()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID}, nil).Once()
	var savedHash string
	// The row the write replaces, read under its lock for the notice (#724 decision 6).
	database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, userID).Return(&record.User{ID: userID}, nil).Once()
	database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, userID, mock.Anything).
		Run(func(args mock.Arguments) {
			savedHash = args.Get(3).(string)
		}).Return(nil).Once()
	stubSweep(database, userID, 4)

	auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserAuthentication, mock.Anything).Return().Once()
	var payload map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).
		Run(func(args mock.Arguments) {
			payload = args.Get(2).(map[string]interface{})
		}).Return().Once()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).
		Return(&record.User{ID: userID, Enabled: true}, nil).Once()

	body, err := json.Marshal(map[string]string{"newPassword": newPassword})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/password", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("id", "42")
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{PasswordPolicy: record.PasswordPolicyLow})
	req = setTokenContextWithClaims(req.WithContext(ctx),
		map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1)})

	rr := httptest.NewRecorder()
	handler := HandleUserPasswordPut(database, passwordValidator, auditLogger, heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{})
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)

	assert.True(t, passwordhash.Verify(savedHash, newPassword))
	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	// No exceptSid, so no sid-scoped query and nothing promoted.
	database.AssertNotCalled(t, "GetRefreshTokensBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)

	require.NotNil(t, payload)
	assert.Equal(t, "admin_password_set", payload["reason"])
	assert.Equal(t, adminSubject, payload["logged_in_user"])
	assert.Equal(t, userID, payload["user_id"])
	value, present := payload["preserved_session_identifier"]
	assert.True(t, present)
	assert.Empty(t, value)
}

// TestHandleUserPasswordPut_AUserDeletedMeanwhile: another administrator deletes the user after the
// endpoint first read them, as TestHandleUserEnabledPut_AUserDeletedMeanwhile does to the enabled
// endpoint (#796 decision 3). Deleted before the write, the request answers 404 and writes nothing,
// audits nothing, sends no logout token and tells nobody. Deleted after the write committed, it
// answers 404 too, and what the committed write did stands: its two audit events, its logout token
// and its notice. SMTP is on and the address verified in both, so a notice could have been sent.
func TestHandleUserPasswordPut_AUserDeletedMeanwhile(t *testing.T) {
	const userID = adminPasswordNoticeUserID
	app := record.Client{ID: 7, ClientIdentifier: "app-holding-a-grant",
		BackchannelLogoutURI: "https://app.example/backchannel"}

	t.Run("a user deleted before the write", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}
		jobs := &heldJobs{}

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(adminPasswordNoticeRow("the-old-hash"), nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, userID).Return((*record.User)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleUserPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, heldNotifier(t, jobs), logoutTokens).
			ServeHTTP(rr, adminPasswordNoticeRequest(t, passwordNoticeSettings(), adminPasswordNoticeNew))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		assert.Equal(t, "User not found", description)
		require.ErrorIs(t, stub.BodyErr, errAccountGone, "the body finds no row, so the helper rolls back")
		database.AssertExpectations(t)
		database.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, logoutTokens.sent, "no logout token")
		assert.Empty(t, jobs.jobs, "no notice is handed off")
	})

	t.Run("a user deleted after the write committed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}
		jobs := &heldJobs{}

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(adminPasswordNoticeRow("the-old-hash"), nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, userID).Return(adminPasswordNoticeRow("the-old-hash"), nil).Once()
		database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, userID, mock.Anything).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).Return(int64(5), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).Return(int64(0), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, userID).Return([]record.UserSession{}, nil).Once()
		// An app on none of the user's sessions holds a grant, so the password set owes it a
		// logout token naming the user alone (#784 decision 3).
		database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, apiRevokeTx, userID, mock.Anything).
			Return([]int64{app.ID}, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, apiRevokeTx, []int64{app.ID}).Return([]record.Client{app}, nil).Once()
		database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, userID).Return([]*record.RefreshToken{}, nil).Once()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(5)).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserAuthentication, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
		// The response's read of the user finds them gone.
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return((*record.User)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleUserPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, heldNotifier(t, jobs), logoutTokens).
			ServeHTTP(rr, adminPasswordNoticeRequest(t, passwordNoticeSettings(), adminPasswordNoticeNew))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		assert.Equal(t, "User not found", description)
		require.NoError(t, stub.BodyErr, "the write committed")
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		assert.Equal(t, [][]backchannel.Delivery{{{
			ClientID: 7, ClientIdentifier: "app-holding-a-grant", URI: "https://app.example/backchannel",
			UserID: userID, Subject: "the-target",
		}}}, logoutTokens.sent, "the committed change's logout token stands")
		assert.Len(t, jobs.jobs, 1, "the committed change's notice stands")
	})
}

// TestHandleUserOTPPut_DisableCommitsBothWritesAtomically is the admin half of #111 decision 13.
// Decision 4 names two disable sites and this is the second: they share otpcredential.Remove, and this case
// is what pins that this handler goes through it rather than keeping two unbound writes of its own.
// Its account sibling, TestHandleAccountOTPPut_Disable_CommitsBothWritesAtomically, carries the
// reasoning about why the two writes have to commit together.
func TestHandleUserOTPPut_DisableCommitsBothWritesAtomically(t *testing.T) {
	const userID = int64(42)

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := &record.User{ID: userID, Enabled: true, OTPEnabled: true}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()

	var calls []string
	datamocks.ExpectRunInTransaction(database, otpDisableTx, func(edge string) { calls = append(calls, edge) })
	database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, userID, user.Level2Generation).
		Return(true, nil).Run(func(mock.Arguments) { calls = append(calls, "remove") }).Once()
	database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, userID).Return(nil).
		Run(func(mock.Arguments) { calls = append(calls, "reset") }).Once()
	// The authenticator's recovery codes go with it, so an administrator turning two-factor
	// authentication off leaves none of them working (#257 decision 3).
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, userID).Return(nil).Once()
	database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, userID).Return(false, nil).
		Run(func(mock.Arguments) { calls = append(calls, "delete-codes") }).Once()
	// The counter joins the same transaction here for free, because both disable sites share
	// otpcredential.Remove. That is what closes the hole #242 found at this endpoint specifically: it
	// flagged no session at all, so a target user whose authenticator an administrator removed
	// kept every live session asserting amr ["pwd","otp"] for it.
	database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, userID).Return(int64(1), nil).
		Run(func(mock.Arguments) { calls = append(calls, "increment") }).Once()
	// Remembered browsers are purged inside the same transaction before lowering sessions (#1170 decision 4).
	database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, userID).Return(int64(0), nil).
		Run(func(mock.Arguments) { calls = append(calls, "purge-browsers") }).Once()
	// And the user's sessions are lowered to what a password alone earns, in the same transaction,
	// so none goes on naming the authenticator once it is gone (#542 decision 1).
	database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, userID).Return(user, nil).Once()
	database.On("LowerUserSessions", mock.Anything, otpDisableTx, userID, "pwd", record.ACRLevel2Optional).Return(nil).
		Run(func(mock.Arguments) { calls = append(calls, "lower") }).Once()

	// The administrator who removed it, as every other administrative event names them (#522
	// decision 7).
	auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, map[string]interface{}{
		"user_id":        userID,
		"logged_in_user": adminSubject,
	}).Return().Once()
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).
		Return(&record.User{ID: userID, Enabled: true}, nil).Once()

	body, err := json.Marshal(map[string]bool{"enabled": false})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/otp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("id", "42")
	req = setTokenContextWithClaims(req, map[string]interface{}{
		"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1),
	})

	rr := httptest.NewRecorder()
	HandleUserOTPPut(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{"begin", "remove", "reset", "delete-codes", "increment", "purge-browsers", "lower", "commit"}, calls,
		"every write belongs inside one transaction, otp_enabled first per #111 decision 10, "+
			"the counter advance per #242 decision 2, remembered browsers purged per #1170 decision 4 "+
			"and the sessions lowered per #542 decision 1")
	assert.False(t, user.OTPEnabled)
}

// TestHandleUserOTPPut_ALostCompareAndSetIsAnsweredFromARead is the administrator's disable losing
// its compare-and-set (#471 decision 2): OTP already off is the existing 400, and an authenticator
// replaced under the request is a 409 that removes nothing. The console sends either through
// HandleAPIError, as it does today's 400.
func TestHandleUserOTPPut_ALostCompareAndSetIsAnsweredFromARead(t *testing.T) {
	const userID = int64(42)

	testCases := []struct {
		name       string
		reread     *record.User
		wantStatus int
		wantCode   string
	}{
		{
			name:       "another removal landed",
			reread:     &record.User{ID: userID, Enabled: true, OTPEnabled: false, Level2Generation: 8},
			wantStatus: http.StatusBadRequest,
			wantCode:   "OTP_NOT_ENABLED",
		},
		{
			name:       "the authenticator was replaced",
			reread:     &record.User{ID: userID, Enabled: true, OTPEnabled: true, Level2Generation: 9},
			wantStatus: http.StatusConflict,
			wantCode:   "CONCURRENT_UPDATE",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			user := &record.User{ID: userID, Enabled: true, OTPEnabled: true, Level2Generation: 7}
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
			datamocks.ExpectRunInTransaction(database, otpDisableTx)
			database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, userID, int64(7)).Return(false, nil).Once()
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(tc.reread, nil).Once()

			body, err := json.Marshal(map[string]bool{"enabled": false})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/otp", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.SetPathValue("id", "42")
			req = setTokenContextWithClaims(req, map[string]interface{}{
				"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1),
			})

			rr := httptest.NewRecorder()
			HandleUserOTPPut(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, req)

			assert.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			assert.Equal(t, tc.wantCode, errorCodeOf(t, rr))
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "ResetUserOTPStep", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "IncrementUserLevel2Generation", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// TestHandleUserOTPPut_AUserDeletedMeanwhile: another administrator deletes the user after the
// endpoint first read them (#796 decision 3). Deleted before the removal, whose compare-and-set
// then matches no row, the request answers 404 and removes nothing, audits nothing and tells
// nobody. Deleted after the removal committed, it answers 404 too, and what the removal did
// stands: its audit event and its notice. SMTP is on and the address verified in both, so a notice
// could have been sent.
func TestHandleUserOTPPut_AUserDeletedMeanwhile(t *testing.T) {
	enrolled := func(t *testing.T) *record.User {
		user := otpNoticeUser(t)
		user.OTPEnabled = true
		return user
	}

	t.Run("a user deleted before the removal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		jobs := &heldJobs{}
		user := enrolled(t)

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(false, nil).Once()
		// The lost compare-and-set's re-read finds the user gone.
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return((*record.User)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleUserOTPPut(database, auditLogger, heldNotifier(t, jobs)).
			ServeHTTP(rr, adminOTPNoticeRequest(t, passwordNoticeSettings(), user.ID))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		assert.Equal(t, "User not found", description)
		database.AssertExpectations(t)
		database.AssertNotCalled(t, "ResetUserOTPStep", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "IncrementUserLevel2Generation", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, jobs.jobs, "no notice is handed off")
	})

	t.Run("a user deleted after the removal committed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		jobs := &heldJobs{}
		user := enrolled(t)

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(0), nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()
		// The response's read of the user finds them gone.
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return((*record.User)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleUserOTPPut(database, auditLogger, heldNotifier(t, jobs)).
			ServeHTTP(rr, adminOTPNoticeRequest(t, passwordNoticeSettings(), user.ID))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		assert.Equal(t, "User not found", description)
		require.NoError(t, stub.BodyErr, "the removal committed")
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		assert.Len(t, jobs.jobs, 1, "the committed removal's notice stands")
	})
}

// TestHandleUserCreatePost_InsertsTheUserHoldingItsResetCode covers the admin user-create path,
// which is one of the three places Goiabada issues a password-reset link.
//
// Two properties. The hash inserted beside the encrypted code is the hash of the code that actually
// went into the link: it is the only thing that will find this row when the link comes back, since
// the link carries the code and no email address (#112), so a hash of anything else leaves the new
// user unable to set a password at all. And the code reaches the row through the insert, with no
// write after it: a whole-row save of the user it had just created could undo whatever another
// request changed in between, a disable or a password set (#471 decision 4).
func TestHandleUserCreatePost_InsertsTheUserHoldingItsResetCode(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	userCreator := accounthandlersmocks.NewUserCreator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)

	handler := HandleUserCreatePost(pageRenderer, database, userCreator,
		accountvalidation.NewEmailValidator(database),
		accountvalidation.NewProfileValidator(database),
		accountvalidation.NewPasswordValidator(),
		auditLogger, emailSender, testDataCipher, testBaseURL)

	body, err := json.Marshal(map[string]interface{}{
		"email":           "newuser@example.com",
		"givenName":       "Ana",
		"familyName":      "Silva",
		"setPasswordType": "email",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	// The administrator's console asks in Portuguese; the setup email goes to the new user, who has
	// chosen no page language and has no Language and region, so it is in English (#631).
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp", SMTPEnabled: true, SMTPHost: "smtp.example.com", SMTPFromName: "Acme"}))

	createdUser := &record.User{ID: 7, Email: "newuser@example.com"}

	database.On("GetUserByEmail", mock.Anything, mock.Anything, "newuser@example.com").Return(nil, nil)
	// The setup email is rendered before the user is created, so a render that fails refuses the
	// request with nothing written (#725).
	var rendered bool
	var input *usercreation.Input
	userCreator.On("CreateUser", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			require.True(t, rendered, "the setup email must be rendered before the user is created")
			input = args.Get(1).(*usercreation.Input)
		}).
		Return(&usercreation.Result{User: createdUser}, nil)
	auditLogger.On("Log", mock.Anything, audit.EventCreatedUser, mock.Anything).Return()
	var emailed emailtemplate.Values
	var renderLocale string
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.NewUserSetup, mock.Anything).
		Run(func(args mock.Arguments) {
			rendered = true
			renderLocale = i18n.LocaleTag(args.Get(0).(*http.Request).Context())
			emailed = args.Get(2).(emailtemplate.Values)
		}).Return(emailtemplate.Message{Subject: "TestApp - create a password for your new account", HTML: "<p>x</p>"}, nil)
	// The relay is the request's settings (#433).
	var sent *emaildelivery.SendEmailInput
	emailSender.On("SendEmail", mock.Anything,
		emaildelivery.SMTPConfig{Host: "smtp.example.com", FromName: "Acme"}, mock.Anything).
		Run(func(args mock.Arguments) { sent = args.Get(2).(*emaildelivery.SendEmailInput) }).Return(emaildelivery.SendResult{}, nil)

	before := time.Now().UTC()
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	after := time.Now().UTC()

	require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	require.NotNil(t, input)

	// Derived from the code the handler issued, decrypted out of what it handed the insert,
	// rather than from a value this test chose.
	issuedCode, err := testDataCipher.Decrypt(input.ForgotPasswordCodeEncrypted)
	require.NoError(t, err)
	require.NotEmpty(t, issuedCode)
	assert.Equal(t, hashutil.HashString(issuedCode), input.ForgotPasswordCodeHash,
		"the inserted hash must be the hash of the code that was issued")
	require.True(t, input.ForgotPasswordCodeIssuedAt.Valid,
		"a code with no issued-at is refused by the reset page as expired")
	// Allow a wall-clock step of up to a minute either way (#872).
	assert.False(t, input.ForgotPasswordCodeIssuedAt.Time.Before(before.Add(-time.Minute)),
		"the code is issued by this request")
	assert.False(t, input.ForgotPasswordCodeIssuedAt.Time.After(after.Add(time.Minute)))

	// This site's only job is to hand the issued code to the shared builder; the link's shape
	// and the absence of an address in it belong to ResetPasswordLink's own tests (#112
	// decision 5).
	assert.Equal(t, emaillinks.ResetPasswordLink(testBaseURL, issuedCode, ""), emailed.Link,
		"the emailed link must be the shared builder's output for the code that was issued")
	assert.Equal(t, "Ana Silva", emailed.Name, "the email greets the new user by the names the request carried")
	assert.Equal(t, 24*time.Hour, emailed.Expiry, "the email says the link works for a day (#818 decision 4)")
	assert.Equal(t, "en", renderLocale, "the email is the new user's, in English, not the administrator's language")
	require.NotNil(t, sent)
	assert.Equal(t, "TestApp - create a password for your new account", sent.Subject, "the subject is the rendered email's")
	assert.Equal(t, "newuser@example.com", sent.To)

	// The answer says the email was sent (#725 decision 12).
	assert.Equal(t, json.RawMessage("true"), createAnswerMembers(t, rr)["setupEmailSent"])

	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)
	emailSender.AssertExpectations(t)
}

// TestHandleUserCreatePost_ASetupEmailThatFailsToSendAnswersTheUser is #725: the user and its
// reset code are already stored by the insert when the relay refuses the mail, so the answer is 201
// with the user and setupEmailSent false, where it was a 500 for a user that existed and a retry
// was refused as a taken address. Nothing is written or deleted after the create, and the failure is
// one error record that names the user and not the address.
func TestHandleUserCreatePost_ASetupEmailThatFailsToSendAnswersTheUser(t *testing.T) {
	capture := logtest.CaptureSlog(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	userCreator := accounthandlersmocks.NewUserCreator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)

	handler := HandleUserCreatePost(pageRenderer, database, userCreator,
		accountvalidation.NewEmailValidator(database),
		accountvalidation.NewProfileValidator(database),
		accountvalidation.NewPasswordValidator(),
		auditLogger, emailSender, testDataCipher, testBaseURL)

	body, err := json.Marshal(map[string]interface{}{
		"email":           "newuser@example.com",
		"setPasswordType": "email",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp", SMTPEnabled: true}))

	database.On("GetUserByEmail", mock.Anything, mock.Anything, "newuser@example.com").Return(nil, nil).Once()
	var input *usercreation.Input
	userCreator.On("CreateUser", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { input = args.Get(1).(*usercreation.Input) }).
		Return(&usercreation.Result{User: &record.User{ID: 7, Subject: "3f2a1c4e-5b6d-4e8f-9a0b-1c2d3e4f5a6b", Email: "newuser@example.com", Enabled: true}}, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventCreatedUser, mock.Anything).Return().Once()
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.NewUserSetup, mock.Anything).
		Return(emailtemplate.Message{Subject: "TestApp - create a password for your new account", HTML: "<p>x</p>"}, nil).Once()
	emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).
		Run(func(mock.Arguments) { require.NotNil(t, input, "the create must finish before the mail is sent") }).
		Return(emaildelivery.SendResult{}, errs.New("the relay refused the message")).Once()

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	members := createAnswerMembers(t, rr)
	assert.Equal(t, json.RawMessage("false"), members["setupEmailSent"])
	var answered api.UserResponse
	require.NoError(t, json.Unmarshal(members["user"], &answered))
	assert.Equal(t, int64(7), answered.ID)
	assert.Equal(t, "newuser@example.com", answered.Email)

	// The code the insert stored is a usable one: its hash finds the row the link points at, and
	// its issued-at keeps the reset page from refusing it as expired.
	require.NotNil(t, input)
	issuedCode, err := testDataCipher.Decrypt(input.ForgotPasswordCodeEncrypted)
	require.NoError(t, err)
	require.NotEmpty(t, issuedCode)
	assert.Equal(t, hashutil.HashString(issuedCode), input.ForgotPasswordCodeHash)
	assert.True(t, input.ForgotPasswordCodeIssuedAt.Valid)

	records := capture.Records()
	require.Len(t, records, 1, capture.Text())
	assert.Equal(t, slog.LevelError, records[0].Level)
	assert.Equal(t, int64(7), records[0].Attrs["user_id"])
	assert.NotNil(t, records[0].Attrs["error"])
	assert.NotContains(t, capture.Text(), "newuser@example.com", "the record names no address")

	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
}

// A setup email that cannot be rendered refuses the request before anything is written: no user,
// no code and no audit entry, so the administrator can try again with the same address (#725
// decision 11).
func TestHandleUserCreatePost_ASetupEmailThatCannotBeRenderedCreatesNothing(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	userCreator := accounthandlersmocks.NewUserCreator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)

	handler := HandleUserCreatePost(pageRenderer, database, userCreator,
		accountvalidation.NewEmailValidator(database),
		accountvalidation.NewProfileValidator(database),
		accountvalidation.NewPasswordValidator(),
		auditLogger, emailSender, testDataCipher, testBaseURL)

	body, err := json.Marshal(map[string]interface{}{
		"email":           "newuser@example.com",
		"setPasswordType": "email",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp", SMTPEnabled: true}))

	database.On("GetUserByEmail", mock.Anything, mock.Anything, "newuser@example.com").Return(nil, nil).Once()
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.NewUserSetup, mock.Anything).
		Return(emailtemplate.Message{}, errs.New("the email layout is missing")).Once()

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	assert.Equal(t, "INTERNAL_SERVER_ERROR", errorCodeOf(t, rr))

	userCreator.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	emailSender.AssertNotCalled(t, "SendEmail", mock.Anything, mock.Anything, mock.Anything)
}

// createAnswerMembers is the create answer's top-level members as they were written, so a test can
// tell a member that is false from one that is not there.
func createAnswerMembers(t *testing.T, rr *httptest.ResponseRecorder) map[string]json.RawMessage {
	t.Helper()
	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &members), rr.Body.String())
	return members
}

// The password arm issues no code: the account is reachable through the password it was created
// with, and a code beside it would be a second, unasked-for way in for whoever reads the mailbox.
func TestHandleUserCreatePost_APasswordCreateInsertsNoResetCode(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	userCreator := accounthandlersmocks.NewUserCreator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)

	handler := HandleUserCreatePost(pageRenderer, database, userCreator,
		accountvalidation.NewEmailValidator(database),
		accountvalidation.NewProfileValidator(database),
		accountvalidation.NewPasswordValidator(),
		auditLogger, emailSender, testDataCipher, testBaseURL)

	body, err := json.Marshal(map[string]interface{}{
		"email":           "newuser@example.com",
		"setPasswordType": "now",
		"password":        "a-long-enough-password-1",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp", SMTPEnabled: true}))

	database.On("GetUserByEmail", mock.Anything, mock.Anything, "newuser@example.com").Return(nil, nil)
	var input *usercreation.Input
	userCreator.On("CreateUser", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { input = args.Get(1).(*usercreation.Input) }).
		Return(&usercreation.Result{User: &record.User{ID: 7, Email: "newuser@example.com"}}, nil)
	auditLogger.On("Log", mock.Anything, audit.EventCreatedUser, mock.Anything).Return()

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	assert.NotContains(t, createAnswerMembers(t, rr), "setupEmailSent", "no setup email was asked for")
	require.NotNil(t, input)
	assert.Empty(t, input.ForgotPasswordCodeEncrypted)
	assert.Empty(t, input.ForgotPasswordCodeHash)
	assert.False(t, input.ForgotPasswordCodeIssuedAt.Valid)
}

// TestHandleUserCreatePost_LostRaceOnTheEmailAnswers409 covers the branch decision 15 built the
// unique-key sentinel for.
//
// HandleUserCreatePost pre-checks the address with GetUserByEmail and answers 409 from that,
// which is the ordinary case and what the integration suite exercises. This is the race that check
// cannot close: a concurrent create takes the address between the read and the write, the engine
// refuses the insert, and the data layer tags the failure with data.ErrUniqueViolation.
//
// Before #279 the branch tested the driver's sentence for the words "email" and "already", which
// matched none of the four engines' duplicate-key messages, so every lost race answered 500 and the
// caller was told to report a bug rather than to pick another address.
//
// The error is wrapped twice on the way here, as it is in production -- ExecSQL tags, CreateUser
// wraps, the user creator wraps -- because a bare type assertion or a comparison against the
// outermost error would pass on an untouched sentinel and fail on the real one.
func TestHandleUserCreatePost_LostRaceOnTheEmailAnswers409(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	userCreator := accounthandlersmocks.NewUserCreator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)

	handler := HandleUserCreatePost(pageRenderer, database, userCreator,
		accountvalidation.NewEmailValidator(database),
		accountvalidation.NewProfileValidator(database),
		accountvalidation.NewPasswordValidator(),
		auditLogger, emailSender, testDataCipher, testBaseURL)

	body, err := json.Marshal(map[string]interface{}{
		"email":           "taken@example.com",
		"setPasswordType": "now",
		"password":        "a-long-enough-password-1",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp"}))

	// The pre-check passes: at this instant nobody holds the address.
	database.On("GetUserByEmail", mock.Anything, mock.Anything, "taken@example.com").Return(nil, nil)
	// By the time the insert runs, somebody does.
	lostRace := errs.Wrap(errs.Wrap(
		errs.Wrap(errs.Errorf("%w: %w", data.ErrUniqueViolation,
			errors.New("Duplicate entry 'taken@example.com' for key 'users.idx_email'")),
			"unable to execute SQL"),
		"unable to insert user"), "unable to create user")
	userCreator.On("CreateUser", mock.Anything, mock.Anything).Return(nil, lostRace)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, "EMAIL_ALREADY_EXISTS", resp["error_code"],
		"the caller routes on the status, but the code is what tells it which field to change")

	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)
	userCreator.AssertExpectations(t)
}

// TestHandleUserCreatePost_AnyOtherCreateFailureAnswers500 is the other side of that branch, and
// it is what stops the 409 from becoming the answer to every failed create. A caller told 409 will
// retry with a different address; told 500, it reports the failure, which is the right thing to do
// when the write failed for a reason no address change fixes.
func TestHandleUserCreatePost_AnyOtherCreateFailureAnswers500(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	userCreator := accounthandlersmocks.NewUserCreator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)

	handler := HandleUserCreatePost(pageRenderer, database, userCreator,
		accountvalidation.NewEmailValidator(database),
		accountvalidation.NewProfileValidator(database),
		accountvalidation.NewPasswordValidator(),
		auditLogger, emailSender, testDataCipher, testBaseURL)

	body, err := json.Marshal(map[string]interface{}{
		"email":           "fresh@example.com",
		"setPasswordType": "now",
		"password":        "a-long-enough-password-1",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp"}))

	database.On("GetUserByEmail", mock.Anything, mock.Anything, "fresh@example.com").Return(nil, nil)
	userCreator.On("CreateUser", mock.Anything, mock.Anything).Return(nil,
		errs.Wrap(errs.New("connection refused"), "unable to execute SQL"))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, "INTERNAL_SERVER_ERROR", resp["error_code"])

	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)
	userCreator.AssertExpectations(t)
}

// TestHandleUserCreatePost_SetPasswordTypeMatrix is the whole of what setPasswordType decides,
// on both SMTP settings, including the cell that used to fall through both arms.
//
// openapi.yaml publishes the property as enum [now, email] and leaves it out of the schema's
// required array, which in OpenAPI means absent is allowed and a present value must be one of the
// two. The handler compared against the two and refused nothing else, so with SMTP configured a
// third value -- the field's absence included -- took neither the password branch nor the email
// branch: the row was created enabled, holding authserver:manage-account, with no password hash, no
// forgot-password code and no setup email. Nobody was ever told the account existed.
//
// The rows below are the contract as it now stands: a present value outside the set is refused, an
// absent one is "now", and "email" is the one value that skips the password, and only where there
// is SMTP to send it with. The two arms are driven by one boolean, so "neither" is no longer a
// reachable state; these rows are what would go red if that boolean were split back into two
// independent conditions.
func TestHandleUserCreatePost_SetPasswordTypeMatrix(t *testing.T) {
	const goodPassword = "password123"

	for _, tc := range []struct {
		name string
		// setPasswordType is omitted from the body entirely when absent is true, which is the
		// case the schema permits and the one the defect was reachable through.
		setPasswordType string
		absent          bool
		smtpEnabled     bool
		password        string

		wantStatus  int
		wantCreated bool
		wantEmail   bool
		wantMessage string
	}{
		{name: "now with a password", setPasswordType: "now", smtpEnabled: true,
			password: goodPassword, wantStatus: http.StatusCreated, wantCreated: true},
		{name: "now without a password", setPasswordType: "now", smtpEnabled: true,
			wantStatus: http.StatusBadRequest, wantMessage: "Password is required"},
		{name: "now with no smtp", setPasswordType: "now", smtpEnabled: false,
			password: goodPassword, wantStatus: http.StatusCreated, wantCreated: true},

		{name: "email sends the setup mail", setPasswordType: "email", smtpEnabled: true,
			wantStatus: http.StatusCreated, wantCreated: true, wantEmail: true},
		// With no SMTP there is no mail to send, so the password is required whatever the field
		// says. This is the one row where "email" does not mean email, and it is long-standing
		// behaviour that the refusal above must not have disturbed.
		{name: "email with no smtp still needs a password", setPasswordType: "email",
			smtpEnabled: false, password: goodPassword,
			wantStatus: http.StatusCreated, wantCreated: true},
		{name: "email with no smtp and no password", setPasswordType: "email", smtpEnabled: false,
			wantStatus: http.StatusBadRequest, wantMessage: "Password is required"},

		// Absent is permitted by the schema and defaults to "now": it asks for a password rather
		// than creating an account nobody can reach. Before the fix the first of these two was a
		// 201 with an empty hash and no mail.
		{name: "absent defaults to now", absent: true, smtpEnabled: true, password: goodPassword,
			wantStatus: http.StatusCreated, wantCreated: true},
		{name: "absent without a password is refused", absent: true, smtpEnabled: true,
			wantStatus: http.StatusBadRequest, wantMessage: "Password is required"},
		{name: "absent with no smtp", absent: true, smtpEnabled: false, password: goodPassword,
			wantStatus: http.StatusCreated, wantCreated: true},
		// Empty reaches the handler as absent does, because a client that always sends the key
		// sends "" rather than omitting it.
		{name: "empty is absent", setPasswordType: "", smtpEnabled: true, password: goodPassword,
			wantStatus: http.StatusCreated, wantCreated: true},

		// A present value outside the set is refused, which is what the published enum has always
		// promised. Case matters: the enum is lowercase and so is the comparison.
		{name: "a third value", setPasswordType: "later", smtpEnabled: true,
			password: goodPassword, wantStatus: http.StatusBadRequest,
			wantMessage: "setPasswordType"},
		{name: "a near miss on email", setPasswordType: "e-mail", smtpEnabled: true,
			wantStatus: http.StatusBadRequest, wantMessage: "setPasswordType"},
		{name: "the right word in the wrong case", setPasswordType: "Email", smtpEnabled: true,
			password: goodPassword, wantStatus: http.StatusBadRequest,
			wantMessage: "setPasswordType"},
		// Refused before the SMTP question is asked, so an unlisted value cannot be laundered
		// into the password arm by a deployment that happens to have no mail configured.
		{name: "a third value with no smtp", setPasswordType: "NOW", smtpEnabled: false,
			password: goodPassword, wantStatus: http.StatusBadRequest,
			wantMessage: "setPasswordType"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			userCreator := accounthandlersmocks.NewUserCreator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			emailSender := accounthandlersmocks.NewEmailSender(t)

			handler := HandleUserCreatePost(pageRenderer, database, userCreator,
				accountvalidation.NewEmailValidator(database),
				accountvalidation.NewProfileValidator(database),
				accountvalidation.NewPasswordValidator(),
				auditLogger, emailSender, testDataCipher, testBaseURL)

			payload := map[string]interface{}{"email": "newuser@example.com"}
			if !tc.absent {
				payload["setPasswordType"] = tc.setPasswordType
			}
			if tc.password != "" {
				payload["password"] = tc.password
			}
			body, err := json.Marshal(payload)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp", SMTPEnabled: tc.smtpEnabled,
				PasswordPolicy: record.PasswordPolicyLow}))

			database.On("GetUserByEmail", mock.Anything, mock.Anything, "newuser@example.com").Return(nil, nil)

			// The assertions below read the hash and the code off the input the handler actually
			// passed rather than off a value this test chose.
			createdUser := &record.User{ID: 7, Email: "newuser@example.com"}
			var gotPasswordHash, gotResetCodeHash string
			if tc.wantCreated {
				userCreator.On("CreateUser", mock.Anything, mock.Anything).
					Run(func(args mock.Arguments) {
						input := args.Get(1).(*usercreation.Input)
						gotPasswordHash = input.PasswordHash
						gotResetCodeHash = input.ForgotPasswordCodeHash
					}).Return(&usercreation.Result{User: createdUser}, nil)
				auditLogger.On("Log", mock.Anything, audit.EventCreatedUser, mock.Anything).Return()
			}
			if tc.wantEmail {
				pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.NewUserSetup, mock.Anything).
					Return(emailtemplate.Message{Subject: "TestApp - create a password for your new account", HTML: "<p>x</p>"}, nil)
				emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).Return(emaildelivery.SendResult{}, nil)
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			if tc.wantMessage != "" {
				assert.Contains(t, rr.Body.String(), tc.wantMessage)
			}
			// setupEmailSent is in the answer exactly when the server set out to send a setup
			// email, so false never means "not asked" (#725 decision 12). With no SMTP, "email"
			// behaves as it always has, and the answer has no such member.
			if tc.wantCreated {
				sent, present := createAnswerMembers(t, rr)["setupEmailSent"]
				if tc.wantEmail {
					assert.Equal(t, json.RawMessage("true"), sent)
				} else {
					assert.False(t, present, "no setup email was sent, so the answer does not mention one")
				}
			}

			if tc.wantCreated && !tc.wantEmail {
				// The password arm: a real bcrypt hash of the password that was sent. Asserting
				// that it verifies, rather than that it is non-empty, is what separates this from
				// the defect, where the row was created with an empty hash bcrypt refuses.
				require.NotEmpty(t, gotPasswordHash, "the account must be created with a password")
				assert.True(t, passwordhash.Verify(gotPasswordHash, tc.password),
					"the stored hash must verify against the password the request carried")
			}
			if tc.wantEmail {
				// The email arm legitimately creates the row with no hash: the setup link is how
				// the account becomes reachable, and the row carries the code that answers it.
				assert.Empty(t, gotPasswordHash)
				assert.NotEmpty(t, gotResetCodeHash,
					"a setup email is only meaningful beside the code that answers its link")
			}

			// The refusals must not have created anything, and the password arm must not have
			// sent mail. Both are what mockery's strict expectations assert here: a call this
			// table did not register fails the case.
			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			userCreator.AssertExpectations(t)
			emailSender.AssertExpectations(t)
		})
	}
}

// An empty password hash is what the email arm legitimately writes and what the defect wrote by
// accident, so the property that made the defect a silent provisioning failure rather than a way in
// is worth pinning where it can be read: bcrypt refuses such a row for every password, including
// the empty one. Without this, "creates an account with no password" carries no information about
// whether that account can be signed in to.
func TestVerifyPasswordHash_AnEmptyHashAuthenticatesNothing(t *testing.T) {
	for _, password := range []string{"", " ", "password123", "\x00"} {
		assert.False(t, passwordhash.Verify("", password),
			"an account with no password hash must not authenticate with %q", password)
	}
}

// GET /api/v1/admin/users/{id} answers pendingEmail while a pending change is within 24 hours of
// its latest code, and "" when absent, undated, or lapsed (#947 decisions 4 and 5).
func TestHandleUserGet_PendingEmail(t *testing.T) {
	now := time.Now().UTC()

	for _, tc := range []struct {
		name         string
		pendingEmail sql.NullString
		issuedAt     sql.NullTime
		want         string
	}{
		{
			name:         "live pending change",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
			want:         "new@example.com",
		},
		{
			name:         "lapsed pending change reads empty",
			pendingEmail: sql.NullString{String: "lapsed@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-25 * time.Hour), Valid: true},
			want:         "",
		},
		{
			name:         "undated pending change reads empty",
			pendingEmail: sql.NullString{String: "undated@example.com", Valid: true},
			issuedAt:     sql.NullTime{},
			want:         "",
		},
		{
			name:         "no pending change reads empty",
			pendingEmail: sql.NullString{},
			issuedAt:     sql.NullTime{},
			want:         "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).
				Return(&record.User{
					ID:                            42,
					Subject:                       "user-42",
					Email:                         "current@example.com",
					EmailVerified:                 true,
					PendingEmail:                  tc.pendingEmail,
					EmailVerificationCodeIssuedAt: tc.issuedAt,
				}, nil).Once()

			req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/42", nil)
			req.SetPathValue("id", "42")
			req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject})

			rr := httptest.NewRecorder()
			HandleUserGet(database).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			var body api.GetUserResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, tc.want, body.User.PendingEmail)
		})
	}
}

// HandleUserCreatePost checks email format before length, so an overlong address that previously
// passed the old format check and only fails the new RFC 1123 domain-label rule must keep
// EMAIL_TOO_LONG, while a previously malformed overlong address keeps invalid_format (#713).
func TestHandleUserCreatePost_OverlongEmailPreservesCallerCodes(t *testing.T) {
	originalTooLong := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 186) + ".com"
	require.Len(t, originalTooLong, 255)
	validLabelsTooLong := emailOf(255)
	require.Len(t, validLabelsTooLong, 255)
	overlongLeadingHyphen := "user@-" + strings.Repeat("b", 250) + ".com"
	overlongMalformed := "user@" + strings.Repeat("b", 250) + ".1"

	for _, tc := range []struct {
		name     string
		email    string
		wantCode string
	}{
		{"over 254 characters with valid labels", validLabelsTooLong, "EMAIL_TOO_LONG"},
		{"over 254 characters rejected only by new label length rule", originalTooLong, "EMAIL_TOO_LONG"},
		{"over 254 characters rejected only by new leading hyphen label rule", overlongLeadingHyphen, "EMAIL_TOO_LONG"},
		{"previously malformed overlong address", overlongMalformed, "validator.email.invalid_format"},
		{"short address rejected by new domain label rule", "user@-example.com", "validator.email.invalid_format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			handler := HandleUserCreatePost(
				handlersmocks.NewPageRenderer(t),
				database,
				accounthandlersmocks.NewUserCreator(t),
				accountvalidation.NewEmailValidator(database),
				accountvalidation.NewProfileValidator(database),
				accountvalidation.NewPasswordValidator(),
				handlersmocks.NewAuditLogger(t),
				accounthandlersmocks.NewEmailSender(t),
				testDataCipher,
				testBaseURL,
			)

			body, err := json.Marshal(map[string]any{"email": tc.email})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/create", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp"}))

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, tc.wantCode, code)
		})
	}
}

func TestHandleUserPasswordPut_RememberedBrowserPurgeAndAudit(t *testing.T) {
	const userID = int64(42)
	const newPassword = "N3wP4ss!word"

	for _, tc := range []struct {
		name            string
		claims          map[string]interface{}
		wantActorSource string
		wantLoggedIn    string
	}{
		{
			name:            "user-bound administrator token",
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1)},
			wantActorSource: audit.RememberedBrowserActorSourceAdministrator,
			wantLoggedIn:    adminSubject,
		},
		{
			name:            "machine client credentials token",
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": "service-client"},
			wantActorSource: audit.RememberedBrowserActorSourceClient,
			wantLoggedIn:    "service-client",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID}, nil).Once()
			datamocks.ExpectRunInTransaction(database, apiRevokeTx)
			database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, userID).Return(&record.User{ID: userID}, nil).Once()
			database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, userID, mock.Anything).Return(nil).Once()
			database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).Return(int64(4), nil).Once()
			database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).Return(int64(2), nil).Once()
			database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, userID).Return([]record.UserSession{}, nil).Once()
			database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, userID).Return([]*record.RefreshToken{}, nil).Once()
			database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(4)).Return(nil).Once()
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID, Enabled: true}, nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserAuthentication, mock.Anything).Return().Once()
			auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
			var forgottenDetails map[string]interface{}
			auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
				Run(func(args mock.Arguments) { forgottenDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

			body, err := json.Marshal(map[string]string{"newPassword": newPassword})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/password", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.SetPathValue("id", "42")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{PasswordPolicy: record.PasswordPolicyLow}))
			req = setTokenContextWithClaims(req, tc.claims)

			rr := httptest.NewRecorder()
			HandleUserPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger,
				heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			assert.Equal(t, map[string]interface{}{
				"user_id":        userID,
				"reason":         audit.RememberedBrowserReasonAdminPasswordSet,
				"affected_count": int64(2),
				"actor_source":   tc.wantActorSource,
				"logged_in_user": tc.wantLoggedIn,
			}, forgottenDetails)
		})
	}

	t.Run("purge failure rolls back and emits no audit events", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		purgeErr := errors.New("purge failed")

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID}, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
		database.On("GetUserByIDForUpdate", mock.Anything, apiRevokeTx, userID).Return(&record.User{ID: userID}, nil).Once()
		database.On("SetUserPasswordHash", mock.Anything, apiRevokeTx, userID, mock.Anything).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).Return(int64(4), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).Return(int64(0), purgeErr).Once()

		body, err := json.Marshal(map[string]string{"newPassword": newPassword})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/password", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("id", "42")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{PasswordPolicy: record.PasswordPolicyLow}))
		req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1)})

		rr := httptest.NewRecorder()
		HandleUserPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger,
			heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		require.ErrorIs(t, stub.BodyErr, purgeErr)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleUserEnabledPut_RememberedBrowserPurgeAndAudit(t *testing.T) {
	const userID = int64(42)

	for _, tc := range []struct {
		name            string
		claims          map[string]interface{}
		wantActorSource string
		wantLoggedIn    string
	}{
		{
			name:            "disable by user-bound administrator emits account_disabled summary",
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1)},
			wantActorSource: audit.RememberedBrowserActorSourceAdministrator,
			wantLoggedIn:    adminSubject,
		},
		{
			name:            "disable by machine client emits account_disabled summary with client actor_source",
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": "service-client"},
			wantActorSource: audit.RememberedBrowserActorSourceClient,
			wantLoggedIn:    "service-client",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID, Enabled: true}, nil).Once()
			datamocks.ExpectRunInTransaction(database, apiRevokeTx)
			expectGuardOfOrdinaryUser(database, apiRevokeTx, userID)
			expectUserRowTaken(database, apiRevokeTx, &record.User{ID: userID, Enabled: true})
			database.On("TrySetUserEnabled", mock.Anything, apiRevokeTx, userID, true, false).Return(true, nil).Once()
			database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).Return(int64(4), nil).Once()
			database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).Return(int64(3), nil).Once()
			database.On("GetUserSessionsByUserID", mock.Anything, apiRevokeTx, userID).Return([]record.UserSession{}, nil).Once()
			database.On("GetRefreshTokensByUserID", mock.Anything, apiRevokeTx, userID).Return([]*record.RefreshToken{}, nil).Once()
			database.On("PromoteRefreshTokenGenerations", mock.Anything, apiRevokeTx, []int64{}, int64(4)).Return(nil).Once()
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID, Enabled: false}, nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserDetails, mock.Anything).Return().Once()
			auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
			var forgottenDetails map[string]interface{}
			auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
				Run(func(args mock.Arguments) { forgottenDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

			body, err := json.Marshal(map[string]bool{"enabled": false})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/enabled", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.SetPathValue("id", "42")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
			req = setTokenContextWithClaims(req, tc.claims)

			rr := httptest.NewRecorder()
			HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			assert.Equal(t, map[string]interface{}{
				"user_id":        userID,
				"reason":         audit.RememberedBrowserReasonAccountDisabled,
				"affected_count": int64(3),
				"actor_source":   tc.wantActorSource,
				"logged_in_user": tc.wantLoggedIn,
			}, forgottenDetails)
		})
	}

	t.Run("purge failure on disable rolls back and emits no audit events", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		purgeErr := errors.New("purge failed")

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID, Enabled: true}, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, apiRevokeTx)
		expectGuardOfOrdinaryUser(database, apiRevokeTx, userID)
		expectUserRowTaken(database, apiRevokeTx, &record.User{ID: userID, Enabled: true})
		database.On("TrySetUserEnabled", mock.Anything, apiRevokeTx, userID, true, false).Return(true, nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, apiRevokeTx, userID).Return(int64(4), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, apiRevokeTx, userID).Return(int64(0), purgeErr).Once()

		rr := httptest.NewRecorder()
		HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, enabledRequest(t, "42", false))

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		require.ErrorIs(t, stub.BodyErr, purgeErr)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleUserOTPPut_RememberedBrowserPurgeAndAudit(t *testing.T) {
	const userID = int64(42)

	expectOrdinaryTargetChecks := func(database *datamocks.Database, tx *sql.Tx) {
		database.On("GetUserPermissionsByUserID", mock.Anything, tx, userID).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, userID).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).Return([]record.UserGroup{}, nil).Once()
	}

	makeAdminOTPReq := func(t *testing.T, claims map[string]interface{}) *http.Request {
		t.Helper()
		body, err := json.Marshal(map[string]bool{"enabled": false})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/otp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("id", "42")
		return setTokenContextWithClaims(req, claims)
	}

	for _, tc := range []struct {
		name            string
		holdsManage     bool
		claims          map[string]interface{}
		wantActorSource string
		wantLoggedIn    string
	}{
		{
			name:            "user-bound manage administrator (including self-target)",
			holdsManage:     true,
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1)},
			wantActorSource: audit.RememberedBrowserActorSourceAdministrator,
			wantLoggedIn:    adminSubject,
		},
		{
			name:            "machine manage grant",
			holdsManage:     true,
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": "service-client"},
			wantActorSource: audit.RememberedBrowserActorSourceClient,
			wantLoggedIn:    "service-client",
		},
		{
			name:            "user-bound support administrator below manage",
			holdsManage:     false,
			claims:          map[string]interface{}{"scope": "authserver:support-users", "sub": adminSubject, "auth_time": float64(1)},
			wantActorSource: audit.RememberedBrowserActorSourceAdministrator,
			wantLoggedIn:    adminSubject,
		},
		{
			name:            "machine support grant below manage",
			holdsManage:     false,
			claims:          map[string]interface{}{"scope": "authserver:support-users", "sub": "support-client"},
			wantActorSource: audit.RememberedBrowserActorSourceClient,
			wantLoggedIn:    "support-client",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			user := &record.User{ID: userID, Subject: adminSubject, Enabled: true, OTPEnabled: true, Level2Generation: 7}
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
			if !tc.holdsManage {
				expectOrdinaryTargetChecks(database, nil)
			}

			var calls []string
			datamocks.ExpectRunInTransaction(database, otpDisableTx, func(edge string) { calls = append(calls, edge) })
			if !tc.holdsManage {
				expectAdministratorsLock(database, otpDisableTx)
				database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, userID).Return(user, nil).Once()
				expectOrdinaryTargetChecks(database, otpDisableTx)
			}
			database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, userID, int64(7)).
				Return(true, nil).Run(func(mock.Arguments) { calls = append(calls, "remove") }).Once()
			database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, userID).
				Return(nil).Run(func(mock.Arguments) { calls = append(calls, "reset") }).Once()
			database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, userID).Return(nil).Once()
			database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, userID).
				Return(false, nil).Run(func(mock.Arguments) { calls = append(calls, "delete-codes") }).Once()
			database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, userID).
				Return(int64(8), nil).Run(func(mock.Arguments) { calls = append(calls, "increment") }).Once()
			database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, userID).
				Return(int64(2), nil).Run(func(mock.Arguments) { calls = append(calls, "purge-browsers") }).Once()
			database.On("LowerUserSessions", mock.Anything, otpDisableTx, userID, "pwd", record.ACRLevel2Optional).
				Return(nil).Run(func(mock.Arguments) { calls = append(calls, "lower") }).Once()
			if tc.holdsManage {
				database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, userID).Return(user, nil).Once()
			}
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).
				Return(&record.User{ID: userID, Enabled: true}, nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, map[string]interface{}{
				"user_id":        userID,
				"logged_in_user": tc.wantLoggedIn,
			}).Return().Once()
			var forgottenDetails map[string]interface{}
			auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
				Run(func(args mock.Arguments) { forgottenDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

			rr := httptest.NewRecorder()
			HandleUserOTPPut(database, auditLogger, heldNotifier(t, &heldJobs{})).
				ServeHTTP(rr, makeAdminOTPReq(t, tc.claims))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, []string{"begin", "remove", "reset", "delete-codes", "increment", "purge-browsers", "lower", "commit"}, calls)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			assert.Equal(t, map[string]interface{}{
				"user_id":        userID,
				"reason":         audit.RememberedBrowserReasonAuthenticatorRemoved,
				"affected_count": int64(2),
				"actor_source":   tc.wantActorSource,
				"logged_in_user": tc.wantLoggedIn,
			}, forgottenDetails)
		})
	}

	t.Run("zero remembered browsers emits no browser audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := &record.User{ID: userID, Enabled: true, OTPEnabled: true, Level2Generation: 7}
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, userID, int64(7)).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, userID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, userID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, userID).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, userID).Return(int64(8), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, userID).Return(int64(0), nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, userID, "pwd", record.ACRLevel2Optional).Return(nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, userID).Return(user, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID, Enabled: true}, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleUserOTPPut(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, makeAdminOTPReq(t, map[string]interface{}{
			"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1),
		}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		auditLogger.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("purge failure rolls back without lowering sessions, emitting audit events, or sending notice", func(t *testing.T) {
		for _, holdsManage := range []bool{true, false} {
			name := "manage"
			scope := "authserver:manage"
			if !holdsManage {
				name = "support-users"
				scope = "authserver:support-users"
			}
			t.Run(name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				jobs := &heldJobs{}
				purgeErr := errors.New("purge failed")

				user := &record.User{ID: userID, Enabled: true, OTPEnabled: true, Level2Generation: 7}
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
				if !holdsManage {
					expectOrdinaryTargetChecks(database, nil)
				}
				stub := datamocks.ExpectRunInTransaction(database, otpDisableTx)
				if !holdsManage {
					expectAdministratorsLock(database, otpDisableTx)
					database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, userID).Return(user, nil).Once()
					expectOrdinaryTargetChecks(database, otpDisableTx)
				}
				database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, userID, int64(7)).Return(true, nil).Once()
				database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, userID).Return(nil).Once()
				database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, userID).Return(nil).Once()
				database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, userID).Return(false, nil).Once()
				database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, userID).Return(int64(8), nil).Once()
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, userID).Return(int64(0), purgeErr).Once()

				rr := httptest.NewRecorder()
				HandleUserOTPPut(database, auditLogger, heldNotifier(t, jobs)).ServeHTTP(rr, makeAdminOTPReq(t, map[string]interface{}{
					"scope": scope, "sub": adminSubject, "auth_time": float64(1),
				}))

				require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.ErrorIs(t, stub.BodyErr, purgeErr)
				database.AssertNotCalled(t, "LowerUserSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				assert.Empty(t, jobs.jobs)
			})
		}
	})

	t.Run("deadlock rerun resets remembered-browser count on support-users path", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := &record.User{ID: userID, Enabled: true, OTPEnabled: true, Level2Generation: 7}
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
		expectOrdinaryTargetChecks(database, nil)
		datamocks.ExpectRunInTransactionRerun(database, otpDisableTx)
		// Attempt 1 purges 3 browsers and aborts; Attempt 2 purges 0 and commits.
		expectAdministratorsLock(database, otpDisableTx)
		expectAdministratorsLock(database, otpDisableTx)
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, userID).Return(user, nil).Twice()
		expectOrdinaryTargetChecks(database, otpDisableTx)
		expectOrdinaryTargetChecks(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, userID, int64(7)).Return(true, nil).Twice()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, userID).Return(nil).Twice()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, userID).Return(nil).Twice()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, userID).Return(false, nil).Twice()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, userID).Return(int64(8), nil).Twice()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, userID).Return(int64(3), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, userID).Return(int64(0), nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, userID, "pwd", record.ACRLevel2Optional).Return(nil).Twice()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(&record.User{ID: userID, Enabled: true}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleUserOTPPut(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, makeAdminOTPReq(t, map[string]interface{}{
			"scope": "authserver:support-users", "sub": adminSubject, "auth_time": float64(1),
		}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		auditLogger.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("commit failure on support-users path emits no audit events and no notice", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		jobs := &heldJobs{}
		commitErr := errors.New("commit failed")

		user := &record.User{ID: userID, Enabled: true, OTPEnabled: true, Level2Generation: 7}
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
		expectOrdinaryTargetChecks(database, nil)
		datamocks.ExpectRunInTransactionThenFail(database, otpDisableTx, commitErr)
		expectAdministratorsLock(database, otpDisableTx)
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, userID).Return(user, nil).Once()
		expectOrdinaryTargetChecks(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, userID, int64(7)).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, userID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, userID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, userID).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, userID).Return(int64(8), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, userID).Return(int64(2), nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, userID, "pwd", record.ACRLevel2Optional).Return(nil).Once()

		rr := httptest.NewRecorder()
		HandleUserOTPPut(database, auditLogger, heldNotifier(t, jobs)).ServeHTTP(rr, makeAdminOTPReq(t, map[string]interface{}{
			"scope": "authserver:support-users", "sub": adminSubject, "auth_time": float64(1),
		}))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, jobs.jobs)
	})
}

func TestHandleUserDelete_RememberedBrowserPurgeAndAudit(t *testing.T) {
	const userID = int64(42)

	makeAdminDeleteReq := func(claims map[string]interface{}) *http.Request {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/users/42", nil)
		req.SetPathValue("id", "42")
		req = setTokenContextWithClaims(req, claims)
		return withSessionSettings(req)
	}

	expectOrdinaryTargetChecks := func(database *datamocks.Database, tx *sql.Tx) {
		database.On("GetUserPermissionsByUserID", mock.Anything, tx, userID).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, userID).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).Return([]record.UserGroup{}, nil).Once()
	}

	expectManageNotHolder := func(database *datamocks.Database, tx *sql.Tx) {
		database.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, tx, userID, permManage).Return(nil, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, userID).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).Return([]record.UserGroup{}, nil).Once()
	}

	for _, tc := range []struct {
		name            string
		holdsManage     bool
		targetSubject   string
		claims          map[string]interface{}
		wantActorSource string
		wantLoggedIn    string
	}{
		{
			name:            "user-bound manage token deleting another user",
			holdsManage:     true,
			targetSubject:   "target-user-sub",
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1)},
			wantActorSource: audit.RememberedBrowserActorSourceAdministrator,
			wantLoggedIn:    adminSubject,
		},
		{
			name:            "user-bound manage token deleting self uses administrator actor_source",
			holdsManage:     true,
			targetSubject:   adminSubject,
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1)},
			wantActorSource: audit.RememberedBrowserActorSourceAdministrator,
			wantLoggedIn:    adminSubject,
		},
		{
			name:            "machine manage token uses client actor_source",
			holdsManage:     true,
			targetSubject:   "target-user-sub",
			claims:          map[string]interface{}{"scope": "authserver:manage", "sub": "admin-client"},
			wantActorSource: audit.RememberedBrowserActorSourceClient,
			wantLoggedIn:    "admin-client",
		},
		{
			name:            "user-bound manage-users grant below manage",
			holdsManage:     false,
			targetSubject:   "target-user-sub",
			claims:          map[string]interface{}{"scope": "authserver:manage-users", "sub": adminSubject, "auth_time": float64(1)},
			wantActorSource: audit.RememberedBrowserActorSourceAdministrator,
			wantLoggedIn:    adminSubject,
		},
		{
			name:            "machine manage-users grant below manage",
			holdsManage:     false,
			targetSubject:   "target-user-sub",
			claims:          map[string]interface{}{"scope": "authserver:manage-users", "sub": "users-client"},
			wantActorSource: audit.RememberedBrowserActorSourceClient,
			wantLoggedIn:    "users-client",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			user := &record.User{ID: userID, Subject: tc.targetSubject, Enabled: true}

			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
			if !tc.holdsManage {
				expectOrdinaryTargetChecks(database, nil)
			}

			var calls []string
			datamocks.ExpectRunInTransaction(database, guardTx, func(edge string) { calls = append(calls, edge) })
			expectAdministratorsLock(database, guardTx)
			database.On("GetUserByIDForUpdate", mock.Anything, guardTx, userID).Return(user, nil).
				Run(func(mock.Arguments) { calls = append(calls, "lock-user") }).Once()
			if tc.holdsManage {
				expectManageNotHolder(database, guardTx)
			} else {
				expectOrdinaryTargetChecks(database, guardTx)
			}
			database.On("DeleteRememberedBrowsersByUserID", mock.Anything, guardTx, userID).Return(int64(3), nil).
				Run(func(mock.Arguments) { calls = append(calls, "purge-browsers") }).Once()
			database.On("GetUserSessionsByUserID", mock.Anything, guardTx, userID).Return([]record.UserSession{}, nil).
				Run(func(mock.Arguments) { calls = append(calls, "read-sessions") }).Once()
			database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, guardTx, userID, mock.Anything).Return([]int64{}, nil).Once()
			database.On("DeleteUser", mock.Anything, guardTx, userID).Return(nil).
				Run(func(mock.Arguments) { calls = append(calls, "delete-user") }).Once()

			auditLogger.On("Log", mock.Anything, audit.EventDeletedUser, map[string]interface{}{
				"user_id":        userID,
				"logged_in_user": tc.wantLoggedIn,
			}).Return().Run(func(mock.Arguments) { calls = append(calls, "audit-deleted") }).Once()
			var forgottenDetails map[string]interface{}
			auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
				Run(func(args mock.Arguments) {
					calls = append(calls, "audit-browsers")
					forgottenDetails = args.Get(2).(map[string]interface{})
				}).Return().Once()

			rr := httptest.NewRecorder()
			HandleUserDelete(database, auditLogger, discardNotices{}, &recordingLogoutTokens{}).
				ServeHTTP(rr, makeAdminDeleteReq(tc.claims))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, []string{
				"begin", "lock-user", "purge-browsers", "read-sessions", "delete-user", "commit",
				"audit-deleted", "audit-browsers",
			}, calls)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			assert.Equal(t, map[string]interface{}{
				"user_id":        userID,
				"reason":         audit.RememberedBrowserReasonAccountDeleted,
				"affected_count": int64(3),
				"actor_source":   tc.wantActorSource,
				"logged_in_user": tc.wantLoggedIn,
			}, forgottenDetails)
		})
	}

	t.Run("zero remembered browsers emits deleted_user only", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		user := &record.User{ID: userID, Subject: "target-user-sub", Enabled: true}

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(database, guardTx)
		expectAdministratorsLock(database, guardTx)
		database.On("GetUserByIDForUpdate", mock.Anything, guardTx, userID).Return(user, nil).Once()
		expectManageNotHolder(database, guardTx)
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, guardTx, userID).Return(int64(0), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, guardTx, userID).Return([]record.UserSession{}, nil).Once()
		database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, guardTx, userID, mock.Anything).Return([]int64{}, nil).Once()
		database.On("DeleteUser", mock.Anything, guardTx, userID).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUser, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleUserDelete(database, auditLogger, discardNotices{}, &recordingLogoutTokens{}).
			ServeHTTP(rr, makeAdminDeleteReq(map[string]interface{}{
				"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1),
			}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		auditLogger.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("purge failure rolls back before session reads or DeleteUser without audit, logout tokens, or notice", func(t *testing.T) {
		for _, holdsManage := range []bool{true, false} {
			name := "manage"
			scope := "authserver:manage"
			if !holdsManage {
				name = "manage-users"
				scope = "authserver:manage-users"
			}
			t.Run(name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				jobs := &heldJobs{}
				logoutTokens := &recordingLogoutTokens{}
				purgeErr := errors.New("purge failed")
				user := &record.User{ID: userID, Subject: "target-user-sub", Email: "u@example.com", EmailVerified: true, Enabled: true}

				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
				if !holdsManage {
					expectOrdinaryTargetChecks(database, nil)
				}
				stub := datamocks.ExpectRunInTransaction(database, guardTx)
				expectAdministratorsLock(database, guardTx)
				database.On("GetUserByIDForUpdate", mock.Anything, guardTx, userID).Return(user, nil).Once()
				if holdsManage {
					expectManageNotHolder(database, guardTx)
				} else {
					expectOrdinaryTargetChecks(database, guardTx)
				}
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, guardTx, userID).Return(int64(0), purgeErr).Once()

				rr := httptest.NewRecorder()
				HandleUserDelete(database, auditLogger, heldNotifier(t, jobs), logoutTokens).
					ServeHTTP(rr, makeAdminDeleteReq(map[string]interface{}{
						"scope": scope, "sub": adminSubject, "auth_time": float64(1),
					}))

				require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.ErrorIs(t, stub.BodyErr, purgeErr)
				database.AssertNotCalled(t, "GetUserSessionsByUserID", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				assert.Empty(t, jobs.jobs)
				assert.Empty(t, logoutTokens.sent)
			})
		}
	})

	t.Run("deadlock rerun resets remembered-browser count so only committing attempt is reported", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			secondCount int64
		}{
			{"second attempt deletes zero", 0},
			{"second attempt deletes one", 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				user := &record.User{ID: userID, Subject: "target-user-sub", Enabled: true}

				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
				datamocks.ExpectRunInTransactionRerun(database, guardTx)
				expectAdministratorsLock(database, guardTx)
				expectAdministratorsLock(database, guardTx)
				database.On("GetUserByIDForUpdate", mock.Anything, guardTx, userID).Return(user, nil).Twice()
				expectManageNotHolder(database, guardTx)
				expectManageNotHolder(database, guardTx)
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, guardTx, userID).Return(int64(3), nil).Once()
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, guardTx, userID).Return(tc.secondCount, nil).Once()
				database.On("GetUserSessionsByUserID", mock.Anything, guardTx, userID).Return([]record.UserSession{}, nil).Twice()
				database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, guardTx, userID, mock.Anything).Return([]int64{}, nil).Twice()
				database.On("DeleteUser", mock.Anything, guardTx, userID).Return(nil).Twice()

				auditLogger.On("Log", mock.Anything, audit.EventDeletedUser, mock.Anything).Return().Once()
				if tc.secondCount > 0 {
					auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, map[string]interface{}{
						"user_id":        userID,
						"reason":         audit.RememberedBrowserReasonAccountDeleted,
						"affected_count": tc.secondCount,
						"actor_source":   audit.RememberedBrowserActorSourceAdministrator,
						"logged_in_user": adminSubject,
					}).Return().Once()
				}

				rr := httptest.NewRecorder()
				HandleUserDelete(database, auditLogger, discardNotices{}, &recordingLogoutTokens{}).
					ServeHTTP(rr, makeAdminDeleteReq(map[string]interface{}{
						"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1),
					}))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				auditLogger.AssertExpectations(t)
				if tc.secondCount == 0 {
					auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
				}
			})
		}
	})

	t.Run("commit failure emits no audit events, logout tokens, or notice", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		jobs := &heldJobs{}
		logoutTokens := &recordingLogoutTokens{}
		commitErr := errors.New("commit failed")
		user := &record.User{ID: userID, Subject: "target-user-sub", Email: "u@example.com", EmailVerified: true, Enabled: true}

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
		datamocks.ExpectRunInTransactionThenFail(database, guardTx, commitErr)
		expectAdministratorsLock(database, guardTx)
		database.On("GetUserByIDForUpdate", mock.Anything, guardTx, userID).Return(user, nil).Once()
		expectManageNotHolder(database, guardTx)
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, guardTx, userID).Return(int64(2), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, guardTx, userID).Return([]record.UserSession{}, nil).Once()
		database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, guardTx, userID, mock.Anything).Return([]int64{}, nil).Once()
		database.On("DeleteUser", mock.Anything, guardTx, userID).Return(nil).Once()

		rr := httptest.NewRecorder()
		HandleUserDelete(database, auditLogger, heldNotifier(t, jobs), logoutTokens).
			ServeHTTP(rr, makeAdminDeleteReq(map[string]interface{}{
				"scope": "authserver:manage", "sub": adminSubject, "auth_time": float64(1),
			}))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, jobs.jobs)
		assert.Empty(t, logoutTokens.sent)
	})
}

func TestHandleUserEnabledPut_IdentifierPolicyRefusals(t *testing.T) {
	const userID = int64(42)

	for _, tc := range []struct {
		name       string
		mode       string
		collection string
		email      string
		username   string
		wantCode   string
	}{
		{
			name:       "username required missing username",
			mode:       "username",
			collection: "required",
			email:      "user@example.org",
			wantCode:   i18n.ErrCodeEnableUsernameRequired,
		},
		{
			name:       "username required missing email",
			mode:       "username",
			collection: "required",
			username:   "NoMailUser",
			wantCode:   i18n.ErrCodeEnableEmailRequired,
		},
		{
			name:       "username required missing both",
			mode:       "username",
			collection: "required",
			wantCode:   i18n.ErrCodeEnableUsernameAndEmailRequired,
		},
		{
			name:       "username optional missing username",
			mode:       "username",
			collection: "optional",
			email:      "user@example.org",
			wantCode:   i18n.ErrCodeEnableUsernameRequired,
		},
		{
			name:       "username none missing username",
			mode:       "username",
			collection: "none",
			wantCode:   i18n.ErrCodeEnableUsernameRequired,
		},
		{
			name:       "username none with email still present",
			mode:       "username",
			collection: "none",
			email:      "user@example.org",
			username:   "Ana23",
			wantCode:   i18n.ErrCodeEmailCollectionDisabled,
		},
		{
			name:       "email required missing email",
			mode:       "email",
			collection: "required",
			username:   "Ana23",
			wantCode:   i18n.ErrCodeEnableEmailRequired,
		},
		{
			name:       "mixed mode missing both identifiers",
			mode:       "email_or_username",
			collection: "optional",
			wantCode:   i18n.ErrCodeEnableSignInIdentifierRequired,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			user := &record.User{ID: userID, Subject: "sub-42", Email: tc.email, Username: tc.username, Enabled: false}

			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userID).Return(user, nil).Once()
			datamocks.ExpectRunInTransaction(database, apiRevokeTx)
			expectUserRowTaken(database, apiRevokeTx, user)
			database.On("GetSettingsByIDForShare", mock.Anything, apiRevokeTx, int64(1)).
				Return(&record.Settings{ID: 1, SignInIdentifier: tc.mode, EmailCollection: tc.collection}, nil).Once()

			rr := httptest.NewRecorder()
			HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, enabledRequest(t, "42", true))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var body api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, tc.wantCode, body.ErrorCode)
			assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", body.ErrorDescription)
			database.AssertNotCalled(t, "TrySetUserEnabled", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleUserCreatePost_IdentifierPolicyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name            string
		mode            string
		collection      string
		req             api.CreateUserAdminRequest
		createErr       error
		wantCode        string
		wantDescription string
	}{
		{
			name:            "username required omits login-specific prompt",
			mode:            identity.Username,
			collection:      identity.Required,
			req:             api.CreateUserAdminRequest{Email: "user@example.org", Password: "a-very-good-password"},
			wantCode:        "USERNAME_REQUIRED",
			wantDescription: "A username is required under the current sign-in settings.",
		},
		{
			name:       "email supplied under no collection",
			mode:       identity.Username,
			collection: identity.None,
			req:        api.CreateUserAdminRequest{Username: "Ana23", Email: "user@example.org", SetPasswordType: api.SetPasswordTypeNow, Password: "a-very-good-password"},
			wantCode:   i18n.ErrCodeEmailCollectionDisabled,
		},
		{
			name:       "setup by email under no collection without email",
			mode:       identity.Username,
			collection: identity.None,
			req:        api.CreateUserAdminRequest{Username: "Ana23", SetPasswordType: api.SetPasswordTypeEmail},
			wantCode:   i18n.ErrCodeSetupEmailUnavailable,
		},
		{
			name:       "mixed mode neither identifier with password now",
			mode:       identity.Mixed,
			collection: identity.Optional,
			req:        api.CreateUserAdminRequest{SetPasswordType: api.SetPasswordTypeNow, Password: "a-very-good-password"},
			wantCode:   i18n.ErrCodeSignInIdentifierRequired,
		},
		{
			name:       "mixed mode neither identifier with setup by email keeps email required",
			mode:       identity.Mixed,
			collection: identity.Optional,
			req:        api.CreateUserAdminRequest{SetPasswordType: api.SetPasswordTypeEmail},
			wantCode:   i18n.ErrCodeUserEmailRequired,
		},
		{
			name:       "concurrent switch to no collection during setup-email create directs caller to set password now",
			mode:       identity.Username,
			collection: identity.Optional,
			req:        api.CreateUserAdminRequest{Username: "Ana23", Email: "user@example.org", SetPasswordType: api.SetPasswordTypeEmail},
			createErr:  &usercreation.IdentifierPolicyError{Policy: identity.Resolve(identity.Username, identity.None)},
			wantCode:   i18n.ErrCodeSetupEmailUnavailable,
		},
		{
			name:       "concurrent switch bare sentinel falls back to generic policy refusal",
			mode:       identity.Username,
			collection: identity.Optional,
			req:        api.CreateUserAdminRequest{Username: "Ana23", Password: "a-very-good-password"},
			createErr:  usercreation.ErrIdentifierPolicy,
			wantCode:   i18n.ErrCodeIdentifierPolicyNotMet,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			pageRenderer := handlersmocks.NewPageRenderer(t)
			userCreator := accounthandlersmocks.NewUserCreator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			emailSender := accounthandlersmocks.NewEmailSender(t)

			if tc.createErr != nil {
				if tc.req.Username != "" {
					database.On("GetUserByUsername", mock.Anything, (*sql.Tx)(nil), tc.req.Username).Return(nil, nil).Once()
				}
				if tc.req.Email != "" {
					database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), tc.req.Email).Return(nil, nil).Once()
				}
				if tc.req.SetPasswordType == api.SetPasswordTypeEmail {
					pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.NewUserSetup, mock.Anything).
						Return(emailtemplate.Message{Subject: "Setup", HTML: "<p>Setup</p>"}, nil).Once()
				}
				userCreator.On("CreateUser", mock.Anything, mock.Anything).Return(nil, tc.createErr).Once()
			}

			bodyBytes, err := json.Marshal(tc.req)
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/create", bytes.NewReader(bodyBytes))
			req.Header.Set("Content-Type", "application/json")
			settings := &record.Settings{
				ID:               1,
				AppName:          "Goiabada",
				SMTPEnabled:      tc.req.SetPasswordType == api.SetPasswordTypeEmail && tc.createErr != nil,
				SignInIdentifier: tc.mode,
				EmailCollection:  tc.collection,
				PasswordPolicy:   record.PasswordPolicyLow,
			}
			req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
			req = setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})

			rr := httptest.NewRecorder()
			HandleUserCreatePost(
				pageRenderer,
				database,
				userCreator,
				accountvalidation.NewEmailValidator(database),
				accountvalidation.NewProfileValidator(database),
				accountvalidation.NewPasswordValidator(),
				auditLogger,
				emailSender,
				testDataCipher,
				"https://auth.example.com",
			).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var resp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, tc.wantCode, resp.ErrorCode)
			if tc.wantDescription != "" {
				assert.Equal(t, tc.wantDescription, resp.ErrorDescription)
			}
			assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleUserCreatePost_UsernameValidationAndConflict(t *testing.T) {
	newReq := func(t *testing.T, body api.CreateUserAdminRequest, settings *record.Settings) *http.Request {
		t.Helper()
		bodyBytes, err := json.Marshal(body)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/create", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		return setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})
	}

	settings := &record.Settings{
		ID:               1,
		AppName:          "Goiabada",
		SMTPEnabled:      true,
		SignInIdentifier: identity.Username,
		EmailCollection:  identity.Optional,
		PasswordPolicy:   record.PasswordPolicyLow,
	}

	t.Run("invalid username returns 400 USERNAME_INVALID", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		userCreator := accounthandlersmocks.NewUserCreator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		emailSender := accounthandlersmocks.NewEmailSender(t)

		rr := httptest.NewRecorder()
		HandleUserCreatePost(
			pageRenderer, database, userCreator,
			accountvalidation.NewEmailValidator(database),
			accountvalidation.NewProfileValidator(database),
			accountvalidation.NewPasswordValidator(),
			auditLogger, emailSender, testDataCipher, testBaseURL,
		).ServeHTTP(rr, newReq(t, api.CreateUserAdminRequest{
			Username:        "bad name!",
			Email:           "user@example.org",
			SetPasswordType: api.SetPasswordTypeEmail,
		}, settings))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Equal(t, "USERNAME_INVALID", errorCodeOf(t, rr))
		database.AssertNotCalled(t, "GetUserByUsername", mock.Anything, mock.Anything, mock.Anything)
		userCreator.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("duplicate username pre-check returns 409 USERNAME_ALREADY_EXISTS", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		userCreator := accounthandlersmocks.NewUserCreator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		emailSender := accounthandlersmocks.NewEmailSender(t)

		database.On("GetUserByUsername", mock.Anything, (*sql.Tx)(nil), "Ana23").
			Return(&record.User{ID: 99, Username: "Ana23"}, nil).Once()

		rr := httptest.NewRecorder()
		HandleUserCreatePost(
			pageRenderer, database, userCreator,
			accountvalidation.NewEmailValidator(database),
			accountvalidation.NewProfileValidator(database),
			accountvalidation.NewPasswordValidator(),
			auditLogger, emailSender, testDataCipher, testBaseURL,
		).ServeHTTP(rr, newReq(t, api.CreateUserAdminRequest{
			Username:        "Ana23",
			Email:           "user@example.org",
			SetPasswordType: api.SetPasswordTypeEmail,
		}, settings))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		assert.Equal(t, "USERNAME_ALREADY_EXISTS", errorCodeOf(t, rr))
		userCreator.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("CreateUser unique violation with taken username returns 409 USERNAME_ALREADY_EXISTS", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		userCreator := accounthandlersmocks.NewUserCreator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		emailSender := accounthandlersmocks.NewEmailSender(t)

		database.On("GetUserByUsername", mock.Anything, (*sql.Tx)(nil), "Ana23").Return(nil, nil).Once()
		database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), "user@example.org").Return(nil, nil).Once()
		pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.NewUserSetup, mock.Anything).
			Return(emailtemplate.Message{Subject: "Setup", HTML: "<p>Setup</p>"}, nil).Once()
		userCreator.On("CreateUser", mock.Anything, mock.Anything).Return(nil, data.ErrUniqueViolation).Once()
		database.On("GetUserByUsername", mock.Anything, (*sql.Tx)(nil), "Ana23").
			Return(&record.User{ID: 99, Username: "Ana23"}, nil).Once()

		rr := httptest.NewRecorder()
		HandleUserCreatePost(
			pageRenderer, database, userCreator,
			accountvalidation.NewEmailValidator(database),
			accountvalidation.NewProfileValidator(database),
			accountvalidation.NewPasswordValidator(),
			auditLogger, emailSender, testDataCipher, testBaseURL,
		).ServeHTTP(rr, newReq(t, api.CreateUserAdminRequest{
			Username:        "Ana23",
			Email:           "user@example.org",
			SetPasswordType: api.SetPasswordTypeEmail,
		}, settings))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		assert.Equal(t, "USERNAME_ALREADY_EXISTS", errorCodeOf(t, rr))
		emailSender.AssertNotCalled(t, "SendEmail", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// The transaction can fail after the delete succeeds. No external effect belongs to that attempt.
func TestUserRecoveryCodesDelete_CommitFailureSendsNoNoticeOrAudit(t *testing.T) {
	database := datamocks.NewDatabase(t)
	logger := handlersmocks.NewAuditLogger(t)
	notifier := &recordingAccountNotifier{}
	user := &record.User{ID: targetUserID, Enabled: true, EmailVerified: true, Email: "target@example.com"}
	datamocks.ExpectRunInTransactionThenFail(database, otpDisableTx, errors.New("commit failed"))
	database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
	database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(true, nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52/recovery-codes", "", "authserver:manage", map[string]string{"id": "52"})
	rr := httptest.NewRecorder()
	HandleUserRecoveryCodesDelete(database, logger, notifier).ServeHTTP(rr, r)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Empty(t, notifier.sent)
}
